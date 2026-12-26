package security

import (
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

var (
	// limitsText has the options of a validator that examine only the size of a text.
	limitsText = inspect.Words("min max len gt gte lt lte")
)

// A requestField is a field of a struct that a function fills from a request:
//
//	var body struct{ Host string }
//	c.ShouldBindJSON(&body) // body.Host is now a text of the request
type requestField struct {
	variable *ssa.Alloc
	path     []int     // the index of the field in each struct, from the outer struct to the inner struct
	fill     *ssa.Call // the call that fills the struct
	read     *ssa.UnOp // the statement that reads the field
}

// isAt reports whether addr is the address of the field.
func (field requestField) isAt(addr ssa.Value) bool {
	for i := len(field.path) - 1; i >= 0; i-- {
		at, ok := addr.(*ssa.FieldAddr)
		if !ok || at.Field != field.path[i] {
			return false
		}
		addr = engine.Origin(at.X)
	}
	return addr == ssa.Value(field.variable)
}

// requestFieldOf returns the field that v reads, if v is a text that comes from a request without a check.
func requestFieldOf(v ssa.Value) (field requestField, ok bool) {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL || !types.Identical(load.Type(), types.Typ[types.String]) {
		return requestField{}, false
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	for ok {
		if !takesAnyText(addr) {
			return requestField{}, false
		}
		field.path = slices.Insert(field.path, 0, addr.Field)
		owner := engine.Origin(addr.X)
		if field.variable, ok = owner.(*ssa.Alloc); ok {
			break
		}
		addr, ok = owner.(*ssa.FieldAddr)
	}
	if field.variable == nil || field.variable.Parent() != load.Parent() {
		return requestField{}, false
	}
	field.read = load
	field.fill = filledBefore(field.variable, load)
	return field, field.fill != nil
}

// takesAnyText reports whether the tag of a field lets the request select each text.
func takesAnyText(addr *ssa.FieldAddr) bool {
	pointer, ok := addr.X.Type().Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	object, ok := pointer.Elem().Underlying().(*types.Struct)
	if !ok {
		return false
	}
	tag := reflect.StructTag(object.Tag(addr.Field))
	if isSetByOther(tag) {
		return false
	}
	for _, key := range []string{"binding", "validate", "valid"} {
		for option := range strings.SplitSeq(tag.Get(key), ",") {
			if !permitsAnyText(strings.TrimSpace(option)) {
				return false
			}
		}
	}
	return true
}

// isSetByOther reports whether the tag of a field shows that a request does not set the field.
func isSetByOther(tag reflect.StructTag) bool {
	return tag.Get("json") == "-" || tag.Get("form") == "-" || tag.Get("query") == "-"
}

// permitsAnyText reports whether option, from the tag for a validator, does not examine the characters of a text.
func permitsAnyText(option string) bool {
	name, _, hasValue := strings.Cut(option, "=")
	return option == "" || option == "omitempty" || option == "omitnil" || strings.HasPrefix(option, "required") ||
		hasValue && slices.Contains(limitsText, name)
}

// examinesField reports whether the code possibly examines or changes the text of field. Other code that gets the full
// struct, such as a method Validate, can also examine it.
func (f requestFlow) examinesField(field requestField) bool {
	return f.examinesPart(field, field.variable, field.path)
}

// examinesPart is examinesField for the struct at the address addr. path selects the field in this struct.
func (f requestFlow) examinesPart(field requestField, addr ssa.Value, path []int) bool {
	return slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
		if f.isTooLate(ref) {
			return false
		}
		switch x := ref.(type) {
		case *ssa.DebugRef:
			return false
		case *ssa.FieldAddr:
			return len(path) == 0 || x.Field == path[0] && f.examinesPart(field, x, path[1:])
		case *ssa.UnOp:
			return x.Op != token.MUL || len(path) > 0 || f.examinesText(x, 0)
		case *ssa.MakeInterface:
			return slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
				call, ok := ref.(*ssa.Call)
				return (!ok || !inspect.FillsFromRequest(call)) && (inspect.VariadicCall(ref) == nil || inspect.CanRefuse(inspect.VariadicCall(ref)))
			})
		case *ssa.Store:
			if !inspect.CanFollow(field.fill, x) {
				return false // the request replaces this value
			}
			// A constant that only some paths store is a default value.
			return !inspect.IsConst(x.Val) || engine.Dominates(x, field.read)
		}
		return true
	})
}

// loadedField returns the field of a struct that v reads, or nil.
func loadedField(v ssa.Value) *types.Var {
	load, ok := engine.Origin(inspect.Unconverted(engine.Origin(v))).(*ssa.UnOp)
	if !ok {
		return nil
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok {
		return nil
	}
	field, _ := engine.FieldVar(addr)
	return field
}

// sentField returns the field at addr that load reads, the variable with the request, and the call that fills it, if the
// field comes from a request and no method of the program reads it from the JSON.
func sentField(load *ssa.UnOp, addr *ssa.FieldAddr) (field *types.Var, input *ssa.Alloc, fill *ssa.Call) {
	if readsOwnJSON(load.Type()) {
		return nil, nil, nil
	}
	field, _ = engine.FieldVar(addr)
	var place ssa.Value = addr.X
	for range engine.MaxSteps {
		if readsOwnJSON(place.Type()) {
			return nil, nil, nil
		}
		switch x := engine.Origin(place).(type) {
		case *ssa.FieldAddr:
			place = x.X
		case *ssa.IndexAddr:
			place = x.X
		case *ssa.UnOp:
			place = x.X
		case *ssa.Alloc:
			if fill := filledBefore(x, load); fill != nil {
				return field, x, fill
			}
			element := onlyStored(x)
			if element == nil {
				return nil, nil, nil
			}
			place = element
		default:
			return nil, nil, nil
		}
	}
	return nil, nil, nil
}

// readsOwnJSON reports whether a method of the program reads the values of type t from JSON.
func readsOwnJSON(t types.Type) bool {
	if _, isPointer := t.Underlying().(*types.Pointer); !isPointer {
		t = types.NewPointer(t)
	}
	return inspect.HasMethod(t, "UnmarshalJSON")
}

// onlyStored returns the value that the code stores in variable, if there is exactly one such place, or nil.
func onlyStored(variable *ssa.Alloc) (value ssa.Value) {
	for _, ref := range *variable.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == ssa.Value(variable) {
			if value != nil {
				return nil
			}
			value = store.Val
		}
	}
	return value
}

// messageCall returns the call that fills data from a request before the instruction at, or nil. If data is a parameter, a
// function of the same package fills it. depth is the number of calls between that function and at.
func messageCall(c *inspect.Checker, data ssa.Value, at ssa.Instruction, depth int) (fill *ssa.Call) {
	if param, ok := data.(*ssa.Parameter); ok && depth < 3 {
		return callerMessage(c, param, depth)
	}
	variable, ok := data.(*ssa.Alloc)
	if !ok {
		return nil
	}
	engine.AnyInstr(variable.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if ok && inspect.FillsFromRequest(call) && (call.Parent() != at.Parent() || inspect.CanFollow(call, at)) &&
			slices.ContainsFunc(inspect.ArgsOf(&call.Call), func(arg ssa.Value) bool { return inspect.MadeFrom(arg) == data }) {
			fill = call
		}
		return fill != nil
	})
	return fill
}

// callerMessage is messageCall for the arguments that the functions of the package give to param.
func callerMessage(c *inspect.Checker, param *ssa.Parameter, depth int) (fill *ssa.Call) {
	index := slices.Index(param.Parent().Params, param)
	for _, fn := range c.Prog.Funcs {
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(ssa.CallInstruction)
			if ok && call.Common().StaticCallee() == param.Parent() && index < len(call.Common().Args) {
				fill = messageCall(c, rootOf(call.Common().Args[index]), call, depth+1)
			}
			return fill != nil
		})
		if fill != nil {
			break
		}
	}
	return fill
}

// rootOf returns the variable or the parameter that has v in a field or in an element, as in event.Data["status"].(string),
// or nil.
func rootOf(v ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		v = engine.Origin(inspect.Unconverted(inspect.MadeFrom(v)))
		switch x := v.(type) {
		case *ssa.Parameter:
			return x
		case *ssa.Alloc:
			if param := copiedParam(x); param != nil {
				return param
			}
			return x
		case *ssa.ChangeType:
			v = x.X
		case *ssa.UnOp:
			v = x.X
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.Field:
			v = x.X
		case *ssa.Lookup:
			v = x.X
		case *ssa.TypeAssert:
			v = x.X
		case *ssa.Extract:
			if x.Index != 0 {
				return nil
			}
			v = x.Tuple
		case *ssa.Call:
			if !keepsMeaning.HasFunc(engine.CalleeOf(&x.Call)) {
				return nil
			}
			v = x.Call.Args[0]
		default:
			return nil
		}
	}
	return nil
}

// copiedParam returns the parameter that variable has, or nil. go/ssa makes such a variable for a parameter that is a struct.
func copiedParam(variable *ssa.Alloc) (param *ssa.Parameter) {
	for _, ref := range *variable.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == variable {
			if param, ok = store.Val.(*ssa.Parameter); !ok {
				return nil // the code gives the variable a different value
			}
		}
	}
	return param
}
