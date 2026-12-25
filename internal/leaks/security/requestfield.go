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
	// fillsFromRequest matches the methods that fill a struct from a request.
	fillsFromRequest = engine.NewFuncSet(map[string]string{
		"(*github.com/gin-gonic/gin.Context)": "Bind BindJSON BindQuery BindWith ShouldBind ShouldBindJSON ShouldBindQuery " +
			"ShouldBindWith ShouldBindBodyWith ShouldBindBodyWithJSON",
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)": "Bind",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx)":           "BodyParser QueryParser",
		"(*github.com/gofiber/fiber/v3.Bind)":                                          "Body JSON Form Query All",
	})
	readsAll = engine.NewFuncSet(map[string]string{"io io/ioutil": "ReadAll"})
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
	for _, ref := range *field.variable.Referrers() {
		wrapped, ok := ref.(*ssa.MakeInterface)
		if !ok {
			continue
		}
		for _, ref := range *wrapped.Referrers() {
			if fill, ok := ref.(*ssa.Call); ok && fillsStruct(fill) && engine.Dominates(fill, load) {
				field.fill = fill
				return field, true
			}
		}
	}
	return requestField{}, false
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

// fillsStruct reports whether call fills a struct from a request.
func fillsStruct(call *ssa.Call) bool {
	name := inspect.CalleeName(call)
	switch name {
	case "(*encoding/json.Decoder).Decode":
		decoder, ok := engine.Origin(call.Call.Args[0]).(*ssa.Call)
		return ok && inspect.CalleeName(decoder) == "encoding/json.NewDecoder" && isRequestBody(inspect.ArgsOf(&decoder.Call)[0])
	case "encoding/json.Unmarshal":
		data, ok := engine.Origin(call.Call.Args[0]).(*ssa.Extract)
		if !ok {
			return false
		}
		read, ok := data.Tuple.(*ssa.Call)
		return ok && readsAll.HasFunc(inspect.CalleeOf(&read.Call)) && isRequestBody(inspect.ArgsOf(&read.Call)[0])
	}
	return fillsFromRequest.Has(name)
}

// isRequestBody reports whether v is the field Body of an http.Request, optionally wrapped in
// http.MaxBytesReader, io.LimitReader, or io.NopCloser.
func isRequestBody(v ssa.Value) bool {
	for range engine.MaxSteps {
		v = inspect.MadeFrom(v)
		call, ok := v.(*ssa.Call)
		if !ok {
			break
		}
		switch inspect.CalleeName(call) {
		case "net/http.MaxBytesReader":
			if len(call.Call.Args) > 1 {
				v = call.Call.Args[1]
				continue
			}
		case "io.LimitReader", "io.NopCloser", "io/ioutil.NopCloser":
			if len(call.Call.Args) > 0 {
				v = call.Call.Args[0]
				continue
			}
		}
		break
	}
	load, ok := v.(*ssa.UnOp)
	if !ok {
		return false
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok || !strings.HasSuffix(addr.X.Type().String(), "net/http.Request") {
		return false
	}
	field, ok := engine.FieldVar(addr)
	return ok && field.Name() == "Body"
}

// examinesField reports whether the code possibly examines or changes the text of field. Other code that gets the full
// struct, such as a method Validate, can also examine it.
func (f requestFlow) examinesField(field requestField) bool {
	return f.examinesPart(field, field.variable, field.path)
}

// examinesPart is examinesField for the struct at the address addr. path selects the field in this struct.
func (f requestFlow) examinesPart(field requestField, addr ssa.Value, path []int) bool {
	return slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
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
				return (!ok || !fillsStruct(call)) && (inspect.VariadicCall(ref) == nil || canRefuse(inspect.VariadicCall(ref)))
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
