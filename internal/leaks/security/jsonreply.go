package security

import (
	"go/token"
	"go/types"
	"reflect"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// JSONAnalyzer finds the functions that send a parameter to a client as JSON:
//
//	func success(c *gin.Context, data any) { c.JSON(200, gin.H{"data": data}) }
//
// It exports a fact for each of them, so that the rules also know the functions of other packages.
var JSONAnalyzer = &analysis.Analyzer{
	Name:       "gotchajson",
	Doc:        "finds the functions that send a parameter as JSON",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.JSONReply)},
	ResultType: reflect.TypeFor[*jsonReplies](),
	Run: func(pass *analysis.Pass) (any, error) {
		j := &jsonReplies{pass: pass, known: make(map[*types.Func]*facts.JSONReply)}
		j.find(pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs)
		for fn, fact := range j.known {
			pass.ExportObjectFact(fn, fact)
		}
		return j, nil
	},
}

var (
	// sendsJSON matches the methods that send a value as JSON. The value is their first argument with an interface type.
	sendsJSON = engine.NewFuncSet(map[string]string{
		"(*encoding/json.Encoder)":            "Encode",
		"(*github.com/gin-gonic/gin.Context)": "JSON IndentedJSON PureJSON SecureJSON AsciiJSON AbortWithStatusJSON",
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)":                         "JSON JSONPretty",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "JSON",
	})
	makesJSON = engine.NewFuncSet(map[string]string{"encoding/json": "Marshal MarshalIndent"})
)

// jsonReplies tells which functions send a parameter as JSON.
type jsonReplies struct {
	pass  *analysis.Pass
	known map[*types.Func]*facts.JSONReply // the functions of this package
}

// find fills known for funcs. A function can call a function that comes later, so the search continues until it finds
// nothing new.
func (j *jsonReplies) find(funcs []*ssa.Function) {
	engine.Repeat(funcs, func(fn *ssa.Function) bool {
		obj, ok := fn.Object().(*types.Func)
		if !ok || !takesAny(fn.Signature) {
			return false
		}
		fact, params := j.known[obj.Origin()], j.sentParameters(fn)
		if len(params) == 0 || fact != nil && len(params) <= len(fact.Params) {
			return false
		}
		j.known[obj.Origin()] = &facts.JSONReply{Params: params}
		return true
	})
}

// sentParameters returns the indices of the parameters that fn sends as JSON without a change.
func (j *jsonReplies) sentParameters(fn *ssa.Function) (indices []int) {
	var sent []ssa.Value
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if call, ok := instr.(*ssa.Call); ok {
				for _, part := range j.sentParts(call) {
					sent = append(sent, inspect.MadeFrom(part))
				}
			}
		}
	}
	receivers := len(fn.Params) - fn.Signature.Params().Len()
	for i, param := range fn.Params[receivers:] {
		if types.IsInterface(param.Type()) && slices.Contains(sent, ssa.Value(param)) && !j.possiblyChanges(param) {
			indices = append(indices, i)
		}
	}
	return indices
}

// possiblyChanges reports whether a function possibly changes the object in its parameter before it sends the object, as
// in this code:
//
//	if user, ok := data.(*User); ok { user.Password = "" }
func (j *jsonReplies) possiblyChanges(param *ssa.Parameter) bool {
	return slices.ContainsFunc(*param.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.TypeAssert:
			switch x.AssertedType.Underlying().(type) {
			case *types.Basic, *types.Struct:
				return false
			}
			return !inspect.IsError(x.AssertedType)
		case *ssa.Store: // a function literal gets the variable
			variable, ok := x.Addr.(*ssa.Alloc)
			return ok && slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
				_, ok := ref.(*ssa.MakeClosure)
				return ok
			})
		case ssa.CallInstruction:
			return j.givesToModule(x, param)
		}
		return false
	})
}

// givesToModule reports whether call gives v, an interface, to a function of the module that does not only send it as
// JSON. Such a function can change the object in v.
func (j *jsonReplies) givesToModule(call ssa.CallInstruction, v ssa.Value) bool {
	count := func(values []ssa.Value) (n int) {
		for _, value := range values {
			if value == v {
				n++
			}
		}
		return n
	}
	if send, ok := call.(*ssa.Call); ok {
		if sent := count(j.sentBy(send)); sent > 0 && sent == count(call.Common().Args) {
			return false
		}
	}
	callee := engine.CalleeOf(call.Common())
	if sendsJSON.HasFunc(callee) || makesJSON.HasFunc(callee) {
		return false
	}
	return callee == nil || callee.Pkg() != nil && inspect.InModule(j.pass, callee.Pkg())
}

// sentParts returns the values that call sends to a client as JSON, and the elements of the maps and the structs in them.
func (j *jsonReplies) sentParts(call *ssa.Call) (parts []ssa.Value) {
	for _, v := range j.sentBy(call) {
		parts = append(parts, partsOf(v)...)
	}
	return parts
}

// sentBy returns the values that call sends to a client as JSON.
func (j *jsonReplies) sentBy(call *ssa.Call) []ssa.Value {
	callee := engine.CalleeOf(&call.Call)
	switch {
	case callee == nil:
		return nil
	case engine.FuncIs(callee, "(*encoding/json.Encoder).Encode"):
		encoder, ok := engine.Origin(call.Call.Args[0]).(*ssa.Call)
		if !ok || inspect.CalleeName(encoder) != "encoding/json.NewEncoder" || !isReplyWriter(encoder.Call.Args[0]) {
			return nil
		}
		return call.Call.Args[1:]
	case engine.FuncIs(callee, "(net/http.ResponseWriter).Write"):
		data, ok := engine.Origin(inspect.ArgumentOf(call, 0)).(*ssa.Extract)
		if !ok {
			return nil
		}
		made, ok := data.Tuple.(*ssa.Call)
		if !ok || !makesJSON.HasFunc(engine.CalleeOf(&made.Call)) {
			return nil
		}
		return made.Call.Args[:1]
	case sendsJSON.HasFunc(callee):
		for i := range callee.Signature().Params().Len() {
			if arg := inspect.ArgumentOf(call, i); types.IsInterface(arg.Type()) {
				return []ssa.Value{arg}
			}
		}
		return nil
	}
	var sent []ssa.Value
	if fact := j.of(callee); fact != nil {
		for _, param := range fact.Params {
			sent = append(sent, inspect.ArgumentOf(call, param))
		}
	}
	return sent
}

// of returns the fact for fn, or nil.
func (j *jsonReplies) of(fn *types.Func) *facts.JSONReply {
	if fn == nil {
		return nil
	}
	fn = fn.Origin()
	if fact := j.known[fn]; fact != nil || fn.Pkg() == nil || fn.Pkg() == j.pass.Pkg || !takesAny(fn.Signature()) {
		return fact
	}
	if fact := new(facts.JSONReply); j.pass.ImportObjectFact(fn, fact) {
		return fact
	}
	return nil
}

func isReplyWriter(v ssa.Value) bool {
	return engine.TypeIs(inspect.MadeFrom(v).Type(), "net/http.ResponseWriter")
}

// partsOf returns v, and the elements of the map or the struct that v is.
func partsOf(v ssa.Value) []ssa.Value {
	parts := []ssa.Value{v}
	made := inspect.MadeFrom(v)
	valType := made.Type()
	if load, ok := made.(*ssa.UnOp); ok && load.Op == token.MUL {
		made = load.X
	}
	switch made := made.(type) {
	case *ssa.MakeMap:
		for _, use := range inspect.UsesOfObject(made) {
			if update, ok := use.(*ssa.MapUpdate); ok {
				parts = append(parts, update.Value)
			}
		}
	case *ssa.Alloc:
		if hasCustomJSON(valType) {
			return parts
		}
		for _, ref := range *made.Referrers() {
			if field, ok := ref.(*ssa.FieldAddr); ok && isJSONField(field) {
				parts = append(parts, inspect.StoredIn(field)...)
			}
		}
	}
	return parts
}

// hasCustomJSON reports whether encoding/json calls a custom marshaler on a value of type t.
func hasCustomJSON(t types.Type) bool {
	return inspect.HasMethod(t, "MarshalJSON", "MarshalText")
}

// isJSONField reports whether encoding/json can serialize the struct field referenced by addr.
func isJSONField(addr *ssa.FieldAddr) bool {
	st, ok := pointedTo(addr.X.Type()).Underlying().(*types.Struct)
	if !ok || addr.Field < 0 || addr.Field >= st.NumFields() {
		return false
	}
	field := st.Field(addr.Field)
	if !field.Exported() {
		if !field.Anonymous() {
			return false
		}
		if _, isStruct := pointedTo(field.Type()).Underlying().(*types.Struct); !isStruct {
			return false
		}
	}
	return reflect.StructTag(st.Tag(addr.Field)).Get("json") != "-"
}

// A replyEntry is a value with a name in a JSON object.
type replyEntry struct {
	name  string
	value ssa.Value
	at    ssa.Instruction // the instruction that puts the value into the object
}

// entriesOf returns the named values in the map or the struct that v is, and in the objects in it. It omits a field that
// gets more than one value, because the code possibly removes the first one before it sends the object.
func entriesOf(v ssa.Value, depth int) (entries []replyEntry) {
	add := func(name string, value ssa.Value, at ssa.Instruction) {
		entries = append(entries, replyEntry{name, value, at})
		if depth < 2 {
			entries = append(entries, entriesOf(value, depth+1)...)
		}
	}
	made := inspect.MadeFrom(v)
	valType := made.Type()
	if load, ok := made.(*ssa.UnOp); ok && load.Op == token.MUL {
		made = load.X
	}
	switch made := made.(type) {
	case *ssa.MakeMap:
		for _, use := range inspect.UsesOfObject(made) {
			if update, ok := use.(*ssa.MapUpdate); ok {
				if name, ok := inspect.StringConst(update.Key); ok {
					add(name, update.Value, update)
				}
			}
		}
	case *ssa.Alloc:
		if hasCustomJSON(valType) {
			return entries
		}
		stores := make(map[*types.Var][]*ssa.Store)
		var fields []*types.Var
		for _, ref := range *made.Referrers() {
			addr, ok := ref.(*ssa.FieldAddr)
			if !ok || !isJSONField(addr) {
				continue
			}
			field, ok := engine.FieldVar(addr)
			if !ok {
				continue
			}
			for _, use := range *addr.Referrers() {
				if store, ok := use.(*ssa.Store); ok && store.Addr == ssa.Value(addr) {
					fields, stores[field] = append(fields, field), append(stores[field], store)
				}
			}
		}
		for _, field := range fields {
			if list := stores[field]; len(list) == 1 {
				add(field.Name(), list[0].Val, list[0])
			}
		}
	}
	return entries
}
