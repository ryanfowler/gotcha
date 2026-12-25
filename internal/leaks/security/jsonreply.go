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
	sendsJSON = inspect.NewFuncSet(map[string]string{
		"(*encoding/json.Encoder)":            "Encode",
		"(*github.com/gin-gonic/gin.Context)": "JSON IndentedJSON PureJSON SecureJSON AsciiJSON AbortWithStatusJSON",
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)":                         "JSON JSONPretty",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "JSON",
	})
	makesJSON = inspect.NewFuncSet(map[string]string{"encoding/json": "Marshal MarshalIndent"})
)

// jsonReplies tells which functions send a parameter as JSON.
type jsonReplies struct {
	pass  *analysis.Pass
	known map[*types.Func]*facts.JSONReply // the functions of this package
}

// find fills known for funcs. A function can call a function that comes later, so the search continues until it finds no
// new function.
func (j *jsonReplies) find(funcs []*ssa.Function) {
	for found := true; found; {
		found = false
		for _, fn := range funcs {
			obj, ok := fn.Object().(*types.Func)
			if !ok || j.known[obj.Origin()] != nil || !takesAny(fn.Signature) {
				continue
			}
			if param := j.sentParameter(fn); param >= 0 {
				j.known[obj.Origin()], found = &facts.JSONReply{Param: param}, true
			}
		}
	}
}

// sentParameter returns the index of the parameter that fn sends as JSON, without the receiver, or -1.
func (j *jsonReplies) sentParameter(fn *ssa.Function) int {
	receivers := len(fn.Params) - fn.Signature.Params().Len()
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			for _, part := range partsOf(j.sentBy(call)) {
				param, ok := inspect.MadeFrom(part).(*ssa.Parameter)
				if ok && param.Parent() == fn && types.IsInterface(param.Type()) {
					return slices.Index(fn.Params, param) - receivers
				}
			}
		}
	}
	return -1
}

// sentBy returns the value that call sends to a client as JSON, or nil.
func (j *jsonReplies) sentBy(call *ssa.Call) ssa.Value {
	callee := inspect.CalleeOf(&call.Call)
	switch {
	case callee == nil:
		return nil
	case engine.FuncIs(callee, "(*encoding/json.Encoder).Encode"):
		encoder, ok := engine.Origin(call.Call.Args[0]).(*ssa.Call)
		if !ok || inspect.CalleeName(encoder) != "encoding/json.NewEncoder" || !isReplyWriter(encoder.Call.Args[0]) {
			return nil
		}
		return call.Call.Args[1]
	case engine.FuncIs(callee, "(net/http.ResponseWriter).Write"):
		data, ok := engine.Origin(call.Call.Args[0]).(*ssa.Extract)
		if !ok {
			return nil
		}
		made, ok := data.Tuple.(*ssa.Call)
		if !ok || !makesJSON.HasFunc(inspect.CalleeOf(&made.Call)) {
			return nil
		}
		return made.Call.Args[0]
	case sendsJSON.HasFunc(callee):
		for i := range callee.Signature().Params().Len() {
			if arg := argumentOf(call, i); types.IsInterface(arg.Type()) {
				return arg
			}
		}
		return nil
	}
	if fact := j.of(callee); fact != nil {
		return argumentOf(call, fact.Param)
	}
	return nil
}

// sends reports whether fn sends a value as JSON, and thus does not change it.
func (j *jsonReplies) sends(fn *types.Func) bool {
	return sendsJSON.HasFunc(fn) || makesJSON.HasFunc(fn) || j.of(fn) != nil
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

// partsOf returns v, and the elements of the map or the struct that v is. v can be nil.
func partsOf(v ssa.Value) []ssa.Value {
	if v == nil {
		return nil
	}
	parts := []ssa.Value{v}
	made := inspect.MadeFrom(v)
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
		for _, ref := range *made.Referrers() {
			if field, ok := ref.(*ssa.FieldAddr); ok {
				parts = append(parts, inspect.StoredIn(field)...)
			}
		}
	}
	return parts
}
