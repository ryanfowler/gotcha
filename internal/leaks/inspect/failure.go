package inspect

import (
	"go/types"
	"reflect"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/outcome"
)

// FailureAnalyzer finds the functions that give nil for their first result when they give an error. It exports a fact for each of them, so
// that the leaks module also knows the functions of other packages. The checks read its result through GivesNilWithError.
var FailureAnalyzer = &analysis.Analyzer{
	Name:       "gotchafailures",
	Doc:        "finds the functions whose first result is nil if they give an error",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.NilWithError)},
	ResultType: reflect.TypeFor[*failures](),
	Run: func(pass *analysis.Pass) (any, error) {
		f := &failures{pass: pass, givesNil: make(map[*ssa.Function]bool)}
		for _, fn := range pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs {
			obj, ok := fn.Object().(*types.Func)
			exports := ok && obj.Origin() == obj
			if f.nilWithError(fn) && exports {
				pass.ExportObjectFact(obj, new(facts.NilWithError))
			}
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if call, ok := instr.(*ssa.Call); ok && call.Call.StaticCallee() != nil {
						f.nilWithError(call.Call.StaticCallee())
					}
				}
			}
		}
		return f, nil
	},
}

// GivesNilWithError reports whether the first result of fn is nil each time that fn gives an error.
func (c *Checker) GivesNilWithError(fn *ssa.Function) bool {
	return c.Pass.ResultOf[FailureAnalyzer].(*failures).givesNil[fn]
}

// Outcomes returns the answers about the branches that a run surely takes.
func (c *Checker) Outcomes() *outcome.Results {
	return c.Pass.ResultOf[outcome.Analyzer].(*outcome.Results)
}

// failures has the answers for each function that a package has or calls.
type failures struct {
	pass     *analysis.Pass
	givesNil map[*ssa.Function]bool // the first result is nil when the function gives an error
}

func (f *failures) nilWithError(fn *ssa.Function) bool {
	if gives, ok := f.givesNil[fn]; ok {
		return gives
	}
	f.givesNil[fn] = false // for a function that calls itself
	if results := fn.Signature.Results(); results.Len() < 2 || !canBeNil(results.At(0).Type()) || !IsError(results.At(results.Len()-1).Type()) {
		return false
	}
	if known, isForeign := f.imported(fn, new(facts.NilWithError)); isForeign {
		f.givesNil[fn] = known
		return known
	}
	fails := false // fn has a return with an error
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover {
			continue
		}
		if engine.ChangesAfterReturn(ret, 0) || engine.ChangesAfterReturn(ret, len(ret.Results)-1) {
			return false
		}
		value, err := engine.ReturnedValue(ret, 0), engine.ReturnedValue(ret, len(ret.Results)-1)
		if engine.IsNilConst(err) || NilSince(err, b) != nil {
			continue // this return gives no error
		}
		if !engine.IsNilConst(value) && !f.givesBoth(value, err) {
			return false
		}
		fails = true
	}
	f.givesNil[fn] = fails
	return fails
}

// imported reads the fact about a function of a different package. isForeign is false for a function of this package.
func (f *failures) imported(fn *ssa.Function, fact analysis.Fact) (known, isForeign bool) {
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj.Pkg() == f.pass.Pkg {
		return false, false
	}
	return obj.Pkg() != nil && f.pass.ImportObjectFact(obj.Origin(), fact), true
}

// givesBoth reports whether value and err are the results of one call that gives nil with
// its error.
func (f *failures) givesBoth(value, err ssa.Value) bool {
	x, ok := value.(*ssa.Extract)
	y, ok2 := err.(*ssa.Extract)
	if !ok || !ok2 || x.Tuple != y.Tuple || x.Index != 0 || y.Index != x.Tuple.Type().(*types.Tuple).Len()-1 {
		return false
	}
	call, ok := x.Tuple.(*ssa.Call)
	return ok && (GivesResponse(&call.Call) || call.Call.StaticCallee() != nil && f.nilWithError(call.Call.StaticCallee()))
}

// GivesResponse reports whether the call of a function or a method of net/http gives a response and an error. If the network fails, the response
// is nil.
func GivesResponse(call *ssa.CallCommon) bool {
	callee, results := engine.CalleeOf(call), call.Signature().Results()
	return callee != nil && callee.Pkg() != nil && callee.Pkg().Path() == "net/http" && results.Len() == 2 &&
		engine.PointsTo(results.At(0).Type(), "net/http.Response")
}

// canBeNil reports whether the use of a nil value of type t panics.
func canBeNil(t types.Type) bool {
	if _, ok := types.Unalias(t).(*types.TypeParam); ok {
		return false
	}
	switch t.Underlying().(type) {
	case *types.Pointer, *types.Interface:
		return true
	}
	return false
}
