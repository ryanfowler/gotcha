package errcheck

import (
	"go/types"
	"reflect"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// FailureAnalyzer finds the functions that give nil for their first result when they give an
// error. It exports a fact for each of them, so that the leaks module also knows the
// functions of other packages.
var FailureAnalyzer = &analysis.Analyzer{
	Name:       "gotchafailures",
	Doc:        "finds the functions whose first result is nil if they give an error",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.NilWithError)},
	ResultType: reflect.TypeFor[failures](),
	Run: func(pass *analysis.Pass) (any, error) {
		f := failures{}
		for _, fn := range pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs {
			if obj, ok := fn.Object().(*types.Func); ok && f.givesNil(pass, fn) && obj.Origin() == obj {
				pass.ExportObjectFact(obj, new(facts.NilWithError))
			}
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if call, ok := instr.(*ssa.Call); ok && call.Call.StaticCallee() != nil {
						f.givesNil(pass, call.Call.StaticCallee())
					}
				}
			}
		}
		return f, nil
	},
}

// failures tells for each function that a package has or calls if its first result is nil
// when it gives an error.
type failures map[*ssa.Function]bool

func (f failures) givesNil(pass *analysis.Pass, fn *ssa.Function) bool {
	if gives, ok := f[fn]; ok {
		return gives
	}
	f[fn] = false // for a function that calls itself
	if results := fn.Signature.Results(); results.Len() < 2 || !canBeNil(results.At(0).Type()) || !inspect.IsError(results.At(results.Len()-1).Type()) {
		return false
	}
	if obj, ok := fn.Object().(*types.Func); ok && obj.Pkg() != pass.Pkg {
		f[fn] = obj.Pkg() != nil && pass.ImportObjectFact(obj.Origin(), new(facts.NilWithError))
		return f[fn]
	}
	fails := false // fn has a return with an error
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover {
			continue
		}
		if capturesResult(ret.Results[0]) || capturesResult(ret.Results[len(ret.Results)-1]) {
			return false
		}
		value, err := engine.ReturnedValue(ret, 0), engine.ReturnedValue(ret, len(ret.Results)-1)
		if engine.IsNilConst(err) {
			continue
		}
		if !engine.IsNilConst(value) && !f.givesBoth(pass, value, err) {
			return false
		}
		fails = true
	}
	f[fn] = fails
	return fails
}

// capturesResult reports whether a function literal uses the variable of a named result. In a
// defer statement, the literal can change the result after the return statement.
func capturesResult(result ssa.Value) bool {
	load, ok := result.(*ssa.UnOp)
	if !ok {
		return false
	}
	variable, ok := load.X.(*ssa.Alloc)
	return ok && slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		literal, ok := ref.(*ssa.MakeClosure)
		return ok && !engine.ReadOnlyFreeVar(literal.Fn.(*ssa.Function).FreeVars[slices.Index(literal.Bindings, ssa.Value(variable))])
	})
}

// givesBoth reports whether value and err are the results of one call that gives nil with
// its error.
func (f failures) givesBoth(pass *analysis.Pass, value, err ssa.Value) bool {
	x, ok := value.(*ssa.Extract)
	y, ok2 := err.(*ssa.Extract)
	if !ok || !ok2 || x.Tuple != y.Tuple || x.Index != 0 || y.Index != x.Tuple.Type().(*types.Tuple).Len()-1 {
		return false
	}
	call, ok := x.Tuple.(*ssa.Call)
	return ok && call.Call.StaticCallee() != nil && f.givesNil(pass, call.Call.StaticCallee())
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
