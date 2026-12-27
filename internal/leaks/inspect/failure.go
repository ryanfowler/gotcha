package inspect

import (
	"go/types"
	"reflect"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/outcome"
)

// FailureAnalyzer finds what the errors of functions tell: which functions give nil for their first result when they
// give an error, and which functions never give an error. It exports a fact for each of them, so that the leaks module
// also knows the functions of other packages. The checks read its result through GivesNilWithError and ImpossibleEdges.
var FailureAnalyzer = &analysis.Analyzer{
	Name:       "gotchafailures",
	Doc:        "finds the functions whose first result is nil if they give an error, and those that never give an error",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.NilWithError), new(facts.NeverFails)},
	ResultType: reflect.TypeFor[*failures](),
	Run: func(pass *analysis.Pass) (any, error) {
		f := &failures{pass: pass, givesNil: make(map[*ssa.Function]bool), never: make(map[*ssa.Function]bool)}
		for _, fn := range pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs {
			obj, ok := fn.Object().(*types.Func)
			exports := ok && obj.Origin() == obj
			if f.nilWithError(fn) && exports {
				pass.ExportObjectFact(obj, new(facts.NilWithError))
			}
			if f.neverFails(fn) && exports {
				pass.ExportObjectFact(obj, new(facts.NeverFails))
			}
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if call, ok := instr.(*ssa.Call); ok && call.Call.StaticCallee() != nil {
						f.nilWithError(call.Call.StaticCallee())
						f.neverFails(call.Call.StaticCallee())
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

// ImpossibleEdges returns the edges that fn never takes, because they need the error of a function that never fails:
//
//	if _, err := rand.Read(key); err != nil {
//		return err // crypto/rand stops the program instead
//	}
func (c *Checker) ImpossibleEdges(fn *ssa.Function) []Edge {
	return c.Pass.ResultOf[FailureAnalyzer].(*failures).impossibleEdges(fn)
}

// Outcomes returns the answers about the branches that a run surely takes.
func (c *Checker) Outcomes() *outcome.Results {
	return c.Pass.ResultOf[outcome.Analyzer].(*outcome.Results)
}

// failures has the answers for each function that a package has or calls.
type failures struct {
	pass     *analysis.Pass
	givesNil map[*ssa.Function]bool // the first result is nil when the function gives an error
	never    map[*ssa.Function]bool // the function never gives an error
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
		if ChangesAfterReturn(ret, 0) || ChangesAfterReturn(ret, len(ret.Results)-1) {
			return false
		}
		value, err := engine.ReturnedValue(ret, 0), engine.ReturnedValue(ret, len(ret.Results)-1)
		if engine.IsNilConst(err) {
			continue
		}
		if !engine.IsNilConst(value) && !f.givesBoth(value, err) {
			return false
		}
		fails = true
	}
	f.givesNil[fn] = fails
	return fails
}

// neverFails reports whether the last result of fn is an error that is always nil. A function that never returns has no
// such result.
func (f *failures) neverFails(fn *ssa.Function) bool {
	if never, ok := f.never[fn]; ok {
		return never
	}
	f.never[fn] = false // for a function that calls itself
	if results := fn.Signature.Results(); results.Len() == 0 || !IsError(results.At(results.Len()-1).Type()) {
		return false
	}
	if known, isForeign := f.imported(fn, new(facts.NeverFails)); isForeign {
		f.never[fn] = known
		return known
	}
	if len(fn.Blocks) == 0 {
		return false
	}
	// A recovered panic continues at the block Recover, which no other block leads to.
	work := []*ssa.BasicBlock{fn.Blocks[0]}
	if fn.Recover != nil {
		work = append(work, fn.Recover)
	}
	impossible := f.impossibleEdges(fn)
	seen := make(map[*ssa.BasicBlock]bool)
	returns := false
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[b] {
			continue
		}
		seen[b] = true
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok {
			if last := len(ret.Results) - 1; !keepsResult(ret, last) || !f.isNil(engine.ReturnedValue(ret, last)) {
				return false
			}
			returns = returns || b != fn.Recover
		}
		for _, succ := range b.Succs {
			if !engine.Excluded(succ) && !slices.Contains(impossible, Edge{b, succ}) {
				work = append(work, succ)
			}
		}
	}
	f.never[fn] = returns
	return returns
}

// keepsResult reports whether no deferred call can change the result i of ret, also one that gets its address.
func keepsResult(ret *ssa.Return, i int) bool {
	load, ok := ret.Results[i].(*ssa.UnOp)
	if !ok {
		return true
	}
	variable, ok := load.X.(*ssa.Alloc)
	return ok && ownVariable(variable)
}

// ownVariable reports whether only the function that declares the variable changes it.
func ownVariable(variable *ssa.Alloc) bool {
	return !slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.Store:
			return x.Addr != variable
		case *ssa.MakeClosure:
			return !engine.OnlyReads(x, variable)
		}
		return !engine.OnlyLoads(ref)
	})
}

// isNil reports whether the error err is always nil: it is the constant nil, the error of a function that never fails,
// or a variable that gets no other value.
func (f *failures) isNil(err ssa.Value) bool {
	if engine.IsNilConst(err) {
		return true
	}
	if load, ok := err.(*ssa.UnOp); ok {
		variable, ok := load.X.(*ssa.Alloc)
		return ok && ownVariable(variable) && !slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			return ok && !engine.IsNilConst(store.Val) && !f.isErrorOfSuccess(store.Val)
		})
	}
	return f.isErrorOfSuccess(err)
}

// isErrorOfSuccess reports whether v is the error of a call of a function that never fails.
func (f *failures) isErrorOfSuccess(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	if x, isExtract := v.(*ssa.Extract); isExtract && x.Index == x.Tuple.Type().(*types.Tuple).Len()-1 {
		call, ok = x.Tuple.(*ssa.Call)
	}
	return ok && call.Call.StaticCallee() != nil && f.neverFails(call.Call.StaticCallee())
}

func (f *failures) impossibleEdges(fn *ssa.Function) []Edge {
	var edges []Edge
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if v, ok := instr.(ssa.Value); ok && f.isErrorOfSuccess(v) {
				edges = append(edges, NilCheckEdges(v, false)...)
			}
		}
	}
	return edges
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

// ChangesAfterReturn reports whether a deferred closure can change the result i of ret.
func ChangesAfterReturn(ret *ssa.Return, i int) bool {
	load, ok := ret.Results[i].(*ssa.UnOp)
	if !ok {
		return false
	}
	variable, ok := load.X.(*ssa.Alloc)
	return ok && slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		closure, ok := ref.(*ssa.MakeClosure)
		return ok && !engine.OnlyReads(closure, variable)
	})
}
