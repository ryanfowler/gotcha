package inspect

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// A function literal can examine a variable of the function around it:
//
//	if func() bool { return err != nil }() {
//		return err
//	}

// closureNilEdges returns the edges after which a call of a function literal shows that v is nil (wantNil=true) or not nil (wantNil=false).
// The literal must read v from a local variable, and nothing can change this variable between the store of v and the read.
func closureNilEdges(v ssa.Value, wantNil bool) []Edge {
	refs := v.Referrers()
	if refs == nil {
		return nil
	}
	var edges []Edge
	for _, ref := range *refs {
		store, ok := ref.(*ssa.Store)
		if !ok || store.Val != v {
			continue
		}
		variable, ok := store.Addr.(*ssa.Alloc)
		if !ok {
			continue
		}
		for _, ref := range *variable.Referrers() {
			closure, ok := ref.(*ssa.MakeClosure)
			if !ok || !isPredicate(closure.Fn.(*ssa.Function)) {
				continue
			}
			for _, use := range *closure.Referrers() {
				call, ok := use.(*ssa.Call)
				if !ok || call.Call.Value != closure || !engine.Dominates(store, call) || !keepsVariable(closure, variable) || AllocMutatedBetween(variable, store, call) {
					continue
				}
				for _, result := range []bool{false, true} {
					if resultShowsNil(closure, variable, result, wantNil) {
						edges = append(edges, BoolEdges(call, result)...)
					}
				}
			}
		}
	}
	return edges
}

// isPredicate reports whether fn gives only a bool, and always gives it with a return statement: it does not recover from a panic.
func isPredicate(fn *ssa.Function) bool {
	results := fn.Signature.Results()
	return results.Len() == 1 && IsBasic(results.At(0).Type(), types.IsBoolean) && len(fn.Blocks) > 0 && fn.Recover == nil
}

// keepsVariable reports whether the variable keeps its value while the closure runs.
func keepsVariable(closure *ssa.MakeClosure, variable *ssa.Alloc) bool {
	return engine.OnlyReads(closure, variable) && !engine.AnyInstr(closure.Fn.(*ssa.Function), engine.ChangesOf(variable))
}

// resultShowsNil reports whether each run of the closure that gives result finds that the variable is nil (wantNil=true) or not nil
// (wantNil=false). Thus a different condition in the closure can make one result useless, and not the other one:
//
//	func() bool { return strict && err != nil } // true shows that there is an error, but false shows nothing
func resultShowsNil(closure *ssa.MakeClosure, variable *ssa.Alloc, result, wantNil bool) bool {
	fn := closure.Fn.(*ssa.Function)
	var reads []ssa.Value
	var shown []Edge
	for i, captured := range closure.Bindings {
		if captured != variable {
			continue
		}
		for _, ref := range *fn.FreeVars[i].Referrers() {
			if read, ok := ref.(*ssa.UnOp); ok && read.Op == token.MUL {
				reads = append(reads, read)
				shown = append(shown, EqualEdges(read, wantNil, engine.IsNilConst)...)
			}
		}
	}
	// Follow each way through the literal. A way knows the fact after a step that shows it, or from the comparison that it returns.
	type place struct {
		from, to *ssa.BasicBlock
		known    bool
	}
	gives := false // whether a return statement possibly gives result
	seen := make(map[place]bool)
	work := []place{{to: fn.Blocks[0]}}
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[at] {
			continue
		}
		seen[at] = true
		for _, next := range at.to.Succs {
			work = append(work, place{at.to, next, at.known || slices.Contains(shown, Edge{at.to, next})})
		}
		ret, ok := at.to.Instrs[len(at.to.Instrs)-1].(*ssa.Return)
		if !ok {
			continue
		}
		value := ret.Results[0]
		if phi, ok := value.(*ssa.Phi); ok && phi.Block() == at.to {
			value = phi.Edges[slices.Index(at.to.Preds, at.from)]
		}
		if k, ok := value.(*ssa.Const); ok && constant.BoolVal(k.Value) != result {
			continue
		}
		fact, ok := FactOf(value, result)
		if !at.known && !(ok && fact.IsNilCheck() && fact.Holds == wantNil && slices.Contains(reads, fact.X)) {
			return false
		}
		gives = true
	}
	return gives
}
