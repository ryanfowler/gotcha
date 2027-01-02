package outcome

import (
	"cmp"
	"go/constant"
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A rule looks at the code of a defect, and often not at the conditions around it. No run gets to this code if the conditions exclude each
// other:
//
//	if n > 10 {
//		if n < 5 {
//			mu.Unlock()
//			mu.Unlock()
//
// The code then has no defect. Each module thus gives its findings to WithRun.

// WithRun returns the findings whose code a run possibly gets to; see Runs. A finding gets an assumption if two conditions around its code
// possibly exclude each other. This is also for a finding that is not proven: the whole program can answer its other assumptions later. A nil r
// is correct, and knows no dead code.
func WithRun[F any, P interface {
	*F
	Report() *report.Finding
}](r *Results, findings []F) []F {
	if r == nil {
		return findings
	}
	kept := findings[:0]
	for _, found := range findings {
		f := P(&found).Report()
		conflict, runs := r.runToPos(f.Pos)
		if !runs {
			continue
		}
		if conflict != nil {
			f.Assume(Doubt(r.pass.Fset, conflict))
		}
		kept = append(kept, found)
	}
	clear(findings[len(kept):])
	return kept
}

// Runs reports whether a run possibly gets to instr. It is false for dead code: the conditions around instr exclude each other, the package
// never gives one of them the necessary result, or all the calls of the function are dead code.
func (r *Results) Runs(instr ssa.Instruction) bool {
	_, runs := r.runTo(instr)
	return runs
}

type blockRun struct {
	conflict *Open
	runs     bool
	stop     bool // do not examine callers (ignored files can call the function)
}

// blockRuns reports whether a run of the function of b possibly gets to b, and whether an earlier condition possibly excludes a later one.
func (r *Results) blockRuns(b *ssa.BasicBlock) blockRun {
	if known, ok := r.runs.Load(b); ok {
		return known.(blockRun)
	}
	instr := b.Instrs[0]
	doubt, found := r.DoubtAt(instr)
	if doubt != "" {
		// DoubtAt stops at the first condition with a doubt. A later condition can exclude the run.
		_, found = r.newSources().wayInto(nil, instr, nil, nil)
	}
	res := blockRun{runs: found}
	if found {
		if res.conflict = r.conflictAround(instr); res.conflict == nil {
			res.conflict = r.startAround(instr)
		}
	} else if needed := r.otherBuild(instr); needed != nil {
		res = blockRun{conflict: needed, runs: true, stop: true}
	} else if r.hasOtherFiles() {
		// The code for a different platform can call the function, or give the condition a different value.
		engine.VisitConditions(instr, func(branch *ssa.If, holds bool) bool {
			res.conflict = &Open{Branch: branch, Holds: holds}
			return false
		})
		res.runs, res.stop = res.conflict != nil, true
	}
	r.runs.Store(b, res)
	return res
}

// runTo is Runs for instr. conflict is a condition that an earlier one possibly excludes in each run to instr, or nil; see conflictAround.
func (r *Results) runTo(instr ssa.Instruction) (conflict *Open, runs bool) {
	here := r.blockRuns(instr.Block())
	if !here.runs || here.stop {
		return here.conflict, here.runs
	}
	before, runs := r.callersRun(instr.Parent())
	if !runs {
		return nil, false
	}
	return cmp.Or(here.conflict, before), true
}

// callersRun reports whether a chain of calls with a run leads to fn. It looks for a chain without a conflict first, and then for any chain.
func (r *Results) callersRun(fn *ssa.Function) (conflict *Open, runs bool) {
	if _, ok, _ := r.searchCallers(fn, false); ok {
		return nil, true
	}
	conflict, ok, sawDead := r.searchCallers(fn, true)
	if !ok && !sawDead {
		return nil, true // callers only call each other, with no known entry
	}
	return conflict, ok
}

func (r *Results) searchCallers(start *ssa.Function, allowConflict bool) (conflict *Open, runs, sawDead bool) {
	seen := make(map[*ssa.Function]bool)
	var visit func(fn *ssa.Function) (*Open, bool)
	visit = func(fn *ssa.Function) (*Open, bool) {
		if seen[fn] {
			return nil, false
		}
		uses := usesInParent(fn)
		if fn.Parent() == nil {
			calls, known := r.prog.CallsOf(fn)
			if !known {
				return nil, true
			}
			for _, call := range calls {
				uses = append(uses, call)
			}
		}
		if len(uses) == 0 {
			return nil, true
		}
		seen[fn] = true
		for _, use := range uses {
			here := r.blockRuns(use.Block())
			if !here.runs {
				sawDead = true
				continue
			}
			if !allowConflict && here.conflict != nil {
				continue
			}
			if here.stop {
				return here.conflict, true
			}
			if before, ok := visit(use.Parent()); ok {
				return cmp.Or(here.conflict, before), true
			}
		}
		return nil, false
	}
	conflict, runs = visit(start)
	return conflict, runs, sawDead
}

// otherBuild returns a condition that has the same result in each run of this build, if each way to instr needs the other result, or nil:
//
//	if runtime.GOOS == "windows" {
//
// The code is dead here, but a different platform, word size, or build tag, or a switch for tests can give the other result.
func (r *Results) otherBuild(instr ssa.Instruction) (needed *Open) {
	entry := instr.Parent().Blocks[0].Instrs[0]
	never := func(ssa.Instruction) bool { return false }
	if engine.Reaches(entry, instr, never, func(from, to *ssa.BasicBlock) bool {
		branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
		if !ok || from.Succs[0] == from.Succs[1] {
			return false
		}
		value, known := r.inThisBuild(branch.Cond)
		if !known || value == (to == from.Succs[0]) {
			return false
		}
		if needed == nil && (to == instr.Block() || engine.Reaches(to.Instrs[0], instr, never, nil)) {
			needed = &Open{Branch: branch, Holds: !value}
		}
		return true
	}) {
		return nil
	}
	return needed
}

// inThisBuild returns the result of cond if it is a constant, a comparison of two constants, a package variable that always has the same
// value, or a call of a function that only returns such a value. A constant condition always has a value: ssa.NewConst makes the zero value of
// a type parameter T ~bool false, not nil.
func (r *Results) inThisBuild(cond ssa.Value) (value, known bool) {
	cond, isTrue := engine.PeelNot(cond, true)
	switch x := cond.(type) {
	case *ssa.Const:
		value, known = constant.BoolVal(x.Value), true
	case *ssa.BinOp: // a case of switch runtime.GOOS
		left, ok := x.X.(*ssa.Const)
		right, both := x.Y.(*ssa.Const)
		if ok && both && left.Value != nil && right.Value != nil {
			value, known = constant.Compare(left.Value, x.Op, right.Value), true
		}
	case *ssa.UnOp:
		if _, ok := x.X.(*ssa.Global); ok {
			value, known = r.prog.Settled(x)
		}
	case *ssa.Call:
		if fn := x.Call.StaticCallee(); fn != nil && len(fn.Blocks) == 1 {
			if ret, ok := fn.Blocks[0].Instrs[len(fn.Blocks[0].Instrs)-1].(*ssa.Return); ok {
				result, ok := ret.Results[0].(*ssa.Const)
				if known = ok; ok {
					value = constant.BoolVal(result.Value)
				}
			}
		}
	}
	return value == isTrue, known
}

// runToPos is runTo for the code at pos. It knows no dead code if no instruction has this position.
func (r *Results) runToPos(pos token.Pos) (conflict *Open, runs bool) {
	hasCode := false
	for _, fn := range r.prog.Funcs {
		if syntax := r.prog.SyntaxOf(fn); syntax == nil || pos < syntax.Pos() || syntax.End() <= pos {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if instr.Pos() != pos {
					continue
				}
				hasCode = true
				open, found := r.runTo(instr)
				if found && open == nil {
					return nil, true
				}
				if found {
					conflict, runs = open, true
				}
				break
			}
		}
	}
	return conflict, runs || !hasCode
}

// conflictAround returns a condition around instr that an earlier one possibly excludes, or nil:
//
//	if s.level == 1 {
//		if s.level == 2 { // only if other code changes the level at this time
//
// There is no conflict if the code itself sets the level to 2 before the second condition.
func (r *Results) conflictAround(instr ssa.Instruction) (conflict *Open) {
	var later []Open
	engine.VisitEntryConditions(instr, func(branch *ssa.If, holds bool) bool {
		for _, other := range later {
			earlier, needed := premiseOf(branch.Cond, holds), premiseOf(other.Branch.Cond, other.Holds)
			if contradict(earlier, needed) && !setsAfter(branch, needed) && !r.newSources().areSeparate(earlier.v, needed.v) {
				conflict = &other
				return false
			}
		}
		later = append(later, Open{Branch: branch, Holds: holds})
		return true
	})
	return conflict
}

// setsAfter reports whether the code sets the place that needed reads to a constant with the necessary value, on each way from branch to the
// read. Each other store after branch must do the same.
func setsAfter(branch *ssa.If, needed premise) bool {
	load, ok := needed.v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	isSet := false
	for _, b := range branch.Parent().Blocks {
		for _, instr := range b.Instrs {
			store, ok := instr.(*ssa.Store)
			if !ok || !branch.Block().Dominates(b) || !possiblySame(store.Addr, load.X) {
				continue
			}
			if value, ok := store.Val.(*ssa.Const); !ok || fits(value.Value, needed.want) != Possible {
				return false
			}
			isSet = isSet || sameExpression(store.Addr, load.X) && engine.Dominates(store, load)
		}
	}
	return isSet
}

// usesInParent returns the instructions that create the function literal fn. The result is empty for a different function.
func usesInParent(fn *ssa.Function) (uses []ssa.Instruction) {
	if fn.Parent() == nil {
		return nil
	}
	for _, b := range fn.Parent().Blocks {
		for _, instr := range b.Instrs {
			if slices.ContainsFunc(instr.Operands(nil), func(v *ssa.Value) bool { return *v == fn }) {
				uses = append(uses, instr)
			}
		}
	}
	return uses
}
