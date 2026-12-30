package outcome

import (
	"cmp"
	"go/constant"
	"go/token"
	"slices"
	"strings"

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
	_, runs := r.runTo(instr, nil)
	return runs
}

// runTo is Runs for code to which the functions in through lead. conflict is a condition that an earlier one possibly excludes in each such
// run, or nil; see conflictAround.
func (r *Results) runTo(instr ssa.Instruction, through []*ssa.Function) (conflict *Open, runs bool) {
	doubt, found := r.DoubtAt(instr)
	if doubt != "" {
		// DoubtAt stops at the first condition with a doubt. A later condition can exclude the run.
		_, found = r.newSources().wayInto(nil, instr.Block().Instrs[0], nil, nil)
	}
	if found {
		conflict = conflictAround(instr)
	}
	if !found {
		if needed := r.otherBuild(instr); needed != nil {
			return needed, true
		}
	}
	if !found && slices.ContainsFunc(r.pass.IgnoredFiles, func(path string) bool { return !strings.HasSuffix(path, "_test.go") }) {
		// The code for a different platform can call the function, or give the condition a different value.
		engine.VisitConditions(instr, func(branch *ssa.If, holds bool) bool {
			conflict = &Open{Branch: branch, Holds: holds}
			return false
		})
		return conflict, conflict != nil
	}
	fn := instr.Parent()
	if !found || len(through) == maxChain || slices.Contains(through, fn) {
		return conflict, found
	}
	uses := usesInParent(fn)
	if fn.Parent() == nil {
		calls, known := r.prog.CallsOf(fn)
		if !known {
			return conflict, true
		}
		for _, call := range calls {
			uses = append(uses, call)
		}
	}
	if len(uses) == 0 {
		return conflict, true
	}
	through = append(slices.Clip(through), fn)
	var before *Open
	for _, use := range uses {
		open, found := r.runTo(use, through)
		if found && open == nil {
			return conflict, true
		}
		if found {
			before, runs = open, true
		}
	}
	return cmp.Or(conflict, before), runs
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
		if syntax := fn.Syntax(); syntax == nil || pos < syntax.Pos() || syntax.End() <= pos {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if instr.Pos() != pos {
					continue
				}
				hasCode = true
				open, found := r.runTo(instr, nil)
				if found && open == nil {
					return nil, true
				}
				if found {
					conflict, runs = open, true
				}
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
func conflictAround(instr ssa.Instruction) (conflict *Open) {
	var later []Open
	engine.VisitConditions(instr, func(branch *ssa.If, holds bool) bool {
		for _, other := range later {
			needed := premiseOf(other.Branch.Cond, other.Holds)
			if contradict(premiseOf(branch.Cond, holds), needed) && !setsAfter(branch, needed) {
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
			if !ok || !branch.Block().Dominates(b) || !sameExpression(store.Addr, load.X) {
				continue
			}
			if value, ok := store.Val.(*ssa.Const); !ok || fits(value.Value, needed.want) != Possible {
				return false
			}
			isSet = isSet || engine.Dominates(store, load)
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
