package races

import (
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// guard is a condition that has one known result whenever an instruction
// runs, because the instruction is in one branch of an if statement.
type guard struct {
	branch *ssa.If
	cond   ssa.Value // without the ! operators of the branch
	holds  bool
	taken  bool // the result of the branch itself
	// loop is true if the condition only decides whether a loop that
	// contains the instruction goes on.
	loop bool
	// after is true if the condition belongs to a loop that ends before
	// the instruction runs.
	after bool
}

// visitGuards calls yield for each condition that controls instr, stopping
// early if yield returns false. It avoids allocating a slice.
func visitGuards(instr ssa.Instruction, yield func(guard) bool) {
	var after func(ssa.Instruction) bool // see engine.After
	engine.VisitConditions(instr, func(branch *ssa.If, holds bool) bool {
		pred := branch.Block()
		g := guard{branch: branch, cond: branch.Cond, holds: holds, taken: holds}
		for _, p := range pred.Preds {
			if pred.Dominates(p) {
				g.loop = true
				if after == nil {
					after = engine.After(instr)
				}
				g.after = !after(branch)
				break
			}
		}
		g.cond, g.holds = engine.PeelNot(g.cond, g.holds)
		return yield(g)
	})
}

// hasGuards reports whether any branch condition controls instr.
func hasGuards(instr ssa.Instruction) bool {
	found := false
	visitGuards(instr, func(guard) bool {
		found = true
		return false
	})
	return found
}

// guards returns the conditions that control an instruction.
func guards(instr ssa.Instruction) []guard {
	var out []guard
	visitGuards(instr, func(g guard) bool {
		out = append(out, g)
		return true
	})
	return out
}

// comparesToNil reports whether the condition compares a value that the
// function got or computed to nil. Such a check rejects a missing
// argument or an error. A check of a value in memory is different: it
// asks about the state of the program.
func (g guard) comparesToNil(stable func(ssa.Value) bool) bool {
	cond, ok := g.cond.(*ssa.BinOp)
	if !ok || (cond.Op != token.EQL && cond.Op != token.NEQ) {
		return false
	}
	value, k := cond.X, cond.Y
	if _, ok := value.(*ssa.Const); ok {
		value, k = k, value
	}
	c, ok := k.(*ssa.Const)
	if !ok || c.Value != nil {
		return false
	}
	if load, ok := value.(*ssa.UnOp); ok && isLoad(load) {
		if _, local := load.X.(*ssa.Alloc); local {
			return true // a parameter or variable that a closure uses too
		}
		return stable != nil && stable(load.X)
	}
	return true
}

// comparedValue returns the value that the condition compares to a
// constant that is not nil.
func (g guard) comparedValue() (ssa.Value, bool) {
	if g.isSelect() {
		return nil, false
	}
	cond, ok := g.cond.(*ssa.BinOp)
	if !ok || (cond.Op != token.EQL && cond.Op != token.NEQ) {
		return nil, false
	}
	value, k := cond.X, cond.Y
	if _, ok := value.(*ssa.Const); ok {
		value, k = k, value
	}
	c, ok := k.(*ssa.Const)
	if !ok || c.Value == nil || c.Value.Kind() == constant.Bool {
		return nil, false
	}
	return value, true
}

// isFlag reports whether the condition is a local boolean variable that
// the code sets on some paths, as in "if !started { go f() }".
func (g guard) isFlag() bool {
	phi, ok := g.cond.(*ssa.Phi)
	if !ok {
		return false
	}
	for _, edge := range phi.Edges {
		if _, ok := edge.(*ssa.Const); ok {
			return true
		}
	}
	return false
}

// dependsOnState reports whether instr runs only in some states of the
// program that the analysis does not follow, such as a debug mode or a
// lazy initialization. An access in a callee that depends on the state
// is no evidence: the caller can know that the state excludes it.
func dependsOnState(instr ssa.Instruction, stable func(ssa.Value) bool) bool {
	depends := false
	visitGuards(instr, func(g guard) bool {
		if !g.loop && !g.comparesToNil(stable) && !g.isSelect() {
			depends = true
			return false
		}
		return true
	})
	return depends
}

// exclude reports whether two instructions of one function cannot run in
// the same call, as far as their conditions tell: they need opposite
// results of one condition, or a flag controls the later one.
func exclude(first, later ssa.Instruction) bool {
	if first == later {
		return false
	}
	before := make(map[ssa.Value]bool)
	for _, g := range guards(first) {
		if !g.loop {
			before[g.cond] = g.holds
		}
	}
	for _, g := range guards(later) {
		if g.loop {
			continue
		}
		if holds, both := before[g.cond]; (both && holds != g.holds) || (!both && g.isFlag()) {
			return true
		}
	}
	return false
}

// isSelect reports whether the condition chooses a case of a select
// statement. The flow knows when a case can run; see chosen.
func (g guard) isSelect() bool {
	cond, ok := g.cond.(*ssa.BinOp)
	if !ok {
		return false
	}
	index, ok := cond.X.(*ssa.Extract)
	if !ok || index.Index != 0 {
		return false
	}
	_, ok = index.Tuple.(*ssa.Select)
	return ok
}

func isLoad(v ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	return ok && load.Op == token.MUL
}

// endsGoroutine reports whether a call ends the process or the goroutine
// without a panic. engine.Program.NeverReturns answers a different question: it
// is also true for a panic, which the program can recover from, for a loop
// without an end, and for a function of the program that makes such a call.
func endsGoroutine(call *ssa.Call) bool {
	if skipsDefers(call) {
		return true
	}
	obj := calleeObject(&call.Call)
	if obj == nil || obj.Pkg() == nil {
		return false
	}
	switch obj.Pkg().Path() {
	case "runtime":
		return obj.Name() == "Goexit"
	case "testing":
		switch obj.Name() {
		case "FailNow", "Fatal", "Fatalf", "Skip", "SkipNow", "Skipf":
			return true
		}
	}
	return false
}

// calleeObject returns the declared function or the interface method that a call
// names, or nil. Unlike calledFunc, it knows the method of a method value.
func calleeObject(common *ssa.CallCommon) *types.Func {
	if callee := common.StaticCallee(); callee != nil {
		fn, _ := callee.Object().(*types.Func)
		return fn
	}
	return common.Method
}
