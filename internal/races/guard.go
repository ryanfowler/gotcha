package races

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// guard is a condition that has one known result whenever an instruction
// runs, because the instruction is in one branch of an if statement.
type guard struct {
	cond  ssa.Value
	holds bool
	// loop is true if the condition only decides whether a loop that
	// contains the instruction goes on.
	loop bool
}

// visitGuards calls yield for each condition that controls instr, stopping
// early if yield returns false. It avoids allocating a slice.
func visitGuards(instr ssa.Instruction, yield func(guard) bool) {
	engine.VisitConditions(instr, func(branch *ssa.If, holds bool) bool {
		pred := branch.Block()
		g := guard{cond: branch.Cond, holds: holds}
		for _, p := range pred.Preds {
			if pred.Dominates(p) {
				g.loop = true
				break
			}
		}
		for {
			not, ok := g.cond.(*ssa.UnOp)
			if !ok || not.Op != token.NOT {
				break
			}
			g.cond, g.holds = not.X, !g.holds
		}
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

// neverReturns reports whether a call ends the process or the goroutine.
func neverReturns(call *ssa.Call) bool {
	obj := call.Call.Method
	if callee := call.Call.StaticCallee(); callee != nil {
		obj, _ = callee.Object().(*types.Func)
	}
	if obj == nil || obj.Pkg() == nil {
		return false
	}
	name := obj.Name()
	switch obj.Pkg().Path() {
	case "os":
		return name == "Exit"
	case "runtime":
		return name == "Goexit"
	case "log":
		return strings.HasPrefix(name, "Fatal")
	case "testing":
		switch name {
		case "FailNow", "Fatal", "Fatalf", "Skip", "SkipNow", "Skipf":
			return true
		}
	}
	return false
}

// withGuards returns the accesses of a goroutine body, each with the
// memory that decides whether it runs: the variables and fields that
// the conditions around it load.
//
// An access under a condition is evidence only if the condition can hold.
// The function that starts the goroutine can make it false for all time:
//
//	s.closed = true
//	go func() {
//		if !s.closed {
//			s.n++
//		}
//	}()
//
// See checker.decided.
func (c *checker) withGuards(body *summary, accesses []access) []access {
	locator := c.locatorFor(body.ctx)
	found := make(map[*ssa.BasicBlock][]engine.Location)
	var out []access
	for i, a := range accesses {
		if a.at == nil || a.at.Parent() != body.fn || a.at.Block().Index == 0 {
			continue // the entry block has no condition
		}
		locs, ok := found[a.at.Block()]
		if !ok {
			visitGuards(a.at, func(g guard) bool {
				if g.loop || g.comparesToNil(c.stable) || g.isSelect() {
					return true
				}
				for _, source := range engine.Sources(g.cond) {
					if load, ok := source.(*ssa.UnOp); ok && isLoad(load) {
						if l, ok := locator.Locate(load.X); ok {
							locs = append(locs, l)
						}
					}
				}
				return true
			})
			found[a.at.Block()] = locs
		}
		if len(locs) == 0 {
			continue
		}
		if out == nil {
			out = slices.Clone(accesses)
		}
		out[i].guards = append(slices.Clip(out[i].guards), locs...)
	}
	if out == nil {
		return accesses
	}
	return out
}

// movedGuards returns the guards of an access from the view of a caller.
// It drops a location that the caller cannot name.
func movedGuards(guards []engine.Location, move func(engine.Location) (engine.Location, bool)) []engine.Location {
	var out []engine.Location
	for _, l := range guards {
		if l, ok := move(l); ok {
			out = append(out, l)
		}
	}
	return out
}

// decided reports whether the function of s writes, before it starts the
// goroutine g, memory that decides whether the access x of g runs. The
// function can then know that x does not run, so x is no evidence.
func (c *checker) decided(s *summary, g spawn, x access) bool {
	for _, l := range x.guards {
		for _, w := range s.accesses {
			if w.write && w.use == useMemory && w.loc.Overlaps(l) && (w.at == g.at || engine.MayPrecede(w.at, g.at, nil)) {
				return true
			}
		}
	}
	return false
}
