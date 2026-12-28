package races

import (
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// claims tells whether instr runs only for the goroutine that claims a
// piece of work first; see engine.Program.Claimed. In the function of instr, it
// also knows these forms:
//
//	if !started.CompareAndSwap(false, true) { return }
//
// or
//
//	mu.Lock()
//	first := !started
//	started = true
//	mu.Unlock()
//	if first { ... }
//
// Several goroutines can run this code, and only one gets to instr.
func (c *checker) claims(instr ssa.Instruction) engine.Turn {
	b := instr.Block()
	if b.Index == 0 {
		// Entry block has no predecessors, hence no controlling branch guards.
		return engine.Turn{}
	}
	if claimed, ok := c.blockClaims[b]; ok {
		return claimed
	}
	fn := instr.Parent()
	claimed := c.prog.Claimed(instr)
	visitGuards(instr, func(g guard) bool {
		if g.loop || g.isSelect() {
			return true
		}
		for _, source := range engine.Sources(g.cond) {
			switch x := source.(type) {
			case *ssa.Call:
				if engine.IsExchange(&x.Call) {
					claimed = engine.Turn{Wait: engine.Waits}
					return false
				}
			case *ssa.UnOp:
				if isLoad(x) && c.testAndSet(fn, x) {
					claimed = engine.Turn{Wait: engine.Waits}
					return false
				}
			}
		}
		return true
	})
	if c.blockClaims == nil {
		c.blockClaims = make(map[*ssa.BasicBlock]engine.Turn)
	}
	c.blockClaims[b] = claimed
	return claimed
}

// testAndSet reports whether fn loads a value and then writes a new one to
// the same place, both under a lock.
func (c *checker) testAndSet(fn *ssa.Function, load *ssa.UnOp) bool {
	held := c.heldIn(fn)
	loadHeld := held[load]
	if len(loadHeld) == 0 {
		return false
	}
	place, ok := c.locator().Locate(load.X)
	if !ok {
		return false
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			store, ok := instr.(*ssa.Store)
			if !ok || !loadHeld.excludes(held[store]) {
				continue
			}
			if !engine.MayPrecede(load, store, nil) {
				continue
			}
			if at, ok := c.locator().Locate(store.Addr); ok && at.Same(place) {
				return true
			}
		}
	}
	return false
}
