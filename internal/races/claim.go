package races

import (
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// claims reports whether instr runs only for the goroutine that claims a
// piece of work first, as in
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
func (c *checker) claims(instr ssa.Instruction) bool {
	b := instr.Block()
	if b.Index == 0 {
		// Entry block has no predecessors, hence no controlling branch guards.
		return false
	}
	if claimed, ok := c.blockClaims[b]; ok {
		return claimed
	}
	fn := instr.Parent()
	claimed := false
	visitGuards(instr, func(g guard) bool {
		if g.loop || g.isSelect() {
			return true
		}
		for _, source := range engine.Sources(g.cond) {
			switch x := source.(type) {
			case *ssa.Call:
				if isExchange(x) {
					claimed = true
					return false
				}
			case *ssa.UnOp:
				if isLoad(x) && c.testAndSet(fn, x) {
					claimed = true
					return false
				}
			}
		}
		return true
	})
	if c.blockClaims == nil {
		c.blockClaims = make(map[*ssa.BasicBlock]bool)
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

// isExchange reports whether a call changes a value and returns the
// previous or the new one in one atomic step, so that each goroutine gets
// another result.
func isExchange(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return false
	}
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Pkg() == nil {
		return false
	}
	switch obj.Pkg().Path() {
	case "sync/atomic":
		for _, prefix := range []string{"CompareAndSwap", "Swap", "Add"} {
			if strings.HasPrefix(obj.Name(), prefix) {
				return true
			}
		}
	case "sync":
		switch obj.Name() {
		case "LoadOrStore", "LoadAndDelete", "CompareAndSwap", "CompareAndDelete", "Swap":
			return true
		}
	}
	return false
}
