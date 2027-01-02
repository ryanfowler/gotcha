package engine

import (
	"go/types"

	"golang.org/x/tools/go/ssa"
)

// InLoop reports whether instr can run again after it runs, in one run of its
// function.
func (p *Program) InLoop(instr ssa.Instruction) bool {
	return p.LoopBlocks(instr.Parent())[instr.Block()]
}

// LoopBlocks returns the blocks of fn that can run again after they run. It
// includes the blocks of loops that goto statements make. The program keeps the
// result, and the caller must not change it. Several analyzers can call
// LoopBlocks at the same time.
func (p *Program) LoopBlocks(fn *ssa.Function) map[*ssa.BasicBlock]bool {
	if known, ok := p.loops.Load(fn); ok {
		return known.(map[*ssa.BasicBlock]bool)
	}
	known, _ := p.loops.LoadOrStore(fn, loopBlocks(fn))
	return known.(map[*ssa.BasicBlock]bool)
}

// loopBlocks finds the cycles of the control flow with the algorithm of Tarjan
// for strongly connected components. The result is nil if fn has no loop.
func loopBlocks(fn *ssa.Function) map[*ssa.BasicBlock]bool {
	var (
		loops map[*ssa.BasicBlock]bool
		order = make([]int, len(fn.Blocks)) // when the search found a block, from 1
		low   = make([]int, len(fn.Blocks)) // the first block of the stack that a block leads to
		done  = make([]bool, len(fn.Blocks))
		stack []*ssa.BasicBlock
		count int
	)
	var visit func(b *ssa.BasicBlock)
	visit = func(b *ssa.BasicBlock) {
		count++
		order[b.Index], low[b.Index] = count, count
		stack = append(stack, b)
		again := false // b jumps to itself
		for _, succ := range b.Succs {
			again = again || succ == b
			if order[succ.Index] == 0 {
				visit(succ)
			}
			if !done[succ.Index] {
				low[b.Index] = min(low[b.Index], low[succ.Index])
			}
		}
		if low[b.Index] != order[b.Index] {
			return
		}
		// b and the blocks after it on the stack are one component.
		first := len(stack) - 1
		for stack[first] != b {
			first--
		}
		component := stack[first:]
		stack = stack[:first]
		for _, member := range component {
			done[member.Index] = true
			if again || len(component) > 1 {
				if loops == nil {
					loops = make(map[*ssa.BasicBlock]bool)
				}
				loops[member] = true
			}
		}
	}
	for _, b := range fn.Blocks {
		if order[b.Index] == 0 {
			visit(b)
		}
	}
	return loops
}

// NeverReturns reports whether call ends the process, the goroutine, or the
// function that contains it. This is known for a static callee from its code,
// also if it is in another package, and for the methods of testing.TB. For other calls, see findEndings. The SSA form has
// no code after such a call.
func (p *Program) NeverReturns(call *ssa.Call) bool {
	if m := call.Call.Method; m != nil && endsTest(m) {
		return true
	}
	if p.noReturn == nil {
		return false
	}
	if p.noReturn.ending[call.Pos()] {
		return true
	}
	callee := call.Call.StaticCallee()
	if callee == nil {
		return false
	}
	fn, _ := callee.Object().(*types.Func)
	return p.noReturn.neverReturns(p.SSA.Pkg.Pkg, fn)
}
