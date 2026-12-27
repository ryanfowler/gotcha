package outcome

import (
	"slices"

	"golang.org/x/tools/go/ssa"
)

// This file knows the order of the calls in a program. A function that the main function calls one time does its stores one time:
//
//	func main() {
//		s := newStore()
//		s.use()   // no run finds that s.closed is true
//		s.close() // sets s.closed
//	}
//
// For a library, or a function that a goroutine or unknown code calls, there is no such order.

// maxOrdered is the number of ways through the calls to one instruction that the search compares.
const maxOrdered = 16

// runsOnlyAfter reports whether no run of the program does first before second.
func (r *Results) runsOnlyAfter(first, second ssa.Instruction) bool {
	if r.pass.Pkg.Name() != "main" {
		return false
	}
	a, ok := r.waysTo(first)
	if !ok || len(a) == 0 {
		return false
	}
	b, ok := r.waysTo(second)
	return ok && len(b) > 0 && every(a, func(a []ssa.Instruction) bool {
		return every(b, func(b []ssa.Instruction) bool { return isOnlyAfter(a, b) })
	})
}

// isOnlyAfter is runsOnlyAfter for two ways from the main function, whose calls each run one time.
func isOnlyAfter(a, b []ssa.Instruction) bool {
	for i := range min(len(a), len(b)) {
		if a[i] == b[i] {
			continue // the same call
		}
		_, isDeferred := a[i].(*ssa.Defer)
		_, isLast := b[i].(*ssa.Defer)
		if isDeferred || isLast {
			return isDeferred && !isLast // a deferred call runs at the end
		}
		return !comesBefore(a[i], b[i])
	}
	return true // the same instruction
}

// waysTo returns the calls from the main function that lead to instr, with instr as the last element. known is false if one of these
// instructions possibly runs more than one time on its way, or if other code possibly runs instr.
func (r *Results) waysTo(instr ssa.Instruction) (ways [][]ssa.Instruction, known bool) {
	if ways, ok := r.ordered.Load(instr); ok {
		return ways.([][]ssa.Instruction), ways.([][]ssa.Instruction) != nil
	}
	var add func(way []ssa.Instruction) bool
	add = func(way []ssa.Instruction) bool {
		at, fn := way[0], way[0].Parent()
		if _, isStart := at.(*ssa.Go); isStart || len(way) > maxStack || isInLoop(at.Block()) {
			return false
		}
		if fn.Name() == "main" && fn.Parent() == nil && fn.Signature.Recv() == nil {
			ways = append(ways, way)
			return len(ways) <= maxOrdered
		}
		calls, known := r.prog.CallsInMain(fn)
		return known && every(calls, func(call ssa.CallInstruction) bool {
			return !slices.Contains(way, ssa.Instruction(call)) && add(append([]ssa.Instruction{call}, way...))
		})
	}
	if !add([]ssa.Instruction{instr}) {
		ways = nil
	}
	r.ordered.Store(instr, ways)
	return ways, ways != nil
}

func isInLoop(b *ssa.BasicBlock) bool {
	return slices.ContainsFunc(b.Succs, func(next *ssa.BasicBlock) bool { return leadsTo(next, b) })
}
