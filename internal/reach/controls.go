package reach

import "golang.org/x/tools/go/ssa"

// controlled returns, for each block of fn, the blocks that directly depend on the result of its branch: one result surely
// leads to them, and the other does not. It takes it that each loop ends.
//
// This is the control dependence of Ferrante, Ottenstein, and Warren: a block depends on a branch if it comes after one result on
// each path to the end of the function, but does not come after the branch on each such path.
func controlled(fn *ssa.Function) [][]*ssa.BasicBlock {
	after := alwaysAfter(fn)
	out := make([][]*ssa.BasicBlock, len(fn.Blocks))
	for _, b := range fn.Blocks {
		if len(b.Succs) != 2 {
			continue
		}
		for _, succ := range b.Succs {
			for i := succ.Index; i != after[b.Index]; i = after[i] {
				out[b.Index] = append(out[b.Index], fn.Blocks[i])
			}
		}
	}
	return out
}

// alwaysAfter returns, for each block of fn, the index of the first block that comes after it on each path to the end of the
// function (its immediate postdominator). The index len(fn.Blocks) is the end.
//
// The algorithm is that of Cooper, Harvey, and Kennedy, on the opposite direction of the edges.
func alwaysAfter(fn *ssa.Function) []int {
	end := len(fn.Blocks)
	// order holds the blocks in a postorder from the end, and rank the place of each block in it.
	var order []*ssa.BasicBlock
	rank := make([]int, end+1)
	seen, last := make([]bool, end), make([]bool, end)
	visit := func(root *ssa.BasicBlock) {
		type step struct {
			b    *ssa.BasicBlock
			next int
		}
		last[root.Index], seen[root.Index] = true, true
		for stack := []step{{b: root}}; len(stack) > 0; {
			top := &stack[len(stack)-1]
			if top.next == len(top.b.Preds) {
				rank[top.b.Index] = len(order)
				order = append(order, top.b)
				stack = stack[:len(stack)-1]
				continue
			}
			pred := top.b.Preds[top.next]
			top.next++
			if !seen[pred.Index] {
				seen[pred.Index] = true
				stack = append(stack, step{b: pred})
			}
		}
	}
	for _, b := range fn.Blocks {
		if len(b.Succs) == 0 {
			visit(b)
		}
	}
	for _, b := range fn.Blocks {
		if !seen[b.Index] {
			visit(b) // a loop without an end: take it that it can end here
		}
	}
	rank[end] = len(order)

	const unknown = -1
	after := make([]int, end+1)
	for i := range after {
		after[i] = unknown
	}
	after[end] = end
	meet := func(a, b int) int {
		for a != b {
			for rank[a] < rank[b] {
				a = after[a]
			}
			for rank[b] < rank[a] {
				b = after[b]
			}
		}
		return a
	}
	for changed := true; changed; {
		changed = false
		for i := len(order) - 1; i >= 0; i-- {
			b := order[i]
			first := unknown
			if last[b.Index] {
				first = end
			}
			for _, succ := range b.Succs {
				switch {
				case after[succ.Index] == unknown:
				case first == unknown:
					first = succ.Index
				default:
					first = meet(first, succ.Index)
				}
			}
			if after[b.Index] != first {
				after[b.Index], changed = first, true
			}
		}
	}
	return after
}
