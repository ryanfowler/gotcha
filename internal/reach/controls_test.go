package reach

import (
	"slices"
	"testing"

	"golang.org/x/tools/go/ssa"
)

// graph returns a function whose block i has the successors edges[i].
func graph(edges [][]int) *ssa.Function {
	fn := &ssa.Function{}
	for i := range edges {
		fn.Blocks = append(fn.Blocks, &ssa.BasicBlock{Index: i})
	}
	for i, succs := range edges {
		for _, j := range succs {
			fn.Blocks[i].Succs = append(fn.Blocks[i].Succs, fn.Blocks[j])
			fn.Blocks[j].Preds = append(fn.Blocks[j].Preds, fn.Blocks[i])
		}
	}
	return fn
}

// TestControlled compares controlled with its definition for each graph of 4 blocks in which each block can get to the end.
func TestControlled(t *testing.T) {
	const n = 4
	var choices [][]int
	choices = append(choices, nil)
	for i := range n {
		choices = append(choices, []int{i})
		for j := range n {
			choices = append(choices, []int{i, j})
		}
	}
	edges := make([][]int, n)
	tested := 0
	var try func(i int)
	try = func(i int) {
		if i < n {
			for _, succs := range choices {
				edges[i] = succs
				try(i + 1)
			}
			return
		}
		fn := graph(edges)
		if !slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool { return !ends(b, nil) }) {
			tested++
			compareControlled(t, fn, edges)
		}
	}
	try(0)
	if tested == 0 {
		t.Fatal("no graph")
	}
}

// ends reports whether a path from b gets to the end of the function without the block except.
func ends(b, except *ssa.BasicBlock) bool {
	for around := range reachable([]*ssa.BasicBlock{b}, except) {
		if len(around.Succs) == 0 {
			return true
		}
	}
	return false
}

func compareControlled(t *testing.T, fn *ssa.Function, edges [][]int) {
	t.Helper()
	got := controlled(fn)
	for _, b := range fn.Blocks {
		for _, target := range fn.Blocks {
			want := false
			if len(b.Succs) == 2 && (b == target || ends(b, target)) {
				want = !ends(b.Succs[0], target) || !ends(b.Succs[1], target)
			}
			if slices.Contains(got[b.Index], target) != want {
				t.Fatalf("graph %v: block %d depends on block %d: got %v, want %v", edges, target.Index, b.Index, !want, want)
			}
		}
	}
}

// TestControlledWithoutEnd makes sure that a loop without an end has a result.
func TestControlledWithoutEnd(t *testing.T) {
	got := controlled(graph([][]int{{1}, {2, 3}, {3}, {1}}))
	if !slices.ContainsFunc(got[1], func(b *ssa.BasicBlock) bool { return b.Index == 2 }) {
		t.Errorf("block 2 does not depend on block 1: %v", got[1])
	}
}
