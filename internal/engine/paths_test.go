package engine

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"
)

// TestKeptPaths compares the paths between the blocks of functions with random jumps, with and without kept results, to a direct search.
func TestKeptPaths(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	var src strings.Builder
	src.WriteString("package p\n\nfunc next() bool { return false }\n")
	var names []string
	for _, n := range []int{1, 5, 20, 40, 100} {
		for range 3 {
			names = append(names, fmt.Sprint("f", len(names)))
			fmt.Fprintf(&src, "\nfunc %s() {\n", names[len(names)-1])
			jumps, targets := make([]int, n), make(map[int]bool)
			for i := range jumps {
				jumps[i] = min(n-1, i+rnd.IntN(8)) // to this or a later place
				if rnd.IntN(8) == 0 {
					jumps[i] = rnd.IntN(n)
				}
				targets[jumps[i]] = true
			}
			for i, to := range jumps {
				if targets[i] {
					fmt.Fprintf(&src, "l%d:\n", i)
				}
				fmt.Fprintf(&src, "\tif next() {\n\t\tgoto l%d\n\t}\n", to)
			}
			src.WriteString("}\n")
		}
	}
	res := buildSSA(t, src.String())
	prog := res.Pkg.Prog
	check := func(t *testing.T, isKept bool) {
		kept := 0
		for _, name := range names {
			fn := srcFunc(t, res, name)
			if pathsOf(fn, false) != nil {
				kept++
			}
			for _, a := range fn.Blocks {
				for _, b := range fn.Blocks {
					want := BlockReaches(a, func(x *ssa.BasicBlock) bool { return x == b })
					if leadsTo(a, b) != want || blocksFrom(a, false).has(b) != want || blocksFrom(b, true).has(a) != want {
						t.Fatalf("%s with %d blocks: a path from block %d to block %d must be %v", name, len(fn.Blocks), a.Index, b.Index, want)
					}
				}
			}
		}
		if (kept > 0) != isKept || kept == len(names) {
			t.Errorf("the results of %d of %d functions are kept", kept, len(names))
		}
	}
	t.Run("search", func(t *testing.T) { check(t, false) })
	m := new(meter)
	m.prog.Store(prog)
	meters.Store(prog, m)
	t.Cleanup(func() { meters.Delete(prog) })
	t.Run("kept", func(t *testing.T) { check(t, true) })
}
