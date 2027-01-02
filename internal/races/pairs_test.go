package races

import (
	"math/rand/v2"
	"testing"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// TestAccessIndexFindsEachConflict checks that partners leaves out only accesses that cannot conflict, and that it keeps the order.
func TestAccessIndexFindsEachConflict(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	var all []access
	for _, root := range []ssa.Value{new(ssa.Alloc), new(ssa.Global), nil} {
		for _, path := range []string{"", ".a", ".a.b", ".a*", "[*]", "[?]", "[?].a", "[0]", "[]", engine.SomeState} {
			for _, use := range []use{useMemory, useChannel, useWaitGroup, useWaitGroupDone} {
				for kind := range 4 {
					all = append(all, access{loc: engine.Location{Root: root, Path: path}, use: use, write: kind&1 != 0, atomic: kind&2 != 0})
				}
			}
			all = append(all, access{loc: engine.Location{Root: root, Path: path}, appendLen: 1, write: true})
		}
	}
	rnd.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	// needed has the conditions of checkGoroutines for a pair.
	needed := func(x, y *access) bool {
		switch {
		case x.appendLen != 0 || y.appendLen != 0:
			return true // see appendConflict
		case x.use == useWaitGroupDone && y.use == useWaitGroup && y.write:
			return x.loc.Overlaps(y.loc)
		}
		return x.use == y.use && (x.write || y.write) && !(x.atomic && y.atomic) && x.loc.Overlaps(y.loc)
	}
	ix, examined := accessIndex{accesses: all}, 0
	for range 2 { // the second time, the index knows the results
		for i := range all {
			x := &all[i]
			got := ix.partners(x)
			examined += len(got)
			next := 0
			for j := range all {
				y := &all[j]
				if next < len(got) && got[next] == y {
					next++
				} else if needed(x, y) {
					t.Fatalf("the index has no partner %v (use %v) for %v (use %v), or it is not in sequence", y.loc, y.use, x.loc, x.use)
				}
			}
			if next != len(got) {
				t.Fatalf("the partners of %v are not in sequence", x.loc)
			}
		}
	}
	if all := 2 * len(all) * len(all); examined > all/6 {
		t.Errorf("the index gives %d of %d pairs", examined, all)
	}
	read := access{loc: engine.Location{Root: new(ssa.Alloc)}}
	if got := (&accessIndex{accesses: []access{read, read}}).partners(&read); len(got) != 0 {
		t.Errorf("a read has %d partners, which only read", len(got))
	}
}
