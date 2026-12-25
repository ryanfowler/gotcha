package races

import (
	"testing"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// TestAccessIndexFindsEachOverlap checks that partners leaves out only accesses
// that cannot use the same memory, and that it keeps the order.
func TestAccessIndexFindsEachOverlap(t *testing.T) {
	roots := []ssa.Value{new(ssa.Alloc), new(ssa.Alloc), new(ssa.Global), nil}
	paths := []string{"", ".a", ".a.b", ".a*", "[*]", "[?]", "[0]", "[]", engine.SomeState}
	var withAppends, plain []access
	for i, root := range roots {
		for j, path := range paths {
			a := access{loc: engine.Location{Root: root, Path: path}}
			plain = append(plain, a)
			if (i+j)%5 == 0 {
				a.appendLen = 1
			}
			withAppends = append(withAppends, a)
		}
	}
	for name, accesses := range map[string][]access{"plain": plain, "appends": withAppends, "none": nil} {
		t.Run(name, func(t *testing.T) {
			ix := accessIndex{accesses: accesses}
			other := access{loc: engine.Location{Root: new(ssa.Alloc)}}
			for _, x := range append(withAppends[:len(withAppends):len(withAppends)], other) {
				var want, got []*access
				for i := range accesses {
					y := &accesses[i]
					if x.appendLen != 0 || y.appendLen != 0 || x.loc.Root == y.loc.Root {
						want = append(want, y)
					} else if x.loc.Overlaps(y.loc) {
						t.Fatalf("%v and %v overlap, but have different roots", x.loc, y.loc)
					}
				}
				got = ix.partners(&x)
				if len(got) != len(want) {
					t.Fatalf("%d partners of root %p, path %q; want %d", len(got), x.loc.Root, x.loc.Path, len(want))
				}
				for i := range got {
					if got[i] != want[i] {
						t.Fatalf("partner %d of root %p, path %q is not in sequence", i, x.loc.Root, x.loc.Path)
					}
				}
			}
		})
	}
}
