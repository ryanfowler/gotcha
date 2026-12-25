package races

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// accessIndex finds the accesses of one goroutine that can use the same memory
// as an access of another goroutine.
//
// Two locations overlap only if they have the same root; see
// engine.Location.Overlaps. An append is different: it uses the array of its
// slice, which can have another root. Thus an append is a partner of each access.
type accessIndex struct {
	accesses []access

	// The fields below are nil before the first call of partners.
	all     []*access
	appends []*access
	// byRoot holds, for the root of each access that is not an append, the
	// accesses with that root and all appends.
	byRoot map[ssa.Value][]*access
}

// partners returns the accesses that can use the same memory as x, in the order
// of the accesses of the index. The caller must not change the result.
func (ix *accessIndex) partners(x *access) []*access {
	if ix.all == nil {
		ix.build()
	}
	if x.appendLen != 0 {
		return ix.all
	}
	if same, ok := ix.byRoot[x.loc.Root]; ok {
		return same
	}
	return ix.appends
}

func (ix *accessIndex) build() {
	ix.all = make([]*access, len(ix.accesses))
	ix.byRoot = make(map[ssa.Value][]*access)
	for i := range ix.accesses {
		a := &ix.accesses[i]
		ix.all[i] = a
		if a.appendLen != 0 {
			ix.appends = append(ix.appends, a)
		} else {
			ix.byRoot[a.loc.Root] = nil
		}
	}
	for _, a := range ix.all {
		if a.appendLen == 0 {
			ix.byRoot[a.loc.Root] = append(ix.byRoot[a.loc.Root], a)
			continue
		}
		for root := range ix.byRoot {
			ix.byRoot[root] = append(ix.byRoot[root], a)
		}
	}
}

// foundAccesses holds, by the root of the location, an access to each memory
// that has a finding. One finding for each variable is enough.
type foundAccesses map[ssa.Value][]foundAccess

type foundAccess struct {
	use use
	loc engine.Location
}

func (f foundAccesses) add(x access) {
	f[x.loc.Root] = append(f[x.loc.Root], foundAccess{x.use, x.loc})
}

// has reports whether the memory of x or y has a finding. The two accesses are
// a conflict, so their locations have the same root.
func (f foundAccesses) has(x, y access) bool {
	return slices.ContainsFunc(f[x.loc.Root], func(d foundAccess) bool {
		return d.use == x.use && (d.loc.Overlaps(x.loc) || d.loc.Overlaps(y.loc))
	})
}
