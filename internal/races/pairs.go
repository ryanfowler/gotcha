package races

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// accessIndex finds the accesses of one goroutine that can conflict with an
// access of another goroutine.
//
// Two locations overlap only if they have the same root; see
// engine.Location.Overlaps. An append is different: it uses the array of its
// slice, which can have another root. Thus an append is a partner of each access.
//
// A function can start hundreds of goroutines that use the fields of one object.
// Most of these accesses have a different field, or both only read it. The index
// remembers the partners for each kind of access, so that the caller does not
// examine them for each pair of goroutines.
type accessIndex struct {
	accesses []access
	known    map[partnerKey][]*access // the results of partners
}

// partnerKey has all the properties of an access that decide its partners.
type partnerKey struct {
	root                    ssa.Value
	path                    string
	use                     use
	write, atomic, isAppend bool
}

// partners returns the accesses that can conflict with x, in the order
// of the accesses of the index. The caller must not change the result.
func (ix *accessIndex) partners(x *access) []*access {
	key := partnerKey{x.loc.Root, x.loc.Path, x.use, x.write, x.atomic, x.appendLen != 0}
	if key.isAppend {
		key = partnerKey{isAppend: true} // each access is a partner
	}
	found, ok := ix.known[key]
	if !ok {
		for i := range ix.accesses {
			if y := &ix.accesses[i]; canConflict(x, y) {
				found = append(found, y)
			}
		}
		if ix.known == nil {
			ix.known = make(map[partnerKey][]*access)
		}
		ix.known[key] = found
	}
	return found
}

// canConflict reports whether the kinds and the names of two accesses permit a race. It does not know if both select the same element.
func canConflict(x, y *access) bool {
	if x.appendLen != 0 || y.appendLen != 0 {
		return true
	}
	sameUse := x.use == y.use && (x.write || y.write) && !(x.atomic && y.atomic)
	doneBeforeAdd := x.use == useWaitGroupDone && y.use == useWaitGroup && y.write
	return (sameUse || doneBeforeAdd) && x.loc.CanOverlap(y.loc)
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
