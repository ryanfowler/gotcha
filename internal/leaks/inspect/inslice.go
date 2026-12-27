package inspect

import (
	"go/token"

	"golang.org/x/tools/go/ssa"
)

// This file follows a value that the function puts into a slice, as in
//
//	files = append(files, f)
//
// If only this function has the slice, and no use of an element releases it, the value stays open.

// elementsOfSlice returns the loads of the elements of each slice that gets the value of store. private is false if store does not put the
// value into a slice, or if other code possibly has the slice.
func elementsOfSlice(store *ssa.Store) (elements []ssa.Value, private bool) {
	element, ok := store.Addr.(*ssa.IndexAddr)
	if !ok {
		return nil, false
	}
	s := sliceSearch{seen: make(map[ssa.Value]bool)}
	private = s.follow(element.X)
	return s.elements, private
}

// sliceSearch follows the slices that share their elements.
type sliceSearch struct {
	seen     map[ssa.Value]bool
	elements []ssa.Value
}

// follow examines v, a slice or the array of a slice: where the function makes it, and each use. Each must be one of the known forms.
func (s *sliceSearch) follow(v ssa.Value) bool {
	if s.seen[v] {
		return true
	}
	s.seen[v] = true
	switch x := v.(type) {
	case *ssa.Const:
		return true // nil
	case *ssa.Alloc, *ssa.MakeSlice:
	case *ssa.Slice:
		if !s.follow(x.X) {
			return false
		}
	case *ssa.Phi:
		for _, edge := range x.Edges {
			if !s.follow(edge) {
				return false
			}
		}
	case *ssa.Call: // the result of append; the uses of its arguments include x
		if !IsBuiltin(&x.Call, "append") || !s.follow(x.Call.Args[0]) {
			return false
		}
	default:
		return false
	}
	for _, ref := range *v.Referrers() {
		if !s.use(v, ref) {
			return false
		}
	}
	return true
}

// use examines ref, a use of the slice or array v.
func (s *sliceSearch) use(v ssa.Value, ref ssa.Instruction) bool {
	switch x := ref.(type) {
	case *ssa.DebugRef, *ssa.BinOp:
		return true
	case *ssa.Phi:
		return s.follow(x)
	case *ssa.Slice:
		return s.follow(x)
	case *ssa.Call:
		return IsBuiltin(&x.Call, "len") || IsBuiltin(&x.Call, "cap") || IsBuiltin(&x.Call, "append") && s.follow(x)
	case *ssa.IndexAddr:
		for _, use := range *x.Referrers() {
			switch y := use.(type) {
			case *ssa.DebugRef:
			case *ssa.Store:
				if y.Addr != x {
					return false
				}
			case *ssa.UnOp:
				if y.Op != token.MUL {
					return false
				}
				s.elements = append(s.elements, y)
			default:
				return false
			}
		}
		return true
	}
	return false
}
