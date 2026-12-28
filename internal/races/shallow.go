package races

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds a function that copies a struct to change the copy, but also
// changes memory that the original still uses:
//
//	result := *schema
//	result.Properties = props   // changes only the copy
//	result.Items.Schema = item  // changes the object of *schema.Items
//
// The assignment to another reference of the copy shows that the function
// tries not to change the original. Thus the callers can share the original.

// checkShallowCopies reports the writes through a shallow copy in each function.
func (c *checker) checkShallowCopies() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if alloc, ok := instr.(*ssa.Alloc); ok {
					c.checkShallowCopy(fn, alloc)
				}
			}
		}
	}
}

func (c *checker) checkShallowCopy(fn *ssa.Function, alloc *ssa.Alloc) {
	cp := shallowCopyIn(alloc)
	if cp == nil || !cp.replacesReference() {
		return
	}
	for _, load := range cp.loads {
		ref := fieldPath(load.X, alloc)
		field := ref[len(ref)-1]
		if cp.replaced(ref, load) {
			continue
		}
		original := cp.originalOf(load)
		if original == nil {
			continue
		}
		for _, w := range writesBehind(load) {
			name := structName(alloc) + "." + strings.Join(ref, ".")
			c.emit(fn, report.RuleWriteAfterCopy, w.Pos(), name,
				fmt.Sprintf("a write through a copy changes the original %s", name),
				fmt.Sprintf("this write also changes the original %s: the copy at line %d is shallow, and the function does not replace %s in the copy",
					name, c.pass.Fset.Position(original.Pos()).Line, field),
				[]report.Evidence{
					{Pos: original.Pos(), Label: "the copy shares " + field + " with the original", Kind: report.StepConflict},
					{Pos: w.Pos(), Label: "the write changes the shared memory", Kind: report.StepConflict},
				})
		}
	}
}

// shallowCopy is a local struct that gets the value of another struct.
type shallowCopy struct {
	alloc *ssa.Alloc
	// returned are the variables that hold the results of the function.
	returned map[*ssa.Alloc][]*ssa.Return
	// values are the assignments of a complete struct to alloc.
	values []*ssa.Store
	// stores are the assignments to fields of alloc.
	stores []*ssa.Store
	// loads are the loads of a pointer, a map, or a slice from a field of alloc.
	loads []*ssa.UnOp
}

// shallowCopyIn returns the uses of alloc, or nil if other code can change alloc.
func shallowCopyIn(alloc *ssa.Alloc) *shallowCopy {
	if _, ok := alloc.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Struct); !ok {
		return nil
	}
	cp := &shallowCopy{alloc: alloc, returned: collectReturnSlots(alloc.Parent())}
	if !cp.addUses(alloc) {
		return nil
	}
	return cp
}

// addUses records the uses of addr, which is the address of the copy or of a
// field in it. It returns false if other code gets the address before the
// function returns.
func (cp *shallowCopy) addUses(addr ssa.Value) bool {
	for _, use := range *addr.Referrers() {
		switch x := use.(type) {
		case *ssa.FieldAddr:
			if !cp.addUses(x) {
				return false
			}
		case *ssa.Store:
			if x.Addr != addr {
				if !cp.toResult(x) {
					return false
				}
				continue
			}
			if addr == ssa.Value(cp.alloc) {
				cp.values = append(cp.values, x)
			} else {
				cp.stores = append(cp.stores, x)
			}
		case *ssa.UnOp:
			if isReference(x.Type()) {
				cp.loads = append(cp.loads, x)
			}
		case *ssa.Return, *ssa.DebugRef:
		case *ssa.MakeInterface, *ssa.Phi:
			if !cp.onlyReturned(x.(ssa.Value)) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// onlyReturned reports whether the function uses v only as a result.
func (cp *shallowCopy) onlyReturned(v ssa.Value) bool {
	for _, use := range *v.Referrers() {
		switch x := use.(type) {
		case *ssa.Return, *ssa.DebugRef:
		case *ssa.Store:
			if x.Val != v || !cp.toResult(x) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// toResult reports whether s sets a result of the function.
func (cp *shallowCopy) toResult(s *ssa.Store) bool {
	slot, ok := s.Addr.(*ssa.Alloc)
	return ok && cp.returned[slot] != nil
}

// sharedPointer reports whether code outside the function can also have p: the
// function gets p from a caller, or loads it from memory. The result of a call
// can be a new object.
func sharedPointer(p ssa.Value) bool {
	switch x := p.(type) {
	case *ssa.Parameter:
		return true
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return false
		}
		_, local := x.X.(*ssa.Alloc)
		return !local
	case *ssa.Lookup:
		return true
	case *ssa.Extract:
		_, ok := x.Tuple.(*ssa.Lookup)
		return ok
	case *ssa.FieldAddr:
		return sharedPointer(x.X)
	}
	return false
}

func isReference(t types.Type) bool {
	switch t.Underlying().(type) {
	case *types.Pointer, *types.Map, *types.Slice:
		return true
	}
	return false
}

// replacesReference reports whether the function assigns a new reference to a
// field of the copy.
func (cp *shallowCopy) replacesReference() bool {
	for _, s := range cp.stores {
		if isReference(s.Val.Type()) && !engine.IsNilConst(s.Val) {
			return true
		}
	}
	return false
}

// replaced reports whether the function can assign the field ref, or a struct
// that contains it, before load. An assignment under a condition is sufficient,
// because the same condition often controls the write.
func (cp *shallowCopy) replaced(ref []string, load *ssa.UnOp) bool {
	for _, s := range cp.stores {
		if hasPrefix(ref, fieldPath(s.Addr, cp.alloc)) && engine.Reaches(s, load, neverStop, nil) {
			return true
		}
	}
	return false
}

func neverStop(ssa.Instruction) bool { return false }

// originalOf returns the assignment of a shared struct from which load can get
// its reference, or nil.
func (cp *shallowCopy) originalOf(load *ssa.UnOp) *ssa.Store {
	overwritten := func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		return ok && store.Addr == ssa.Value(cp.alloc)
	}
	for _, s := range cp.values {
		from, ok := s.Val.(*ssa.UnOp)
		if ok && from.Op == token.MUL && sharedPointer(from.X) && engine.Reaches(s, load, overwritten, nil) {
			return s
		}
	}
	return nil
}

// writesBehind returns the writes to the object, map, or array at ref.
func writesBehind(ref ssa.Value) (out []ssa.Instruction) {
	for _, use := range *ref.Referrers() {
		switch x := use.(type) {
		case *ssa.FieldAddr:
			out = append(out, writesBehind(x)...)
		case *ssa.IndexAddr:
			if x.X == ref {
				out = append(out, writesBehind(x)...)
			}
		case *ssa.MapUpdate:
			if x.Map == ref {
				out = append(out, x)
			}
		case *ssa.Store:
			if x.Addr == ref {
				out = append(out, x)
			}
		}
	}
	return out
}

func structName(alloc *ssa.Alloc) string {
	if named, ok := types.Unalias(alloc.Type().Underlying().(*types.Pointer).Elem()).(*types.Named); ok {
		return named.Obj().Name()
	}
	return alloc.Comment
}

// fieldPath returns the names of the fields from alloc to addr.
func fieldPath(addr ssa.Value, alloc *ssa.Alloc) (path []string) {
	for addr != ssa.Value(alloc) {
		fa := addr.(*ssa.FieldAddr)
		st := fa.X.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Struct)
		path = append(path, st.Field(fa.Field).Name())
		addr = fa.X
	}
	slices.Reverse(path)
	return path
}

func hasPrefix(path, prefix []string) bool {
	return len(path) >= len(prefix) && slices.Equal(path[:len(prefix)], prefix)
}
