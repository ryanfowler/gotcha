package races

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// poolMemory knows which values of a function use the memory of a pooled object. The code owns a slice that it read from
// the object, if each path replaces the object after that:
//
//	out := buf.Bytes()
//	*buf = bytes.Buffer{} // the memory belongs to out now
//	pool.Put(buf)
type poolMemory struct {
	root    ssa.Value
	aliases map[ssa.Value]*poolRead
	stores  []objectStore
}

// poolRead is an instruction that reads a slice or a map from the object.
type poolRead struct {
	at    ssa.Instruction
	place ssa.Value // the address of the object, or of the field in it, that has the memory
	outer *poolRead // the read that gives place, or nil
}

// objectStore is a store to the object or to a field of it.
type objectStore struct {
	*ssa.Store
	fresh bool // the new value surely does not have the old memory
}

func newPoolMemory(fn *ssa.Function, root ssa.Value) *poolMemory {
	m := &poolMemory{root: root, aliases: walkPoolAliases(fn, root)}
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if store, ok := instr.(*ssa.Store); ok {
			if _, ok := m.aliases[store.Addr]; ok {
				m.stores = append(m.stores, objectStore{store, isFresh(store.Val, make(map[ssa.Value]bool))})
			}
		}
		return false
	})
	return m
}

// has reports whether v uses the memory of the object at some time.
func (m *poolMemory) has(v ssa.Value) bool {
	_, ok := m.aliases[v]
	return ok
}

// all returns the values that use the memory of the object at some time.
func (m *poolMemory) all() map[ssa.Value]bool { return m.usedAt(nil) }

// usedAt returns the values that can still use the memory of the object when one of ends runs: the calls of Put, or the
// returns that run a deferred Put. Without ends, it returns all values.
func (m *poolMemory) usedAt(ends []ssa.Instruction) map[ssa.Value]bool {
	owned := make(map[*poolRead]bool)
	used := make(map[ssa.Value]bool, len(m.aliases))
	for v, read := range m.aliases {
		used[v] = true
		for ; read != nil && len(ends) > 0; read = read.outer {
			owns, known := owned[read]
			if !known {
				owns = m.givesMemoryTo(read, ends)
				owned[read] = owns
			}
			if owns {
				delete(used, v)
				break
			}
		}
	}
	return used
}

// isUsedAt is usedAt for one value and one end.
func (m *poolMemory) isUsedAt(v ssa.Value, end ssa.Instruction) bool {
	for read := m.aliases[v]; read != nil; read = read.outer {
		if m.givesMemoryTo(read, []ssa.Instruction{end}) {
			return false
		}
	}
	return m.has(v)
}

// givesMemoryTo reports whether each path from read to one of ends replaces the object with one that has different memory.
func (m *poolMemory) givesMemoryTo(read *poolRead, ends []ssa.Instruction) bool {
	fresh, old := make(map[ssa.Instruction]bool), make(map[ssa.Instruction]bool)
	for _, store := range m.stores {
		if isPartOf(read.place, store.Addr) {
			if store.fresh {
				fresh[store.Store] = true
			} else {
				old[store.Store] = true
			}
		} else if !store.fresh && isPartOf(store.Addr, read.place) {
			old[store.Store] = true
		}
	}
	if len(fresh) == 0 {
		return false
	}
	holds := []ssa.Instruction{read.at} // after these instructions, the object can have the memory
	if len(old) > 0 {
		visitAfter(read.at, func(instr ssa.Instruction) (stop bool) {
			if old[instr] {
				holds = append(holds, instr)
			}
			return false
		})
	}
	return !slices.ContainsFunc(holds, func(from ssa.Instruction) (reachesEnd bool) {
		visitAfter(from, func(instr ssa.Instruction) (stop bool) {
			if slices.Contains(ends, instr) {
				reachesEnd = true
			}
			return reachesEnd || fresh[instr] || m.isNextObject(instr, ends)
		})
		return reachesEnd
	})
}

// isNextObject reports whether instr gives a different object, for which a direct Put in ends runs. A deferred Put runs
// for each object.
func (m *poolMemory) isNextObject(instr ssa.Instruction, ends []ssa.Instruction) bool {
	if _, deferred := ends[0].(*ssa.Return); deferred {
		return false
	}
	value, ok := instr.(ssa.Value)
	return ok && value == m.root
}

// visitAfter calls visit for the instructions that can run after from. A path ends where visit returns true.
func visitAfter(from ssa.Instruction, visit func(ssa.Instruction) bool) {
	engine.Reaches(from, nil, visit, nil)
}

// isFresh reports whether v surely has no memory from before, such as a zero value, a new slice, or a clone. For a
// pointer, this includes the value to which it points.
func isFresh(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return true
	}
	seen[v] = true
	if basic, ok := v.Type().Underlying().(*types.Basic); ok {
		return basic.Kind() != types.UnsafePointer
	}
	switch x := v.(type) {
	case *ssa.Const, *ssa.MakeSlice, *ssa.MakeMap:
		return true
	case *ssa.Alloc:
		return staysFresh(x, seen)
	case *ssa.Convert: // from a string
		return isFresh(x.X, seen)
	case *ssa.ChangeType:
		return isFresh(x.X, seen)
	case *ssa.Slice:
		return isFresh(x.X, seen)
	case *ssa.UnOp:
		return x.Op == token.MUL && isFresh(x.X, seen)
	case *ssa.Phi:
		return !slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return !isFresh(edge, seen) })
	case *ssa.Call:
		if b, ok := x.Call.Value.(*ssa.Builtin); ok {
			return b.Name() == "append" && isFresh(x.Call.Args[0], seen)
		}
		if engine.FuncIs(engine.CalleeOf(&x.Call), "bytes.NewBuffer", "bytes.NewBufferString") {
			return isFresh(x.Call.Args[0], seen) && staysFresh(x, seen)
		}
		return isClone(x)
	}
	return false
}

// staysFresh reports whether the code stores only fresh values at address, and gives the address to no other code. The
// methods of bytes.Buffer copy their arguments.
func staysFresh(address ssa.Value, seen map[ssa.Value]bool) bool {
	return !slices.ContainsFunc(*address.Referrers(), func(use ssa.Instruction) bool {
		switch x := use.(type) {
		case *ssa.DebugRef, *ssa.UnOp, *ssa.Slice:
			return false
		case *ssa.FieldAddr:
			return !staysFresh(x, seen)
		case *ssa.IndexAddr:
			return !staysFresh(x, seen)
		case *ssa.Store:
			return x.Addr != address || !isFresh(x.Val, seen)
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			return callee == nil || !strings.HasPrefix(callee.FullName(), "(*bytes.Buffer).")
		}
		return true
	})
}
