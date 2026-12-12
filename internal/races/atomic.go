package races

import (
	"fmt"
	"go/token"
	"go/types"
	"maps"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/goguard/internal/engine"
	"github.com/ryanfowler/goguard/internal/facts"
	"github.com/ryanfowler/goguard/internal/locks/lockset"
	"github.com/ryanfowler/goguard/internal/report"
)

// checkAtomics implements mixed-atomic-access: a plain read or write of
// a struct field that other code uses with the functions of sync/atomic.
func (c *checker) checkAtomics() {
	atomics := make(map[engine.FieldKey][]*lockset.Touch)
	plain := make(map[engine.FieldKey][]*lockset.Touch)
	for _, fn := range c.prog.Funcs {
		fi := c.locks[fn]
		if fi == nil {
			continue
		}
		for _, t := range fi.Touches {
			if t.Field.PkgPath != c.pass.Pkg.Path() || t.Private || t.Once || c.skip(t.Pos) {
				continue
			}
			switch {
			case !isWord(t.Var.Type()):
			case t.Atomic:
				atomics[t.Field] = append(atomics[t.Field], t)
			case isDirect(t.Addr):
				plain[t.Field] = append(plain[t.Field], t)
			}
		}
	}
	keys := slices.SortedFunc(maps.Keys(atomics), func(a, b engine.FieldKey) int {
		return c.before(atomics[a][0].Pos, atomics[b][0].Pos)
	})
	for _, key := range keys {
		sortBy(c, atomics[key], func(t *lockset.Touch) token.Pos { return t.Pos })
		for _, p := range plain[key] {
			if c.mayBePrivate(p) {
				continue
			}
			for _, a := range atomics[key] {
				if !conflictsWithAtomic(p, a) {
					continue
				}
				c.reportMixed(p, a)
				break
			}
		}
	}
}

func (c *checker) reportMixed(p, a *lockset.Touch) {
	verb := func(t *lockset.Touch) string {
		if t.Kind == facts.AccessWrite {
			return "written"
		}
		return "read"
	}
	c.emit(p.Fn, report.RuleMixedAtomic, p.Pos, p.Field.String(),
		fmt.Sprintf("field %s is %s without sync/atomic, but it is %s atomically at %s; use sync/atomic for every access, or the type atomic.%s",
			p.Field, verb(p), verb(a), c.at(a.Pos), atomicType(p.Var.Type())),
		[]report.Evidence{
			{Pos: a.Pos, Label: fmt.Sprintf("%s %s atomically", a.Field, verb(a))},
			{Pos: p.Pos, Label: fmt.Sprintf("%s %s without sync/atomic", p.Field, verb(p))},
		})
}

// conflictsWithAtomic reports whether a plain access p and an atomic
// access a of one field can race. Two reads do not. Two accesses that
// can both hold a lock are assumed to hold the same one: a common design
// changes a field under a mutex and lets other code load it atomically.
func conflictsWithAtomic(p, a *lockset.Touch) bool {
	if p.Kind != facts.AccessWrite && a.Kind != facts.AccessWrite {
		return false
	}
	return !mayHoldLock(p) || !mayHoldLock(a)
}

func mayHoldLock(t *lockset.Touch) bool {
	return len(t.Locks) > 0 || len(t.Maybe) > 0 || t.Ambiguous
}

// mayBePrivate reports whether a plain access can be one that no other
// goroutine can disturb: the object can be new, or the code before the
// access can wait for the goroutines that use the field.
func (c *checker) mayBePrivate(t *lockset.Touch) bool {
	if t.MaybePrivate || (t.Ambiguous && t.Fn.Parent() != nil) {
		return true
	}
	for _, b := range t.Fn.Blocks {
		for _, instr := range b.Instrs {
			if c.orders.of(instr).acquire&bySignal != 0 && engine.MayPrecede(instr, t.Addr, nil) {
				return true
			}
		}
	}
	return false
}

// isDirect reports whether the code only loads from and stores to a
// field address. An address that the code passes on can be used
// atomically elsewhere.
func isDirect(addr *ssa.FieldAddr) bool {
	for _, ref := range *addr.Referrers() {
		switch r := ref.(type) {
		case *ssa.UnOp, *ssa.DebugRef:
		case *ssa.Store:
			if r.Addr != addr {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// isWord reports whether the functions of sync/atomic work on type t.
func isWord(t types.Type) bool { return atomicType(t) != "" }

// atomicType returns the name of the type of sync/atomic that replaces a
// field of type t, or "" if there is none.
func atomicType(t types.Type) string {
	basic, ok := t.Underlying().(*types.Basic)
	if !ok {
		return ""
	}
	switch basic.Kind() {
	case types.Int32:
		return "Int32"
	case types.Int64:
		return "Int64"
	case types.Uint32:
		return "Uint32"
	case types.Uint64:
		return "Uint64"
	case types.Uintptr:
		return "Uintptr"
	case types.UnsafePointer:
		return "Pointer"
	}
	return ""
}
