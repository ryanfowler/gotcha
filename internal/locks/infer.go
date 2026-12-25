package locks

import (
	"go/types"
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// classify runs the suppression pipeline over the accesses of a struct.
func (r *runner) classify(s *structStats) {
	for _, f := range s.fields {
		for _, a := range f.accesses {
			a.exempt = r.touchExemption(a.touch)
		}
	}
	if s.skip = r.structExemption(s); s.skip != "" {
		return
	}
	for _, f := range s.fields {
		immutable := r.immutableAfterInit(f)
		for _, a := range f.accesses {
			switch {
			case !a.counted():
			case immutable:
				a.exempt = exemptImmutable
			case len(a.guards) > 0:
				// Holds a candidate guard: evidence, even if more
				// locks may be held.
			case r.usesOnlyImmutable(a.touch):
				a.exempt = exemptImmutable
			case a.unrelated:
				a.exempt = exemptUnrelated
			case a.touch.Ambiguous:
				a.exempt = exemptAmbiguous
			}
		}
	}
}

// infer finds the guard of a field per scope: the one lock that at least
// DominanceRatio of the counted accesses in that scope hold.
//
// An access counts for a lock if it holds the lock, or if it holds no
// lock for certain. See access.unlocked.
func (r *runner) infer(s *structStats, f *fieldStats) {
	byScope := make(map[engine.FieldKey]map[guardID]int)
	for _, a := range f.accesses {
		if !a.counted() {
			continue
		}
		for g := range a.guards {
			if byScope[g.scope] == nil {
				byScope[g.scope] = make(map[guardID]int)
			}
			byScope[g.scope][g]++
		}
	}
	for _, sc := range slices.SortedFunc(maps.Keys(byScope), compareFieldKeys) {
		held := byScope[sc]
		var best guardID
		bestCount, tie := 0, false
		for g, n := range held {
			switch {
			case n > bestCount:
				best, bestCount, tie = g, n, false
			case n == bestCount:
				tie = true
			}
		}
		if tie || bestCount < minGuarded {
			continue
		}
		// Check whether an unscoped guard ties or beats best within this scope,
		// or whether a scoped guard ties or beats an unscoped best overall.
		if sc != (engine.FieldKey{}) {
			unscopedInScope := make(map[guardID]int)
			for _, a := range f.accesses {
				if !a.counted() || best.match(a.touch) != scopeSame {
					continue
				}
				for g := range a.guards {
					if g.scope == (engine.FieldKey{}) {
						unscopedInScope[g]++
					}
				}
			}
			for _, n := range unscopedInScope {
				if n >= bestCount {
					tie = true
					break
				}
			}
		} else {
			for otherScope, otherHeld := range byScope {
				if otherScope == (engine.FieldKey{}) {
					continue
				}
				for _, n := range otherHeld {
					if n >= bestCount {
						tie = true
						break
					}
				}
				if tie {
					break
				}
			}
		}
		if tie {
			continue
		}
		total := 0
		for _, a := range f.accesses {
			if _, holds := a.guards[best]; a.counted() && (holds || a.unlocked() && best.match(a.touch) != scopeDifferent) {
				total++
			}
		}
		if total < r.cfg.MinAccesses ||
			float64(bestCount) < r.cfg.DominanceRatio*float64(total) {
			continue
		}
		// One function that selects the field many times under a lock is
		// one piece of evidence, not many. That lock may be held there for
		// another reason.
		holders := make(map[*ssa.Function]bool)
		for _, a := range f.accesses {
			if _, holds := a.guards[best]; holds && a.counted() {
				holders[engine.Frame(a.touch.Fn)] = true
			}
		}
		if len(holders) < minHolderFuncs {
			continue
		}
		f.inferred = append(f.inferred, inferredGuard{
			guard:     best,
			name:      r.guardName(s, f, best),
			protected: bestCount,
			total:     total,
		})
	}
	slices.SortFunc(f.inferred, func(a, b inferredGuard) int {
		return compareGuards(a.guard, b.guard)
	})
}

// guardName returns the display name of a guard, e.g. "Store.mu".
func (r *runner) guardName(s *structStats, f *fieldStats, g guardID) string {
	// Any access that holds the guard gives the concrete lock key.
	var holder *access
	for _, a := range f.accesses {
		if _, ok := a.guards[g]; ok {
			holder = a
			break
		}
	}
	if holder == nil {
		return g.name
	}
	key := holder.guards[g].key
	switch {
	case g.global:
		return key.String()
	case !strings.HasPrefix(g.name, "^"):
		return s.obj.Name() + "." + g.name
	}
	// The lock belongs to an enclosing struct. Find its type by walking
	// from the root of the key to the struct that owns the lock.
	rest := strings.TrimLeft(g.name, "^")
	ownerPath := strings.TrimSuffix(strings.TrimSuffix(key.FieldPath, rest), ".")
	if owner := r.typeAt(holder.touch.Fn, key, splitPath(ownerPath)); owner != "" {
		return owner + "." + rest
	}
	return "(enclosing struct)." + rest
}

// typeAt returns the name of the named struct type found at the field
// path below the root of key, or "" if it cannot be determined.
func (r *runner) typeAt(fn *ssa.Function, key engine.LockKey, path []string) string {
	var t types.Type
	if key.IsGlobal() {
		if key.PkgPath != r.pass.Pkg.Path() {
			return ""
		}
		obj := r.pass.Pkg.Scope().Lookup(key.Symbol)
		if obj == nil {
			return ""
		}
		t = obj.Type()
	} else {
		fn = engine.Frame(fn)
		if key.ParamIdx >= len(fn.Params) {
			return ""
		}
		t = fn.Params[key.ParamIdx].Type()
	}
	for _, name := range path {
		st, ok := derefStruct(t)
		if !ok {
			return ""
		}
		found := false
		for i := range st.NumFields() {
			if st.Field(i).Name() == name {
				t, found = st.Field(i).Type(), true
				break
			}
		}
		if !found {
			return ""
		}
	}
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	if named, ok := types.Unalias(t).(*types.Named); ok {
		return named.Obj().Name()
	}
	return ""
}
