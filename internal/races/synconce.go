package races

import (
	"github.com/ryanfowler/gotcha/internal/engine"
)

// A sync.Once runs its function in one call only. Thus, of all the code
// that calls of the same sync.Once lead to, only the code of one call runs.
// Accesses and spawns keep the sync.Once that guards them for that reason.

// unknownOnce stands for a sync.Once that the function cannot name. It can
// be the same as each other sync.Once.
var unknownOnce = &engine.Location{}

// sameOnce reports whether one sync.Once can guard a and b. It is false if
// a or b is nil: no sync.Once guards that code.
func sameOnce(a, b *engine.Location) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Root == nil || b.Root == nil || a.Same(*b)
}

// movedOnce returns a sync.Once of a callee from the view of its caller. If
// the callee has none, the result is outer: the sync.Once that guards the
// call itself, or nil.
func movedOnce(once, outer *engine.Location, move func(engine.Location) (engine.Location, bool)) *engine.Location {
	if once == nil {
		return outer
	}
	if once.Root != nil {
		if loc, ok := move(*once); ok {
			return &loc
		}
	}
	return unknownOnce
}

// excludedByOnce reports whether at most one of the goroutines g and h
// starts, because one sync.Once guards both. The go statements of one call
// can both run. same is true if g and h are one statement in a loop.
func excludedByOnce(s *summary, g, h spawn, same bool) bool {
	if !sameOnce(g.once, h.once) {
		return false
	}
	if !same {
		return g.at != h.at
	}
	// A loop can make a new sync.Once in each iteration.
	birth := g.once.Birth()
	return g.once.Root == nil || birth == nil || !engine.MayPrecede(g.at, birth, nil)
}
