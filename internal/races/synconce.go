package races

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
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

// onceFunc returns the *sync.Once receiver (or sync.OnceFunc/OnceValue/
// OnceValues call) and the callback of a once-guarded call.
func onceFunc(call ssa.CallInstruction) (once, fn ssa.Value, ok bool) {
	common := call.Common()
	if len(common.Args) == 2 && engine.FuncIs(engine.CalleeOf(common), "(*sync.Once).Do") {
		return common.Args[0], common.Args[1], true
	}
	// Check calls to a function value created by sync.OnceFunc / OnceValue / OnceValues.
	if !common.IsInvoke() && len(common.Args) == 0 {
		if orig := resolveOnceWrapper(common.Value); orig != nil {
			return orig, orig.Call.Args[0], true
		}
	}
	return nil, nil, false
}

func resolveOnceWrapper(v ssa.Value) *ssa.Call {
	x, ok := engine.Origin(v).(*ssa.Call)
	if ok && len(x.Call.Args) == 1 &&
		engine.FuncIs(engine.CalleeOf(&x.Call), "sync.OnceFunc", "sync.OnceValue", "sync.OnceValues") {
		return x
	}
	return nil
}

// alreadyOnce reports whether sync.Once.Do on loc has already run on every
// path reaching at.
func (s *summary) alreadyOnce(loc engine.Location, at ssa.Instruction) bool {
	for _, o := range s.onces {
		if o.loc.Same(loc) && engine.Dominates(o.at, at) {
			return true
		}
	}
	return false
}

// ranOnce is like alreadyOnce, for a sync.Once that can be nil or not known.
func (s *summary) ranOnce(once *engine.Location, at ssa.Instruction) bool {
	return once != nil && once.Root != nil && s.alreadyOnce(*once, at)
}

// A sync.Once can also order two accesses that are in a different package:
//
//	func (f *Fence) init()       { f.setup.Do(func() { f.done = make(chan struct{}) }) }
//	func (f *Fence) Wait()       { f.init(); <-f.done }
//	func (f *Fence) Open() bool  { f.init(); return isClosed(f.done) }
//
// The write is complete when a call of Do returns. For this, the sync.Once and the memory must be fields of one struct. Two accesses of the
// same memory then have the same sync.Once, and not only one with the same name.

// orderedByOnce reports whether a sync.Once orders x and y: its function makes one of them, and the other one comes after a call of Do.
// If its function makes both, only one goroutine runs it.
func orderedByOnce(x, y *access) bool {
	return x.loc.Same(y.loc) && slices.ContainsFunc(x.beside, func(a facts.OnceBeside) bool {
		return slices.ContainsFunc(y.beside, func(b facts.OnceBeside) bool { return a.Name == b.Name && (a.Inside || b.Inside) })
	})
}

// addOnces tells each access of s about the calls of Do that always come before it.
func (s *summary) addOnces() {
	for _, o := range s.onces {
		for i := range s.accesses {
			if a := &s.accesses[i]; engine.Dominates(o.at, a.step()) {
				a.addOnce(o.loc, false)
			}
		}
	}
}

// addOnce adds once to the access if both are fields of one struct. An element of a slice or a map is not always the same struct.
func (a *access) addOnce(once engine.Location, inside bool) {
	i, j := strings.LastIndexByte(a.loc.Path, '.'), strings.LastIndexByte(once.Path, '.')
	if a.loc.Root != once.Root || i < 0 || j < 0 || a.loc.Path[:i] != once.Path[:j] || strings.Contains(a.loc.Path, "[") {
		return
	}
	if o := (facts.OnceBeside{Name: once.Path[j+1:], Inside: inside}); !slices.Contains(a.beside, o) {
		a.beside = append(slices.Clip(a.beside), o)
	}
}

// keptOnce reports whether call calls Do of a sync.Once in a field that only this package can replace, and that it does not replace.
func (c *checker) keptOnce(call ssa.CallInstruction) bool {
	once, _, ok := onceFunc(call)
	field, isField := once.(*ssa.FieldAddr)
	if !ok || !isField {
		return false
	}
	v, ok := engine.FieldVar(field)
	return ok && !v.Exported() && c.stable(field)
}
