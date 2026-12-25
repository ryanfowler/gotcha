package races

import (
	"go/types"

	"golang.org/x/tools/go/ssa"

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

// onceFunc returns the *sync.Once receiver (or sync.OnceFunc/OnceValue/
// OnceValues call) and the callback of a once-guarded call.
func onceFunc(call ssa.CallInstruction) (once, fn ssa.Value, ok bool) {
	common := call.Common()
	if callee := common.StaticCallee(); callee != nil && len(common.Args) == 2 {
		if m, ok := callee.Object().(*types.Func); ok && m.Pkg() != nil &&
			m.Pkg().Path() == "sync" && engine.RecvName(m) == "Once" && m.Name() == "Do" {
			return common.Args[0], common.Args[1], true
		}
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
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.Call:
			callee := x.Call.StaticCallee()
			if callee == nil || len(x.Call.Args) != 1 || callee.Signature.Recv() != nil {
				return nil
			}
			m, ok := callee.Object().(*types.Func)
			if !ok || m.Pkg() == nil || m.Pkg().Path() != "sync" {
				return nil
			}
			switch m.Name() {
			case "OnceFunc", "OnceValue", "OnceValues":
				return x
			}
			return nil
		case *ssa.ChangeType:
			v = x.X
		case *ssa.FreeVar:
			val, ok := engine.CapturedValue(x)
			if !ok {
				return nil
			}
			v = val
		case *ssa.UnOp:
			if isLoad(x) {
				if val, ok := engine.SoleValue(x.X); ok {
					v = val
					continue
				}
			}
			return nil
		default:
			return nil
		}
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
