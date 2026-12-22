package locks

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// closesOwnChannel reports whether access a reads the channel that its goroutine
// closes to tell that it is done:
//
//	func (s *service) Start() {
//		s.mu.Lock()
//		s.done = make(chan struct{})
//		s.mu.Unlock()
//		go s.run()
//	}
//
//	func (s *service) run() { defer close(s.done); ... }
//
// The read needs no lock if each write of the field comes before the only start of
// the goroutine, or after a receive that waits for the goroutine.
func (r *runner) closesOwnChannel(f *fieldStats, a *access) bool {
	if a.touch.Kind == accessWrite {
		return false
	}
	for _, other := range f.accesses {
		// A receive waits for the end of the goroutine only if no code sends.
		if sends(other) || other.touch.Fn == a.touch.Fn && !onlyCloses(other) {
			return false
		}
		if other.touch.Kind == accessWrite && !other.touch.Private && !startsAfter(other, a.touch.Fn) && !receivesBefore(f, other) {
			return false
		}
	}
	return true
}

// loadsOf returns the values that access a loads from its field. It returns false
// if the code uses the address of the field in another way.
func loadsOf(a *access) ([]*ssa.UnOp, bool) {
	if a.touch.Addr == nil || a.touch.Addr.Referrers() == nil {
		return nil, false
	}
	var loads []*ssa.UnOp
	for _, ref := range *a.touch.Addr.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			loads = append(loads, x)
		default:
			return loads, false
		}
	}
	return loads, true
}

// sends reports whether the code sends on the channel that access a loads.
func sends(a *access) bool {
	loads, _ := loadsOf(a)
	for _, ch := range loads {
		for _, ref := range *ch.Referrers() {
			switch x := ref.(type) {
			case *ssa.Send:
				return true
			case *ssa.Select:
				if slices.ContainsFunc(x.States, func(s *ssa.SelectState) bool { return s.Chan == ch && s.Dir == types.SendOnly }) {
					return true
				}
			}
		}
	}
	return false
}

// onlyCloses reports whether the code uses the channel of access a only to close it.
func onlyCloses(a *access) bool {
	loads, ok := loadsOf(a)
	if !ok || len(loads) == 0 {
		return false
	}
	for _, ch := range loads {
		for _, ref := range *ch.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef:
			case ssa.CallInstruction:
				if b, ok := x.Common().Value.(*ssa.Builtin); !ok || b.Name() != "close" {
					return false
				}
			default:
				return false
			}
		}
	}
	return true
}

// startsAfter reports whether the function of write w starts the goroutine fn, and
// each start comes after the write. The function must also examine a field of the
// object before the write. A second call then does not replace the channel of a
// goroutine that runs.
func startsAfter(w *access, fn *ssa.Function) bool {
	starts := false
	for _, b := range w.touch.Fn.Blocks {
		for _, instr := range b.Instrs {
			if start, ok := instr.(*ssa.Go); ok && start.Call.StaticCallee() == fn {
				if !engine.Dominates(w.touch.At(), start) {
					return false
				}
				starts = true
			}
		}
	}
	return starts && ifFieldIsNil(w)
}

// ifFieldIsNil reports whether write w occurs only if a field of its object is nil.
func ifFieldIsNil(w *access) bool {
	field := w.touch.Addr
	if field == nil {
		return false
	}
	for b := w.touch.At().Block(); b.Idom() != nil; b = b.Idom() {
		branch, ok := b.Idom().Instrs[len(b.Idom().Instrs)-1].(*ssa.If)
		if !ok || len(b.Preds) != 1 {
			continue
		}
		cond, ok := branch.Cond.(*ssa.BinOp)
		if !ok || cond.Op != token.EQL && cond.Op != token.NEQ {
			continue
		}
		if null, ok := cond.Y.(*ssa.Const); !ok || !null.IsNil() {
			continue
		}
		ifNil := b.Idom().Succs[0]
		if cond.Op == token.NEQ {
			ifNil = b.Idom().Succs[1]
		}
		if examined := loadedField(cond.X); b == ifNil && examined != nil && examined.X == field.X {
			return true
		}
	}
	return false
}

// receivesBefore reports whether the function of write w always receives from the
// channel in field f of the same object before the write.
func receivesBefore(f *fieldStats, w *access) bool {
	field := w.touch.Addr
	if field == nil {
		return false
	}
	for _, b := range w.touch.Fn.Blocks {
		for _, instr := range b.Instrs {
			recv, ok := instr.(*ssa.UnOp)
			if !ok || recv.Op != token.ARROW || !engine.Dominates(recv, w.touch.At()) {
				continue
			}
			if from := loadedField(recv.X); from != nil && from.X == field.X {
				if v, ok := engine.FieldVar(from); ok && v == f.v {
					return true
				}
			}
		}
	}
	return false
}

// loadedField returns the address of the field that v is loaded from, or nil.
func loadedField(v ssa.Value) *ssa.FieldAddr {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		if field, ok := load.X.(*ssa.FieldAddr); ok {
			return field
		}
	}
	return nil
}
