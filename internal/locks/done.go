package locks

import (
	"go/token"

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
// The read needs no lock if each write of the field comes before the start of the
// goroutine, or after a receive that waits for the goroutine.
func (r *runner) closesOwnChannel(f *fieldStats, a *access) bool {
	if a.touch.Kind == accessWrite || a.touch.Addr == nil || a.touch.Addr.Referrers() == nil {
		return false
	}
	for _, ref := range *a.touch.Addr.Referrers() {
		if load, ok := ref.(*ssa.UnOp); !ok || !onlyCloses(load) {
			return false
		}
	}
	for _, w := range f.accesses {
		if w.touch.Kind == accessWrite && !w.touch.Private && !startsAfter(w, a.touch.Fn) && !receivesBefore(f, w) {
			return false
		}
	}
	return true
}

// onlyCloses reports whether the code uses ch only to close it.
func onlyCloses(ch ssa.Value) bool {
	closes := false
	for _, ref := range *ch.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case ssa.CallInstruction:
			b, ok := x.Common().Value.(*ssa.Builtin)
			if !ok || b.Name() != "close" {
				return false
			}
			closes = true
		default:
			return false
		}
	}
	return closes
}

// startsAfter reports whether the function of write w starts the goroutine fn, and
// each start comes after the write.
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
	return starts
}

// receivesBefore reports whether the function of write w always receives from the
// channel in field f before the write.
func receivesBefore(f *fieldStats, w *access) bool {
	for _, b := range w.touch.Fn.Blocks {
		for _, instr := range b.Instrs {
			recv, ok := instr.(*ssa.UnOp)
			if !ok || recv.Op != token.ARROW || !engine.Dominates(recv, w.touch.At()) {
				continue
			}
			if load, ok := recv.X.(*ssa.UnOp); ok && load.Op == token.MUL {
				if addr, ok := load.X.(*ssa.FieldAddr); ok {
					if v, ok := engine.FieldVar(addr); ok && v == f.v {
						return true
					}
				}
			}
		}
	}
	return false
}
