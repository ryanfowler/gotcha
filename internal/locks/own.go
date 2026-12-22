package locks

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// readsInWriter reports whether access a reads field f in a goroutine that needs
// no lock for it, because no other code writes the field while the goroutine runs:
//
//	func (s *service) Start() {
//		s.mu.Lock()
//		defer s.mu.Unlock()
//		if s.done == nil {
//			s.done = make(chan struct{})
//			go s.run()
//		}
//	}
//
//	func (s *service) run() {
//		defer close(s.done)
//		s.count++ // with the lock, for the other readers
//		log.Print(s.count)
//	}
//
// Each write of the field must be in the goroutine itself, before its start, or
// after a wait for its end. Each object must have only one such goroutine.
func (r *runner) readsInWriter(f *fieldStats, a *access) bool {
	if a.touch.Kind == accessWrite {
		return false
	}
	g := r.goroutineOf(a)
	if g == nil || !onReceiver(a) {
		return false
	}
	start, ok := r.schedule().starts[g][0].Instr.(*ssa.Go)
	if !ok || !startsNewObject(start) && ifFieldTested(start) == nil || engine.MayPrecede(start, start, newObject(start)) {
		return false
	}
	var ends []*types.Var // found on first use
	for _, w := range f.accesses {
		if w.touch.Kind != accessWrite || w.touch.Private {
			continue
		}
		if r.goroutineOf(w) == g && onReceiver(w) || writtenBeforeStart(w, start) {
			continue
		}
		if ends == nil {
			ends = r.endSignals(g, a)
		}
		if !waitsBefore(w, ends) {
			return false
		}
	}
	return true
}

// goroutineOf returns the function of the goroutine that alone executes access a,
// if one go statement starts it, or nil.
func (r *runner) goroutineOf(a *access) *ssa.Function {
	sched := r.schedule()
	roots := sched.roots(a.touch.At(), anyRoot)
	if len(roots) != 1 || !roots[0].started || len(sched.starts[roots[0].fn]) != 1 {
		return nil
	}
	return roots[0].fn
}

// onReceiver reports whether access a uses the first parameter of its function. The
// methods of one goroutine get the same object.
func onReceiver(a *access) bool {
	return a.touch.BaseOK && !a.touch.Base.IsGlobal() && a.touch.Base.ParamIdx == 0
}

// newObject returns the instruction that makes the object of the goroutine, or nil.
func newObject(start *ssa.Go) ssa.Instruction {
	for _, arg := range start.Call.Args {
		if alloc, ok := engine.ObjectRoot(arg).(*ssa.Alloc); ok {
			return alloc
		}
	}
	return nil
}

// writtenBeforeStart reports whether write w always comes before start in the same
// function, after the test that prevents a second start.
func writtenBeforeStart(w *access, start *ssa.Go) bool {
	at := w.touch.At()
	if at.Parent() != start.Parent() || !engine.Dominates(at, start) {
		return false
	}
	test := ifFieldTested(start)
	return startsNewObject(start) || test != nil && engine.Dominates(test, at)
}

// ifFieldTested returns the branch that starts the goroutine only for some values of
// a field of its object, or nil.
func ifFieldTested(start *ssa.Go) *ssa.If {
	if len(start.Call.Args) == 0 {
		return nil
	}
	object := variable(start.Call.Args[0])
	for b := start.Block(); b.Idom() != nil; b = b.Idom() {
		branch, ok := b.Idom().Instrs[len(b.Idom().Instrs)-1].(*ssa.If)
		if !ok || len(b.Preds) != 1 {
			continue
		}
		cond := branch.Cond
		for {
			if not, ok := cond.(*ssa.UnOp); ok && not.Op == token.NOT {
				cond = not.X
				continue
			}
			if cmp, ok := cond.(*ssa.BinOp); ok {
				if _, ok := cmp.Y.(*ssa.Const); ok {
					cond = cmp.X
					continue
				}
			}
			break
		}
		if load, ok := cond.(*ssa.UnOp); ok && load.Op == token.MUL {
			if field, ok := load.X.(*ssa.FieldAddr); ok && variable(field) == object {
				return branch
			}
		}
	}
	return nil
}

// endSignals returns the fields with which goroutine g tells that it is after access
// a: a channel that it closes, or a WaitGroup on which it calls Done.
func (r *runner) endSignals(g *ssa.Function, a *access) []*types.Var {
	ends := []*types.Var{}
	for _, b := range g.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(ssa.CallInstruction)
			if !ok || len(call.Common().Args) != 1 {
				continue
			}
			if _, deferred := instr.(*ssa.Defer); deferred && a.touch.Fn.Parent() != nil ||
				!deferred && (a.touch.Fn != g || !engine.Dominates(a.touch.At(), instr)) {
				continue
			}
			arg := call.Common().Args[0]
			if b, ok := call.Common().Value.(*ssa.Builtin); ok && b.Name() == "close" {
				if load, ok := arg.(*ssa.UnOp); ok && load.Op == token.MUL {
					// If the code sends on the channel, a receive does not
					// wait for the end.
					if v := fieldOfObject(load.X); v != nil && !r.sendsOn(v) {
						ends = append(ends, v)
					}
				}
			} else if isWaitGroupMethod(call.Common().StaticCallee(), "Done") {
				if v := fieldOfObject(arg); v != nil {
					ends = append(ends, v)
				}
			}
		}
	}
	return ends
}

// sendsOn reports whether the package sends on the channel in field v.
func (r *runner) sendsOn(v *types.Var) bool {
	from := func(ch ssa.Value) bool {
		load, ok := ch.(*ssa.UnOp)
		if !ok {
			return false
		}
		field, ok := load.X.(*ssa.FieldAddr)
		return ok && fieldVarOf(field) == v
	}
	for _, fn := range r.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Send:
					if from(x.Chan) {
						return true
					}
				case *ssa.Select:
					if slices.ContainsFunc(x.States, func(s *ssa.SelectState) bool { return s.Dir == types.SendOnly && from(s.Chan) }) {
						return true
					}
				}
			}
		}
	}
	return false
}

// waitsBefore reports whether the function of write w always waits for one of the
// signals of the same object before the write.
func waitsBefore(w *access, signals []*types.Var) bool {
	for _, b := range w.touch.Fn.Blocks {
		for _, instr := range b.Instrs {
			var field ssa.Value
			switch x := instr.(type) {
			case *ssa.UnOp:
				if load, ok := x.X.(*ssa.UnOp); ok && x.Op == token.ARROW {
					field = load.X
				}
			case *ssa.Call:
				if isWaitGroupMethod(x.Call.StaticCallee(), "Wait") {
					field = x.Call.Args[0]
				}
			}
			if field == nil {
				continue
			}
			if v := fieldOfObject(field); v != nil && slices.Contains(signals, v) &&
				variable(field) == variable(w.touch.Addr) && engine.Dominates(instr, w.touch.At()) {
				return true
			}
		}
	}
	return false
}

// fieldOfObject returns the field at address v if a variable holds its struct, or
// nil. The path to the field then names the same object in each method.
func fieldOfObject(v ssa.Value) *types.Var {
	field, ok := v.(*ssa.FieldAddr)
	if !ok {
		return nil
	}
	base := field.X
	if load, ok := base.(*ssa.UnOp); ok && load.Op == token.MUL {
		base = load.X
	}
	if _, nested := base.(*ssa.FieldAddr); nested {
		return nil
	}
	return fieldVarOf(field)
}

// variable returns the variable at the start of the path v, such as s for the
// address of s.state.network.
func variable(v ssa.Value) ssa.Value {
	for {
		switch x := v.(type) {
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.UnOp:
			if x.Op != token.MUL {
				return v
			}
			v = x.X
		default:
			return v
		}
	}
}
