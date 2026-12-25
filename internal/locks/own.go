package locks

import (
	"go/constant"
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
// after a wait for its end. Each object must have only one such goroutine at a time.
func (r *runner) readsInWriter(f *fieldStats, a *access) bool {
	if a.touch.Kind == accessWrite {
		return false
	}
	g := r.goroutineOf(a)
	if g == nil {
		return false
	}
	start, ok := r.schedule().starts[g][0].Instr.(*ssa.Go)
	if !ok || len(start.Call.Args) == 0 {
		return false
	}
	ends := r.endSignals(g, a)
	since := r.onlyStart(start, ends)
	if since == nil {
		return false
	}
	for _, w := range f.accesses {
		if w.touch.Kind == accessWrite && !w.touch.Private && r.goroutineOf(w) != g &&
			!writtenBeforeStart(w, start, since) && !waitsBefore(w.touch.At(), w.touch.Addr, ends) {
			return false
		}
	}
	return true
}

// goroutineOf returns the function of the goroutine that alone executes access a, if
// one go statement starts it and the access uses the first argument of that
// statement. It returns nil if there is no such goroutine.
func (r *runner) goroutineOf(a *access) *ssa.Function {
	if !a.touch.BaseOK || a.touch.Base.IsGlobal() || a.touch.Base.ParamIdx != 0 {
		return nil
	}
	sched := r.schedule()
	roots := sched.roots(a.touch.At(), anyRoot)
	if len(roots) != 1 || !roots[0].started {
		return nil
	}
	g := roots[0].fn
	if g.Parent() != nil && objectFrame(a.touch.Fn, g) == g {
		return nil // the access names the object of the function that declares g
	}
	if len(sched.starts[g]) != 1 || !sched.passesObject(g, a.touch.Fn, make(map[*ssa.Function]bool)) {
		return nil
	}
	return g
}

// passesObject reports whether goroutine g calls fn directly, or through functions
// that also pass their first parameter on as the first argument. A function literal
// uses the parameter of the function that declares it. The result is false if the
// package also uses one of the functions as a value: a different goroutine can then
// run it. seen holds the functions that have their own check.
func (s *schedule) passesObject(g, fn *ssa.Function, seen map[*ssa.Function]bool) bool {
	if fn.Parent() == nil && (s.taken[fn] || s.values[fn.Object()]) {
		return false
	}
	if fn == g || seen[fn] {
		return true
	}
	seen[fn] = true
	if fn.Parent() != nil && !onlyCalled(fn) {
		return false
	}
	for _, site := range s.callers[fn] {
		// A deferred call can come after the signal for the end.
		call, ok := site.Instr.(*ssa.Call)
		if !ok || fn.Parent() == nil && !passesFirst(call, g) || !s.passesObject(g, call.Parent(), seen) {
			return false
		}
	}
	return len(s.callers[fn]) > 0
}

// onlyCalled reports whether the function that declares the literal fn only calls it, and
// does not give it to other code.
func onlyCalled(fn *ssa.Function) bool {
	found := false
	for _, b := range fn.Parent().Blocks {
		for _, instr := range b.Instrs {
			literal, ok := instr.(*ssa.MakeClosure)
			if !ok || literal.Fn != fn {
				continue
			}
			found = true
			for _, use := range *literal.Referrers() {
				if _, ok := use.(*ssa.DebugRef); ok {
					continue
				}
				call, ok := use.(*ssa.Call)
				if !ok || call.Call.Value != literal || slices.Contains(call.Call.Args, ssa.Value(literal)) {
					return false
				}
			}
		}
	}
	return found
}

// objectFrame returns the function whose first parameter is the object of the goroutine g in
// the code of fn: g, or the declared function that contains fn.
func objectFrame(fn, g *ssa.Function) *ssa.Function {
	for fn != g && fn.Parent() != nil {
		fn = fn.Parent()
	}
	return fn
}

// passesFirst reports whether the first argument of call, in the goroutine g, is the first
// parameter of the function that contains the call; see objectFrame.
func passesFirst(call *ssa.Call, g *ssa.Function) bool {
	params := objectFrame(call.Parent(), g).Params
	if len(call.Call.Args) == 0 || len(params) == 0 {
		return false
	}
	v := variable(call.Call.Args[0])
	if value, ok := engine.SoleValue(v); ok {
		v = value // a closure captures the parameter
	}
	return v == params[0]
}

// onlyStart returns the instruction from which the object of start has no such
// goroutine until start: the instruction that makes the object, or the test of a field
// that prevents a second start. It returns nil if there is no such instruction.
// ends are the signals for the end of the goroutine.
func (r *runner) onlyStart(start *ssa.Go, ends []*types.Var) ssa.Instruction {
	object := start.Call.Args[0]
	if load, ok := object.(*ssa.UnOp); ok && load.Op == token.MUL {
		if value, ok := engine.SoleValue(load.X); ok {
			object = value
		}
	}
	if alloc, ok := object.(*ssa.Alloc); ok && alloc.Heap && alloc.Parent() == start.Parent() {
		if runsAfter(start, start, alloc) {
			return nil
		}
		return alloc
	}
	if call, ok := object.(*ssa.Call); ok && r.isNew(call) { // a constructor
		if runsAfter(start, start, call) {
			return nil
		}
		return call
	}
	for b := start.Block(); b.Idom() != nil; b = b.Idom() {
		branch, ok := b.Idom().Instrs[len(b.Idom().Instrs)-1].(*ssa.If)
		if !ok || len(b.Preds) != 1 || runsAfter(start, start, nil) {
			continue
		}
		field := zeroField(branch.Cond, b == b.Idom().Succs[0])
		if field != nil && variable(field) == variable(start.Call.Args[0]) && r.keepsSet(field, branch, start, ends) {
			return branch
		}
	}
	return nil
}

// zeroField returns the field that is nil or false if cond has the value holds, or
// nil if cond is not such a test.
func zeroField(cond ssa.Value, holds bool) *ssa.FieldAddr {
	switch x := cond.(type) {
	case *ssa.UnOp:
		if x.Op == token.NOT {
			return zeroField(x.X, !holds)
		}
		if !holds {
			return fieldLoadedBy(x)
		}
	case *ssa.BinOp:
		if x.Op == token.EQL && holds || x.Op == token.NEQ && !holds {
			if engine.IsNilConst(x.Y) {
				return fieldLoadedBy(x.X)
			}
			if engine.IsNilConst(x.X) {
				return fieldLoadedBy(x.Y)
			}
		}
	}
	return nil
}

// keepsSet reports whether the function of start sets field between test and start,
// and no code clears the field before the goroutine ends.
func (r *runner) keepsSet(field *ssa.FieldAddr, test, start ssa.Instruction, ends []*types.Var) bool {
	if r.addressTaken(fieldVarOf(field)) {
		return false
	}
	for f := field; f != nil; f, _ = f.X.(*ssa.FieldAddr) {
		if r.structHasWholeStore(deref(f.X.Type())) {
			return false
		}
	}
	set := false
	for _, addr := range r.addressesOf(fieldVarOf(field)) {
		for _, ref := range *addr.Referrers() {
			store, ok := ref.(*ssa.Store)
			if !ok {
				continue
			}
			if initializes(store, addr) {
				continue
			}
			if !isSet(store.Val) {
				if !waitsBefore(store, addr, ends) {
					return false
				}
			} else if store.Parent() == start.Parent() && variable(addr) == variable(field) &&
				engine.Dominates(test, store) && engine.Dominates(store, start) {
				set = true
			}
		}
	}
	return set
}

// initializes reports whether store sets a field of an object that its function
// makes, and does not use for another purpose before the store.
func initializes(store *ssa.Store, addr *ssa.FieldAddr) bool {
	object, ok := variable(addr).(*ssa.Alloc)
	return ok && !slices.ContainsFunc(*object.Referrers(), func(use ssa.Instruction) bool {
		_, selects := use.(*ssa.FieldAddr)
		return !selects && runsAfter(use, store, object)
	})
}

// addressesOf returns the instructions of the package that select field v.
func (r *runner) addressesOf(v *types.Var) []*ssa.FieldAddr {
	if r.selected == nil {
		r.selected = make(map[*types.Var][]*ssa.FieldAddr)
		for _, fn := range r.prog.Funcs {
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if fa, ok := instr.(*ssa.FieldAddr); ok {
						r.selected[fieldVarOf(fa)] = append(r.selected[fieldVarOf(fa)], fa)
					}
				}
			}
		}
	}
	return r.selected[v]
}

// isSet reports whether v is certainly true, or not nil.
func isSet(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Const:
		return x.Value != nil && x.Value.Kind() == constant.Bool && constant.BoolVal(x.Value)
	case *ssa.Alloc, *ssa.MakeChan, *ssa.MakeMap, *ssa.MakeSlice, *ssa.MakeClosure, *ssa.MakeInterface:
		return true
	}
	return false
}

// runsAfter reports whether instruction b can run after a for the same object, which
// birth makes. birth is nil if the function does not make the object.
func runsAfter(a, b, birth ssa.Instruction) bool {
	return engine.Reaches(a, b, func(instr ssa.Instruction) bool { return instr == birth }, nil)
}

// writtenBeforeStart reports whether write w to the object of start occurs only
// between since and start; see onlyStart.
func writtenBeforeStart(w *access, start *ssa.Go, since ssa.Instruction) bool {
	at := w.touch.At()
	return at.Parent() == start.Parent() && variable(w.touch.Addr) == variable(start.Call.Args[0]) &&
		engine.Dominates(since, at) && engine.Dominates(at, start) && !runsAfter(start, at, since)
}

// endSignals returns the fields of its object with which goroutine g tells that it
// is after access a: a channel that it closes, or a WaitGroup on which it calls Done.
func (r *runner) endSignals(g *ssa.Function, a *access) []*types.Var {
	var ends []*types.Var
	for _, b := range g.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(ssa.CallInstruction)
			if !ok || len(call.Common().Args) != 1 {
				continue
			}
			// The deferred calls of g come after all its other instructions.
			if _, deferred := instr.(*ssa.Defer); !deferred {
				at := a.touch.At()
				if at.Parent() != g || !engine.Dominates(at, instr) || runsAfter(instr, at, nil) {
					continue
				}
			}
			arg := call.Common().Args[0]
			var field *ssa.FieldAddr
			if b, ok := call.Common().Value.(*ssa.Builtin); ok && b.Name() == "close" {
				if field = fieldLoadedBy(arg); field != nil && !r.onlyClosedBy(fieldVarOf(field), call) {
					continue
				}
			} else if isWaitGroupMethod(call.Common().StaticCallee(), "Done") {
				field, _ = arg.(*ssa.FieldAddr)
			}
			if field != nil && variable(field) == g.Params[0] {
				ends = append(ends, fieldVarOf(field))
			}
		}
	}
	return ends
}

// onlyClosedBy reports whether a receive from the channel in field v waits for the
// call end, which closes the channel: no other code can send on it or close it.
func (r *runner) onlyClosedBy(v *types.Var, end ssa.CallInstruction) bool {
	for _, field := range r.addressesOf(v) {
		for _, ref := range *field.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef:
			case *ssa.Store:
				made, isMade := x.Val.(*ssa.MakeChan)
				if x.Addr != field || !engine.IsNilConst(x.Val) && (!isMade || !onlyWaits(made, end, field)) {
					return false
				}
			case *ssa.UnOp:
				if !onlyWaits(x, end, field) {
					return false
				}
			default:
				return false
			}
		}
	}
	return true
}

// onlyWaits reports whether the code uses the channel ch only to receive, to compare
// it, to store it in field, and to close it in the call end.
func onlyWaits(ch ssa.Value, end ssa.CallInstruction, field *ssa.FieldAddr) bool {
	for _, ref := range *ch.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.UnOp, *ssa.BinOp:
		case *ssa.Store:
			if x.Addr != field {
				return false
			}
		case *ssa.ChangeType:
			if ch, ok := x.Type().Underlying().(*types.Chan); !ok || ch.Dir() != types.RecvOnly {
				return false
			}
		case *ssa.Select:
			if slices.ContainsFunc(x.States, func(s *ssa.SelectState) bool { return s.Chan == ch && s.Dir != types.RecvOnly || s.Send == ch }) {
				return false
			}
		default:
			if ref != end {
				return false
			}
		}
	}
	return true
}

// waitsBefore reports whether the function of the write at always waits for one of the
// signals of the same object before the write. addr is the address of the write.
func waitsBefore(at ssa.Instruction, addr ssa.Value, signals []*types.Var) bool {
	if len(signals) == 0 {
		return false
	}
	for _, b := range at.Parent().Blocks {
		for _, instr := range b.Instrs {
			var field *ssa.FieldAddr
			switch x := instr.(type) {
			case *ssa.UnOp:
				if x.Op == token.ARROW {
					field = fieldLoadedBy(x.X)
				}
			case *ssa.Call:
				if isWaitGroupMethod(x.Call.StaticCallee(), "Wait") {
					field, _ = x.Call.Args[0].(*ssa.FieldAddr)
				}
			}
			if field != nil && slices.Contains(signals, fieldVarOf(field)) &&
				variable(field) == variable(addr) && engine.Dominates(instr, at) {
				return true
			}
		}
	}
	return false
}

// fieldLoadedBy returns the address of the field that v is loaded from, or nil.
func fieldLoadedBy(v ssa.Value) *ssa.FieldAddr {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return nil
	}
	field, _ := load.X.(*ssa.FieldAddr)
	return field
}

// variable returns the variable that holds the object at the start of the path v,
// such as s for the address of s.state.network. If a field points to the struct,
// as in s.other.network, it returns the value of that field: two such paths can
// name different objects.
func variable(v ssa.Value) ssa.Value {
	for {
		field, ok := v.(*ssa.FieldAddr)
		if !ok {
			break
		}
		v = field.X
	}
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		switch load.X.(type) {
		case *ssa.Alloc, *ssa.FreeVar:
			return load.X
		}
	}
	return v
}
