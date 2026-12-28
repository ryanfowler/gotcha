package reach

import (
	"go/token"
	"go/types"
	"slices"
	"strconv"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// This file compares the waits of a function with the signals of a goroutine that it starts. A wait that is possibly for a signal of the
// goroutine can put the runs of the goroutine in an order:
//
//	s.mu.Lock()
//	<-s.done         // the goroutine of an earlier request ends
//	go s.work()      // it closes s.done
//	s.mu.Unlock()
//
// The names of two channels can be equal although the channels are different, and a goroutine can use data after its signal. So the answer
// is never that there surely is an order.

// signalKind is what an operation does to its object.
type signalKind int

const (
	sends    signalKind = iota // also a close
	receives                   // from a channel
	puts                       // into a channel that has possibly no room for a second value
	finishes                   // the work of one goroutine of a group
	waits                      // for all the goroutines of a group
	locks
	unlocks
)

// answers has the operation that lets a goroutine continue after its wait.
var answers = map[signalKind]signalKind{receives: sends, puts: receives, waits: finishes, locks: unlocks}

// signal is an operation on a channel, a lock, or a group of goroutines.
type signal struct {
	kind signalKind
	// place is the field or the package variable that is a lock or a group, or nil. All objects of a type have the same field. For a
	// channel it is the type of the elements, because two fields can have the same channel.
	place any
	// made is set if the function makes the object itself.
	made made
	// param is the parameter that is the object, or nil.
	param *ssa.Parameter
}

// made is an object that a function makes, or a field of this object.
type made struct {
	object ssa.Value
	path   string
	// call is the call or the go statement whose callee makes the object. Each call makes a different one.
	call ssa.CallInstruction
}

// signals knows the operations of the functions of a package.
type signals struct {
	prog  *engine.Program
	pkg   *ssa.Package
	known map[*ssa.Function][]signal
}

func newSignals(prog *engine.Program, pkg *ssa.Package) *signals {
	return &signals{prog: prog, pkg: pkg, known: make(map[*ssa.Function][]signal)}
}

// ordered reports whether two runs of fn possibly start their goroutines with the instruction at so that they never run at the same time.
// held has the locks of fn at this instruction. There are three forms:
//
//   - fn holds a lock and waits until the goroutine ends.
//   - fn takes a lock, and the goroutine releases it.
//   - fn first waits for an event, such as the end of the last goroutine, and this goroutine makes the next one.
func (s *signals) ordered(fn *ssa.Function, at ssa.CallInstruction, held lockset.Held) bool {
	gives := s.at(at)
	if len(gives) == 0 {
		return false
	}
	frees := func(instr ssa.Instruction) bool { return freesAll(instr, held) }
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if _, starts := instr.(*ssa.Go); starts || instr == at {
				continue // the waits of another goroutine
			}
			_, deferred := instr.(*ssa.Defer)
			for _, w := range s.at(instr) {
				if !w.isFor(gives) {
					continue
				}
				if w.made.object == nil && !deferred && engine.MayPrecede(instr, at, nil) {
					return true
				}
				if held.MayHold() && (deferred || engine.Reaches(at, instr, frees, nil)) {
					return true
				}
			}
		}
	}
	return false
}

// freesAll reports whether instr releases the only lock that its function possibly holds.
func freesAll(instr ssa.Instruction, held lockset.Held) bool {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return false
	}
	op, ok := mutexOp(call.Common())
	if !ok || op.Acquire {
		return false
	}
	key, ok := engine.ResolveLockKey(call.Call.Args[0], nil)
	return ok && held.HoldsOnly(key)
}

// isFor reports whether w is a wait, possibly for one of the signals.
func (w signal) isFor(gives []signal) bool {
	answer, waits := answers[w.kind]
	return waits && slices.ContainsFunc(gives, func(g signal) bool { return g.kind == answer && w.meets(g) })
}

// meets reports whether two operations possibly have the same object.
func (w signal) meets(o signal) bool {
	switch {
	case w.made.object != nil && o.made.object != nil:
		return w.made == o.made
	case w.place != nil && o.place != nil:
		return w.place == o.place
	}
	return true
}

// of returns the operations of fn, and of the functions of the package that it calls or starts.
func (s *signals) of(fn *ssa.Function) []signal {
	if fn == nil || fn.Pkg != s.pkg {
		return nil
	}
	if known, ok := s.known[fn]; ok {
		return known
	}
	s.known[fn] = nil // for a recursive function
	var out []signal
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			for _, op := range s.at(instr) {
				if !slices.Contains(out, op) {
					out = append(out, op)
				}
			}
		}
	}
	s.known[fn] = out
	return out
}

// at returns the operations that instr makes, also in the functions that it calls or starts.
func (s *signals) at(instr ssa.Instruction) []signal {
	out := s.direct(instr)
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return out
	}
	common := call.Common()
	for _, arg := range common.Args {
		if fn := engine.FunctionOf(engine.Origin(arg)); fn != nil {
			out = append(out, translate(s.of(declaredMethod(fn)), fn, nil, call)...)
		}
	}
	if callee := common.StaticCallee(); callee != nil {
		out = append(out, translate(s.of(callee), callee, common.Args, call)...)
	}
	return out
}

// translate returns the operations of callee as the function of call sees them, which passes args.
func translate(ops []signal, callee *ssa.Function, args []ssa.Value, call ssa.CallInstruction) []signal {
	if callee.Parent() != nil && len(callee.Params) == 0 {
		return ops // a function literal has the objects of the function that makes it
	}
	out := slices.Clone(ops)
	for i, op := range ops {
		if param := slices.Index(callee.Params, op.param); op.param != nil && param >= 0 && param < len(args) {
			out[i] = nameSignal(args[param])
			out[i].kind = op.kind
		} else if op.made.object != nil && callee.Parent() == nil {
			out[i].made.call = call
		}
	}
	return out
}

// direct returns the operations of instr itself.
func (s *signals) direct(instr ssa.Instruction) []signal {
	var out []signal
	add := func(kind signalKind, v ssa.Value) {
		op := nameSignal(v)
		op.kind = kind
		out = append(out, op)
	}
	send := func(ch ssa.Value) {
		if add(sends, ch); s.prog.PermitsOne(ch) {
			add(puts, ch)
		}
	}
	receive := func(ch ssa.Value) {
		if !engine.IsTimerChannel(ch) {
			add(receives, ch)
		}
	}
	switch x := instr.(type) {
	case *ssa.Send:
		send(x.Chan)
	case *ssa.UnOp:
		if x.Op == token.ARROW {
			receive(x.X)
		}
	case *ssa.Select:
		for _, state := range x.States {
			if state.Dir == types.SendOnly {
				send(state.Chan)
			} else {
				receive(state.Chan)
			}
		}
	case ssa.CallInstruction:
		common := x.Common()
		if b, ok := common.Value.(*ssa.Builtin); ok {
			if b.Name() == "close" {
				add(sends, common.Args[0])
			}
			return out
		}
		callee := common.StaticCallee()
		if callee == nil || len(common.Args) == 0 {
			return nil
		}
		op, isMutex := mutexOp(common)
		switch {
		case isMutex && op.Shared: // readers do not wait for each other
		case isMutex && op.Acquire:
			add(locks, common.Args[0])
		case isMutex:
			if !takenBefore(x) {
				add(unlocks, common.Args[0])
			}
		case engine.SSAFuncIs(callee, "(*sync.WaitGroup).Wait", "(*golang.org/x/sync/errgroup.Group).Wait"):
			add(waits, common.Args[0])
		case engine.SSAFuncIs(callee, "(*sync.WaitGroup).Done"), engine.StartsOnce(x):
			add(finishes, common.Args[0])
		}
	}
	return out
}

// takenBefore reports whether the function of unlock surely took this lock itself, so that it does not release the lock of another
// goroutine.
func takenBefore(unlock ssa.CallInstruction) bool {
	key, ok := engine.ResolveLockKey(unlock.Common().Args[0], nil)
	if !ok {
		return false
	}
	for _, b := range unlock.Parent().Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			if op, ok := mutexOp(call.Common()); ok && op.Acquire && !op.Shared && engine.Dominates(call, unlock) {
				if taken, ok := engine.ResolveLockKey(call.Call.Args[0], nil); ok && taken == key {
					return true
				}
			}
		}
	}
	return false
}

// mutexOp returns the operation of a direct call of a method of a mutex.
func mutexOp(call *ssa.CallCommon) (engine.LockOp, bool) {
	callee := call.StaticCallee()
	if callee == nil || len(call.Args) == 0 {
		return engine.LockOp{}, false
	}
	method, ok := callee.Object().(*types.Func)
	if !ok {
		return engine.LockOp{}, false
	}
	return engine.MutexOpOf(method)
}

// nameSignal returns a signal with the names of the object v: a channel, or the address of a group or of a lock.
func nameSignal(v ssa.Value) signal {
	v = engine.Origin(v)
	op := signal{made: madeAt(v)}
	op.param, _ = v.(*ssa.Parameter)
	switch x := v.(type) {
	case *ssa.Global:
		op.place = x
	case *ssa.FieldAddr:
		if key, ok := engine.ResolveFieldKey(x); ok {
			op.place = key
		}
	}
	if ch, ok := v.Type().Underlying().(*types.Chan); ok {
		op.place = types.TypeString(ch.Elem(), nil)
	}
	return op
}

// madeAt returns the object of the address or the channel v. It is empty if its function does not make this object.
func madeAt(v ssa.Value) made {
	switch x := engine.Origin(v).(type) {
	case *ssa.Alloc, *ssa.MakeChan:
		return made{object: x}
	case *ssa.FieldAddr:
		at := madeAt(x.X)
		at.path += "." + strconv.Itoa(x.Field)
		return at
	}
	return made{}
}
