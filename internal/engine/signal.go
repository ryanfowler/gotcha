package engine

import (
	"go/token"
	"go/types"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// This file finds the operations that let another goroutine continue, and the waits for them. The names of two channels can be equal
// although the channels are different. So two operations only possibly have the same object.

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
	// unknown is a call that the search cannot follow. It possibly makes a signal for each wait, or waits for each signal.
	unknown
)

// answers has the operation that lets a goroutine continue after its wait.
var answers = map[signalKind]signalKind{receives: sends, puts: receives, waits: finishes, locks: unlocks}

// Signal is an operation on a channel, a lock, or a group of goroutines.
type Signal struct {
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

// Signals knows the operations of the functions of a package.
type Signals struct {
	prog  *Program
	known map[*ssa.Function][]Signal
	// holds tells whether a value of a type can lead to a signal; see canHold.
	holds map[types.Type]bool
}

// NewSignals returns the operations of the package of prog. Only one goroutine can use the result.
func NewSignals(prog *Program) *Signals {
	return &Signals{prog: prog, known: make(map[*ssa.Function][]Signal), holds: make(map[types.Type]bool)}
}

// Made reports whether the function makes the object of w itself.
func (w Signal) Made() bool { return w.made.object != nil }

// Known reports whether the operation is known. An unknown one is a call that the search cannot follow.
func (w Signal) Known() bool { return w.kind != unknown }

// TakesLock reports whether w takes a lock.
func (w Signal) TakesLock() bool { return w.kind == locks }

// WaitsFor reports whether w is a wait, possibly for one of the signals.
func (w Signal) WaitsFor(gives []Signal) bool {
	if w.kind == unknown {
		return slices.ContainsFunc(gives, func(g Signal) bool { return g.kind != puts && g.kind != waits && g.kind != locks })
	}
	answer, waits := answers[w.kind]
	return waits && slices.ContainsFunc(gives, func(g Signal) bool { return g.kind == unknown || g.kind == answer && w.meets(g) })
}

// meets reports whether two operations possibly have the same object.
func (w Signal) meets(o Signal) bool {
	switch {
	case w.made.object != nil && o.made.object != nil:
		return w.made == o.made
	case w.place != nil && o.place != nil:
		return w.place == o.place
	}
	return true
}

// follows reports whether Of knows the operations of fn.
func (s *Signals) follows(fn *ssa.Function) bool {
	return fn != nil && fn.Pkg == s.prog.SSA.Pkg && len(fn.Blocks) > 0
}

// Of returns the operations of fn, and of the functions of the package that it calls or starts.
func (s *Signals) Of(fn *ssa.Function) []Signal {
	if known, ok := s.known[fn]; ok {
		return known
	}
	s.known[fn] = []Signal{{kind: unknown}} // for a recursive function
	var out []Signal
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			for _, op := range s.At(instr) {
				if !slices.Contains(out, op) {
					out = append(out, op)
				}
			}
		}
	}
	s.known[fn] = out
	return out
}

// At returns the operations that instr makes, also in the functions that it calls or starts.
func (s *Signals) At(instr ssa.Instruction) []Signal {
	out, known := s.direct(instr)
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return out
	}
	common := call.Common()
	callee := Declared(common.StaticCallee())
	if callee == nil && !common.IsInvoke() {
		callee = FunctionOf(Origin(common.Value))
	}
	if s.follows(callee) {
		known = true
		out = append(out, translate(s.Of(callee), callee, common.Args, call)...)
	}
	known = known || (callee != nil || common.IsInvoke() && s.ofRequest(common.Value)) && !slices.ContainsFunc(common.Args, s.canHoldSignal)
	for _, arg := range common.Args {
		if fn := s.functionOf(arg); fn != nil {
			out = append(out, translate(s.Of(fn), fn, nil, call)...)
		}
	}
	if s.LocksElse(call) {
		out = append(out, Signal{kind: locks})
	}
	if !known {
		out = append(out, Signal{kind: unknown})
	}
	return out
}

// functionOf returns the function of the package that the argument arg names, or nil.
func (s *Signals) functionOf(arg ssa.Value) *ssa.Function {
	if fn := FunctionOf(Origin(arg)); fn != nil {
		if fn = DeclaredMethod(fn); s.follows(fn) {
			return fn
		}
	}
	return nil
}

// LocksElse reports whether call possibly takes a lock that is not a mutex of package sync, such as a sync.Locker or a semaphore.
func (s *Signals) LocksElse(call ssa.CallInstruction) bool {
	common := call.Common()
	_, known := s.direct(call)
	return !known && !s.follows(Declared(common.StaticCallee())) && WorksAsLock(common)
}

// canHoldSignal reports whether a function that gets the argument arg can make a signal with it. A function that At follows does not
// count.
func (s *Signals) canHoldSignal(arg ssa.Value) bool {
	if s.functionOf(arg) != nil || s.ofRequest(arg) {
		return false
	}
	switch x := arg.(type) {
	case *ssa.Const:
		return false
	case *ssa.MakeInterface:
		return s.canHoldSignal(x.X)
	case *ssa.Slice: // the other arguments of a function such as log.Print
		if list, ok := x.X.(*ssa.Alloc); ok {
			return slices.ContainsFunc(*list.Referrers(), func(ref ssa.Instruction) bool {
				element, ok := ref.(*ssa.IndexAddr)
				return ok && slices.ContainsFunc(*element.Referrers(), func(ref ssa.Instruction) bool {
					store, ok := ref.(*ssa.Store)
					return !ok || s.canHoldSignal(store.Val)
				})
			})
		}
	}
	return s.canHold(arg.Type())
}

// ofRequest reports whether v surely belongs to one HTTP request, so that it gives no order between two requests: the writer, the request,
// an object that comes only from them, such as r.Body or json.NewDecoder(r.Body), or a new context.
func (s *Signals) ofRequest(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Parameter:
		return PointsTo(x.Type(), "net/http.Request") || IsNamed(x.Type(), "net/http", "ResponseWriter")
	case *ssa.FieldAddr:
		return s.ofRequest(x.X)
	case *ssa.UnOp:
		return x.Op == token.MUL && s.ofRequest(x.X)
	case *ssa.MakeInterface:
		return s.ofRequest(x.X)
	case *ssa.ChangeInterface:
		return s.ofRequest(x.X)
	case *ssa.Extract:
		return s.ofRequest(x.Tuple)
	case *ssa.Call:
		callee, args := x.Call.StaticCallee(), x.Call.Args
		if x.Call.IsInvoke() {
			return s.ofRequest(x.Call.Value) && !slices.ContainsFunc(args, s.canHoldSignal)
		}
		if callee == nil || s.follows(Declared(callee)) || slices.ContainsFunc(args, s.canHoldSignal) {
			return false
		}
		// Without an object of the request, a different package can return an object that all the requests share.
		return slices.ContainsFunc(args, s.ofRequest) || callee.Pkg != nil && callee.Pkg.Pkg.Path() == "context"
	}
	return false
}

// canHold reports whether a value of the type t can lead to a channel, a lock, a group, or a function.
func (s *Signals) canHold(t types.Type) bool {
	found, ok := s.holds[t]
	if !ok {
		found = leadsToSignal(t, make(map[types.Type]bool))
		s.holds[t] = found
	}
	return found
}

func leadsToSignal(t types.Type, seen map[types.Type]bool) bool {
	if seen[t] {
		return false
	}
	seen[t] = true
	if named, ok := types.Unalias(t).(*types.Named); ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "sync" {
		return true
	}
	switch x := t.Underlying().(type) {
	case *types.Chan, *types.Signature, *types.Interface:
		return true
	case *types.Pointer:
		return leadsToSignal(x.Elem(), seen)
	case *types.Slice:
		return leadsToSignal(x.Elem(), seen)
	case *types.Array:
		return leadsToSignal(x.Elem(), seen)
	case *types.Map:
		return leadsToSignal(x.Key(), seen) || leadsToSignal(x.Elem(), seen)
	case *types.Struct:
		for field := range x.Fields() {
			if leadsToSignal(field.Type(), seen) {
				return true
			}
		}
	}
	return false
}

// translate returns the operations of callee as the function of call sees them, which passes args.
func translate(ops []Signal, callee *ssa.Function, args []ssa.Value, call ssa.CallInstruction) []Signal {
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

// direct returns the operations of instr itself. known is true if instr is a call that has no other operations.
func (s *Signals) direct(instr ssa.Instruction) (out []Signal, known bool) {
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
		if !IsTimerChannel(ch) {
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
			return out, true
		}
		callee := common.StaticCallee()
		if callee == nil || len(common.Args) == 0 {
			return nil, false
		}
		op, isMutex := MutexCall(common)
		known = true
		switch {
		case isMutex && op.Acquire:
			add(locks, common.Args[0])
		case isMutex:
			if !takenBefore(x) {
				add(unlocks, common.Args[0])
			}
		case SSAFuncIs(callee, "(*sync.WaitGroup).Wait", "(*golang.org/x/sync/errgroup.Group).Wait"):
			add(waits, common.Args[0])
		case SSAFuncIs(callee, "(*sync.WaitGroup).Add"):
			if n, ok := common.Args[1].(*ssa.Const); !ok || n.Int64() < 0 {
				add(finishes, common.Args[0])
			}
		case SSAFuncIs(callee, "(*sync.WaitGroup).Done"), StartsOnce(x):
			add(finishes, common.Args[0])
			known = !StartsArgument(callee) || s.functionOf(common.Args[len(common.Args)-1]) != nil
		default:
			known = false
		}
	}
	return out, known
}

// takenBefore reports whether the function of unlock surely took this lock itself, so that it does not release the lock of another
// goroutine.
func takenBefore(unlock ssa.CallInstruction) bool {
	key, ok := ResolveLockKey(unlock.Common().Args[0], nil)
	if !ok {
		return false
	}
	released, _ := MutexCall(unlock.Common())
	for _, b := range unlock.Parent().Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			if op, ok := MutexCall(call.Common()); ok && op.Acquire && op.Shared == released.Shared && Dominates(call, unlock) {
				if taken, ok := ResolveLockKey(call.Call.Args[0], nil); ok && taken == key {
					return true
				}
			}
		}
	}
	return false
}

// nameSignal returns a signal with the names of the object v: a channel, or the address of a group or of a lock.
func nameSignal(v ssa.Value) Signal {
	v = Origin(v)
	op := Signal{made: madeAt(v)}
	op.param, _ = v.(*ssa.Parameter)
	switch x := v.(type) {
	case *ssa.Global:
		op.place = x
	case *ssa.FieldAddr:
		if key, ok := ResolveFieldKey(x); ok {
			op.place = key
		}
	}
	if ch, ok := v.Type().Underlying().(*types.Chan); ok {
		op.place = types.TypeString(ch.Elem(), nil)
		if fn := v.Parent(); fn != nil && Frame(fn).TypeParams().Len() > 0 {
			op.place = nil // the callers know the type
		}
	}
	return op
}

// madeAt returns the object of the address or the channel v. It is empty if its function does not make this object.
func madeAt(v ssa.Value) made {
	switch x := Origin(v).(type) {
	case *ssa.Alloc, *ssa.MakeChan:
		return made{object: x}
	case *ssa.FieldAddr:
		at := madeAt(x.X)
		at.path += "." + strconv.Itoa(x.Field)
		return at
	}
	return made{}
}

// DeclaredMethod returns the function of the source that fn calls, if fn is a wrapper that the compiler makes for a method value
// such as c.write. If not, it returns fn itself, without type arguments.
func DeclaredMethod(fn *ssa.Function) *ssa.Function {
	if strings.HasPrefix(fn.Synthetic, "bound method") || strings.HasPrefix(fn.Synthetic, "thunk") {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if call, ok := instr.(*ssa.Call); ok && call.Call.StaticCallee() != nil {
					return Declared(call.Call.StaticCallee())
				}
			}
		}
	}
	return Declared(fn)
}
