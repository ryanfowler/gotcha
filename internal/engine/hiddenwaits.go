package engine

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"
)

// hiddenWait reports whether a call can wait in a function that canWait does not follow, or
// can leave a lock that the lock sets do not show. Such a function is far away, or the call
// gets to it through a value: an interface, a method value, a generic function, or an
// argument that the called function runs.
func (p *Program) hiddenWait(call *ssa.Call) bool {
	p.FindWaiters(func(*types.Func) (waits, locks bool) { return false, false })
	return p.reachesWait(call)
}

// FindWaiters finds the functions that possibly wait for another goroutine before they return.
// foreign tells this for a function of another package, and if the function takes a lock that it
// does not release. Only the first call has an effect: the analyzer that knows the facts of the
// other packages makes it before WaitsBefore needs the result.
func (p *Program) FindWaiters(foreign func(*types.Func) (waits, locks bool)) {
	p.waitersOnce.Do(func() { p.findWaiters(foreign) })
}

// MayWait reports whether a function of the package possibly waits for another goroutine before
// it returns. The caller must call FindWaiters first.
func (p *Program) MayWait(fn *ssa.Function) bool { return p.waiters.waits[fn] }

// TakesTurn reports whether a function of the package gives its caller a turn: it takes a lock
// and does not release it, or it waits for a channel. If a call through an interface leads to
// the function, the caller does not show this. A wait in a function that fn calls counts only
// if fn does not much more than this call: most code waits somewhere, for example for a file. The
// caller must call FindWaiters first.
func (p *Program) TakesTurn(fn *ssa.Function) bool {
	if p.waiters.holds[fn] == takesLock || p.hasChannelWait(fn) {
		return true
	}
	if len(fn.Blocks) != 1 {
		return false
	}
	return slices.ContainsFunc(fn.Blocks[0].Instrs, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok {
			return false
		}
		callee := call.Call.StaticCallee()
		return callee != nil && callee.Pkg == fn.Pkg && callee != fn && p.hasChannelWait(callee)
	})
}

// waiters tells which functions possibly waited for another goroutine when they return, or took
// a lock in a way that the lock sets do not show.
type waiters struct {
	waits map[*ssa.Function]bool
	// holds has what a function does to locks, from its start to its return.
	holds map[*ssa.Function]lockChange
	// methods has the methods of the package by name.
	methods map[string][]*ssa.Function
}

// lockChange is the effect of a function on locks. A function that takes a lock and also
// releases one has no effect.
type lockChange int

const (
	keepsLocks lockChange = iota
	takesLock
	releasesLock
)

// reachesWait is hiddenWait for the functions that findWaiters knows.
func (p *Program) reachesWait(call ssa.CallInstruction) bool {
	found := p.unknownWaits(call)
	p.eachTarget(call, func(fn *ssa.Function, direct bool) {
		found = found || p.waiters.waits[fn] || !direct && p.waiters.holds[fn] == takesLock
	})
	return found
}

// eachTarget calls f with each function that a call possibly runs. direct is true if the lock
// sets follow the call.
func (p *Program) eachTarget(call ssa.CallInstruction, f func(fn *ssa.Function, direct bool)) {
	common := call.Common()
	if callee := common.StaticCallee(); callee != nil {
		f(Declared(callee), callee.Pkg != nil && callee.Synthetic == "")
	} else {
		for _, callee := range p.Callees(call) {
			f(callee, false)
		}
	}
	for _, arg := range common.Args {
		if fn := FuncValue(arg); fn != nil {
			f(Declared(fn), false)
		}
	}
}

// unknownWaits is reachesWait for a call through an interface for which the package does not show
// the object. Another package can put an object of this package there. The object is not known,
// so only what its method does itself counts, and not what it does in other functions.
func (p *Program) unknownWaits(call ssa.CallInstruction) bool {
	common := call.Common()
	if !common.IsInvoke() || len(p.Callees(call)) > 0 {
		return false
	}
	face, ok := common.Value.Type().Underlying().(*types.Interface)
	return ok && !endsHere(call) && slices.ContainsFunc(p.waiters.methods[common.Method.Name()], func(method *ssa.Function) bool {
		return types.Implements(method.Signature.Recv().Type(), face) && p.TakesTurn(method)
	})
}

// UnknownCallee reports whether a call through an interface can take a turn in a way that the
// package does not show, because the object is of a different package; see TakesTurn.
func (p *Program) UnknownCallee(call ssa.CallInstruction) bool {
	return call.Common().IsInvoke() && len(p.Callees(call)) == 0 && !WorksAsLock(call.Common())
}

// findWaiters examines all functions of the package, and the wrappers that their calls use.
func (p *Program) findWaiters(foreign func(*types.Func) (waits, locks bool)) {
	p.waiters = waiters{waits: make(map[*ssa.Function]bool), holds: make(map[*ssa.Function]lockChange), methods: make(map[string][]*ssa.Function)}
	for _, fn := range p.Funcs {
		if fn.Signature.Recv() != nil {
			p.waiters.methods[fn.Name()] = append(p.waiters.methods[fn.Name()], fn)
		}
	}
	callers := make(map[*ssa.Function][]ssa.CallInstruction)
	for _, fn := range p.Funcs {
		p.findLockChange(fn, callers, foreign)
	}
	var work []*ssa.Function
	add := func(fn *ssa.Function) {
		if !p.waiters.waits[fn] {
			p.waiters.waits[fn] = true
			work = append(work, fn)
		}
	}
	for fn := range p.waiters.holds {
		if p.waitsItself(fn) {
			add(fn)
		} else if obj, ok := fn.Object().(*types.Func); ok && len(fn.Blocks) == 0 {
			if waits, _ := foreign(obj); waits {
				add(fn)
			}
		}
	}
	for len(work) > 0 {
		fn := work[len(work)-1]
		work = work[:len(work)-1]
		for _, call := range callers[fn] {
			add(call.Parent())
		}
	}
}

// findLockChange finds the effect of fn, and of the functions that it calls, on locks. It adds the
// calls of each function to callers. A recursive call has no effect.
func (p *Program) findLockChange(fn *ssa.Function, callers map[*ssa.Function][]ssa.CallInstruction, foreign func(*types.Func) (waits, locks bool)) lockChange {
	if known, ok := p.waiters.holds[fn]; ok {
		return known
	}
	p.waiters.holds[fn] = keepsLocks
	takes, releases := false, false
	if obj, ok := fn.Object().(*types.Func); ok && len(fn.Blocks) == 0 {
		_, takes = foreign(obj)
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch instr.(type) {
			case *ssa.Call, *ssa.Defer:
				call := instr.(ssa.CallInstruction)
				if op, ok := mutexOp(call.Common()); ok {
					takes, releases = takes || op.Acquire, releases || !op.Acquire
					continue
				}
				p.eachTarget(call, func(target *ssa.Function, _ bool) {
					callers[target] = append(callers[target], call)
					change := p.findLockChange(target, callers, foreign)
					takes, releases = takes || change == takesLock, releases || change == releasesLock
				})
			}
		}
	}
	change := keepsLocks
	if takes && !releases {
		change = takesLock
	} else if releases && !takes {
		change = releasesLock
	}
	p.waiters.holds[fn] = change
	return change
}

// waitsItself reports whether an instruction of fn can wait, or takes a lock that the lock sets
// do not show and that fn does not release.
func (p *Program) waitsItself(fn *ssa.Function) bool {
	if p.hasChannelWait(fn) {
		return true
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch instr.(type) {
			case *ssa.Call, *ssa.Defer:
				call := instr.(ssa.CallInstruction)
				if p.unknownWaits(call) {
					return true
				}
				known, hidden := false, false
				p.eachTarget(call, func(target *ssa.Function, direct bool) {
					known = known || len(target.Blocks) > 0
					hidden = hidden || !direct && p.waiters.holds[target] == takesLock
				})
				if hidden && p.waiters.holds[fn] == takesLock || !known && WorksAsLock(call.Common()) && !endsHere(call) {
					return true
				}
			}
		}
	}
	return false
}

// hasChannelWait reports whether an instruction of fn is an operation on a channel that can wait
// for other runs. A channel that fn makes is only for the goroutines that fn starts:
//
//	errs := make(chan error, len(jobs))
//	...
//	for range jobs { err = errors.Join(err, <-errs) }
func (p *Program) hasChannelWait(fn *ssa.Function) bool {
	own := func(ch ssa.Value) bool {
		if made := channelMade(ch); made != nil {
			return ownObject(made)
		}
		return ownObject(ch)
	}
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			if !p.waitsForChannel(instr) {
				return false
			}
			switch x := instr.(type) {
			case *ssa.UnOp:
				return !own(x.X)
			case *ssa.Send:
				return !own(x.Chan)
			case *ssa.Select:
				return slices.ContainsFunc(x.States, func(s *ssa.SelectState) bool { return !own(s.Chan) && !IsTimerChannel(s.Chan) })
			}
			return true
		})
	})
}

// endsHere reports whether a call that works as a lock has no effect after its function. The
// call only examines the callers of the function, or the function calls Unlock for the same
// object, or it waits for an object that no other run gets:
//
//	g := errgroup.WithNErrs(len(disks))
//	...
//	g.Wait()
func endsHere(call ssa.CallInstruction) bool {
	object := receiverOf(call.Common())
	if object == nil {
		return examinesCallers(call.Common().StaticCallee())
	}
	return ownObject(object) || unlocksToo(call)
}

// unlocksToo reports whether the function of a call of a lock method also unlocks the same object.
func unlocksToo(call ssa.CallInstruction) bool {
	object := receiverOf(call.Common())
	if object == nil || !WorksAsLock(call.Common()) {
		return false
	}
	for _, b := range call.Parent().Blocks {
		for _, instr := range b.Instrs {
			other, ok := instr.(ssa.CallInstruction)
			if !ok || !StartsWithWord(calledName(other.Common()), "unlock", "runlock") {
				continue
			}
			if of := receiverOf(other.Common()); of != nil && sameObject(of, object) {
				return true
			}
		}
	}
	return false
}

// examinesCallers reports whether fn returns the callers of the function that calls it. A
// function can use this to make sure of something, but it does not wait.
func examinesCallers(fn *ssa.Function) bool {
	return SSAFuncIs(fn, "runtime.Caller", "runtime.Callers")
}

// ownObject reports whether v is an object that its function makes, and gives to no other code
// than the goroutines that it starts.
func ownObject(v ssa.Value) bool {
	root := Origin(v) // and not the object of a field, which can be shared
	switch x := root.(type) {
	case *ssa.Alloc, *ssa.MakeChan:
	case *ssa.Call:
		// Such a function has no object that it can return, apart from a package variable.
		callee := x.Call.StaticCallee()
		if callee == nil || callee.Signature.Recv() != nil || slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool {
			return canCarryPointer(arg.Type()) && !IsNamed(arg.Type(), "context", "Context")
		}) {
			return false
		}
	default:
		return false
	}
	return !slices.ContainsFunc(CallEscapes(root, nil), func(at ssa.Instruction) bool {
		_, starts := at.(*ssa.Go)
		return !starts
	})
}

// receiverOf returns the receiver of a call of a method, or nil.
func receiverOf(call *ssa.CallCommon) ssa.Value {
	if call.IsInvoke() {
		return call.Value
	}
	if callee := call.StaticCallee(); callee != nil && callee.Signature.Recv() != nil && len(call.Args) > 0 {
		return call.Args[0]
	}
	return nil
}

// mutexOp returns the operation of a direct call of a method of a mutex.
func mutexOp(call *ssa.CallCommon) (LockOp, bool) {
	callee := call.StaticCallee()
	if callee == nil {
		return LockOp{}, false
	}
	method, ok := callee.Object().(*types.Func)
	if !ok {
		return LockOp{}, false
	}
	return MutexOpOf(method)
}
