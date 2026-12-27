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
	p.needWaiters()
	return p.reachesWait(call) || p.unknownValue(&call.Call)
}

// unknownValue reports whether a call runs a function value that possibly comes from a different
// function, such as the value of a field:
//
//	s.enter()
//	defer s.leave()
//
// Many functions far away call such a value, for example to write a log entry. Thus this counts
// only for the calls that WaitsBefore examines, and not for those that reachesWait follows.
func (p *Program) unknownValue(call *ssa.CallCommon) bool {
	if _, ok := call.Value.(*ssa.Builtin); ok || call.IsInvoke() || call.StaticCallee() != nil {
		return false
	}
	switch Origin(call.Value).(type) {
	case *ssa.Function, *ssa.MakeClosure:
		return false // eachTarget knows it
	}
	return true
}

// ForeignCall tells what a function of another package does.
type ForeignCall struct {
	Waits  bool // see MayWait
	Locks  bool // the function possibly has a lock when it returns
	Module bool // the package is in the module of the analyzed package
}

// FindWaiters finds the functions that possibly wait for another goroutine before they return.
// Only the first call has an effect: the analyzer that knows the facts of the other packages
// makes it before WaitsBefore needs the result.
func (p *Program) FindWaiters(foreign func(*types.Func) ForeignCall) {
	p.waitersOnce.Do(func() { p.findWaiters(foreign) })
}

// TurnBefore reports whether the function of instr possibly waits for a different run of the
// code before instr, in a way that only its calls or a loop show. A wait for the goroutines of
// the same run does not count.
func (p *Program) TurnBefore(instr ssa.Instruction) bool {
	return slices.ContainsFunc(p.waitsOf(instr.Parent()).turns, func(at ssa.Instruction) bool {
		_, isCall := at.(*ssa.Call)
		return MayPrecede(at, instr, nil) && (isCall || !MayPrecede(instr, at, nil))
	})
}

// MayWait reports whether a function of the package possibly waits for another goroutine before
// it returns.
func (p *Program) MayWait(fn *ssa.Function) bool {
	p.needWaiters()
	return p.waiters.waits[fn]
}

// needWaiters makes sure that the result of FindWaiters exists. Nothing is known about other
// packages if no analyzer called FindWaiters, as for the standard library.
func (p *Program) needWaiters() {
	p.FindWaiters(func(*types.Func) ForeignCall { return ForeignCall{} })
}

// TakesTurn reports whether a function of the package gives its caller a turn: it takes a lock
// and does not release it, or it waits for a channel. If a call through an interface leads to
// the function, the caller does not show this. A wait in a function that fn calls counts only
// if fn has no conditions: most code waits somewhere, for example for a file.
func (p *Program) TakesTurn(fn *ssa.Function) bool {
	p.needWaiters()
	return p.givesTurn(fn)
}

// givesTurn is TakesTurn for the use in findWaiters.
func (p *Program) givesTurn(fn *ssa.Function) bool {
	if len(p.waiters.holds[fn].takes) > 0 || p.hasChannelWait(fn) {
		return true
	}
	return len(fn.Blocks) == 1 && slices.ContainsFunc(fn.Blocks[0].Instrs, func(instr ssa.Instruction) bool {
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
	foreign func(*types.Func) ForeignCall
}

// lockChange has the locks that a function possibly has at its return but not at its start, and
// those that it releases for its caller.
type lockChange struct{ takes, releases []lockName }

// lockName names a lock by its field or its package variable. The locks of two objects of one
// type have one name. It is nil if the code does not show a name.
type lockName any

// reachesWait is hiddenWait for the functions that findWaiters knows.
func (p *Program) reachesWait(call ssa.CallInstruction) bool {
	found := p.unknownWaits(call)
	p.eachTarget(call, func(fn *ssa.Function, direct bool) {
		found = found || p.waiters.waits[fn] || !direct && len(p.waiters.holds[fn].takes) > 0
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
	return ok && !p.endsHere(call) && slices.ContainsFunc(p.waiters.methods[common.Method.Name()], func(method *ssa.Function) bool {
		return types.Implements(method.Signature.Recv().Type(), face) && p.givesTurn(method)
	})
}

// UnknownCallee reports whether a call through an interface can take a turn in a way that the
// package does not show, because the object is of a different package; see TakesTurn.
func (p *Program) UnknownCallee(call ssa.CallInstruction) bool {
	return call.Common().IsInvoke() && len(p.Callees(call)) == 0 && !WorksAsLock(call.Common())
}

// findWaiters examines all functions of the package, and the wrappers that their calls use.
func (p *Program) findWaiters(foreign func(*types.Func) ForeignCall) {
	p.waiters = waiters{foreign: foreign, waits: make(map[*ssa.Function]bool), holds: make(map[*ssa.Function]lockChange), methods: make(map[string][]*ssa.Function)}
	for _, fn := range p.Funcs {
		if fn.Signature.Recv() != nil {
			p.waiters.methods[fn.Name()] = append(p.waiters.methods[fn.Name()], fn)
		}
	}
	callers := make(map[*ssa.Function][]ssa.CallInstruction)
	for _, fn := range p.Funcs {
		p.findLockChange(fn, callers)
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
			if foreign(obj).Waits {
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
func (p *Program) findLockChange(fn *ssa.Function, callers map[*ssa.Function][]ssa.CallInstruction) lockChange {
	if known, ok := p.waiters.holds[fn]; ok {
		return known
	}
	p.waiters.holds[fn] = lockChange{}
	var change lockChange
	if obj, ok := fn.Object().(*types.Func); ok && len(fn.Blocks) == 0 {
		if p.waiters.foreign(obj).Locks {
			change.takes = []lockName{nil}
		}
		p.waiters.holds[fn] = change
		return change
	}
	type use struct {
		at   ssa.Instruction
		lock lockName
	}
	var takes, releases []use
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch instr.(type) {
			case *ssa.Call, *ssa.Defer:
			default:
				continue
			}
			call := instr.(ssa.CallInstruction)
			if op, ok := mutexOp(call.Common()); ok {
				if name := nameOfLock(call.Common()); op.Acquire {
					takes = append(takes, use{instr, name})
				} else {
					releases = append(releases, use{instr, name})
				}
				continue
			}
			p.eachTarget(call, func(target *ssa.Function, _ bool) {
				callers[target] = append(callers[target], call)
				inner := p.findLockChange(target, callers)
				for _, lock := range inner.takes {
					takes = append(takes, use{instr, lock})
				}
				for _, lock := range inner.releases {
					releases = append(releases, use{instr, lock})
				}
			})
		}
	}
	for _, take := range takes {
		if !slices.Contains(change.takes, take.lock) && staysAtReturn(take.at, func(instr ssa.Instruction) bool {
			return slices.Contains(releases, use{instr, take.lock})
		}) {
			change.takes = append(change.takes, take.lock)
		}
	}
	for _, release := range releases {
		if !slices.Contains(change.releases, release.lock) && !slices.ContainsFunc(takes, func(take use) bool {
			_, deferred := release.at.(*ssa.Defer)
			return take.lock == release.lock && (deferred || MayPrecede(take.at, release.at, nil))
		}) {
			change.releases = append(change.releases, release.lock)
		}
	}
	p.waiters.holds[fn] = change
	return change
}

// nameOfLock returns the name of the lock of a call for which mutexOp finds an operation.
func nameOfLock(call *ssa.CallCommon) lockName {
	addr := receiverOf(call)
	if made, ok := call.Value.(*ssa.MakeClosure); ok { // a method value
		addr = made.Bindings[0]
	}
	switch x := addr.(type) {
	case *ssa.Global:
		return x
	case *ssa.FieldAddr:
		if key, ok := ResolveFieldKey(x); ok {
			return key
		}
	}
	return nil
}

// staysAtReturn reports whether the function of the instruction at can return after it without an
// instruction for which ends returns true. A defer statement for which it does counts too, also
// if it always comes before at.
func staysAtReturn(at ssa.Instruction, ends func(ssa.Instruction) bool) bool {
	for _, b := range at.Parent().Blocks {
		for _, instr := range b.Instrs {
			if _, deferred := instr.(*ssa.Defer); deferred && Dominates(instr, at) && ends(instr) {
				return false
			}
		}
	}
	// through reports whether the instructions lead to the end of their block.
	returns := false
	through := func(instrs []ssa.Instruction) bool {
		for _, instr := range instrs {
			if ends(instr) {
				return false
			}
			if _, ok := instr.(*ssa.Return); ok {
				returns = true
			}
		}
		return !returns
	}
	b := at.Block()
	seen := make([]bool, len(b.Parent().Blocks))
	var work []*ssa.BasicBlock
	if through(b.Instrs[slices.Index(b.Instrs, at)+1:]) {
		work = append(work, b.Succs...)
	}
	for len(work) > 0 && !returns {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if !seen[b.Index] {
			seen[b.Index] = true
			if through(b.Instrs) {
				work = append(work, b.Succs...)
			}
		}
	}
	return returns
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
					hidden = hidden || !direct && len(p.waiters.holds[target].takes) > 0
				})
				if hidden && len(p.waiters.holds[fn].takes) > 0 || !known && WorksAsLock(call.Common()) && !p.endsHere(call) {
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
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool { return slices.ContainsFunc(b.Instrs, p.waitsForOthers) })
}

// waitsForOthers is hasChannelWait for one instruction.
func (p *Program) waitsForOthers(instr ssa.Instruction) bool {
	if !p.waitsForChannel(instr) {
		return false
	}
	own := func(ch ssa.Value) bool {
		if made := channelMade(ch); made != nil {
			ch = made
		}
		return p.ownObject(ch)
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
}

// endsHere reports whether a call that works as a lock has no effect after its function. The
// call only examines the callers of the function, or the function calls Unlock for the same
// object, or it waits for an object that no other run gets:
//
//	g := errgroup.WithNErrs(len(disks))
//	...
//	g.Wait()
func (p *Program) endsHere(call ssa.CallInstruction) bool {
	object := receiverOf(call.Common())
	if object == nil {
		return examinesCallers(call.Common().StaticCallee())
	}
	return p.ownObject(object) || unlocksToo(call)
}

// unlocksToo reports whether the function of a call of a lock method also unlocks the same object
// before each return.
func unlocksToo(call ssa.CallInstruction) bool {
	object := receiverOf(call.Common())
	return object != nil && WorksAsLock(call.Common()) && !staysAtReturn(call, func(instr ssa.Instruction) bool {
		other, ok := instr.(ssa.CallInstruction)
		if !ok || !StartsWithWord(calledName(other.Common()), "unlock", "runlock") {
			return false
		}
		of := receiverOf(other.Common())
		return of != nil && sameObject(of, object)
	})
}

// examinesCallers reports whether fn returns the callers of the function that calls it. A
// function can use this to make sure of something, but it does not wait.
func examinesCallers(fn *ssa.Function) bool {
	return SSAFuncIs(fn, "runtime.Caller", "runtime.Callers")
}

// maxOwnDepth is the largest number of calls that ownObject follows.
const maxOwnDepth = 3

// ownObject reports whether v is an object that its function makes, and that only the function
// and the goroutines that it starts can use.
func (p *Program) ownObject(v ssa.Value) bool { return p.newObject(v, 0) && p.staysOwn(v, 0) }

// newObject reports whether v is an object that its function makes, or gets from a function that
// makes it.
func (p *Program) newObject(v ssa.Value, depth int) bool {
	switch x := Origin(v).(type) { // and not the object of a field, which can be shared
	case *ssa.Alloc, *ssa.MakeChan:
		return true
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		if callee == nil || callee.Signature.Recv() != nil || depth == maxOwnDepth {
			return false
		}
		if callee = Declared(callee); len(callee.Blocks) == 0 {
			// The function of another module gets nothing that it can return.
			obj, ok := callee.Object().(*types.Func)
			return ok && !p.waiters.foreign(obj).Module && !slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool { return canCarryPointer(arg.Type()) })
		}
		for _, b := range callee.Blocks {
			if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok &&
				(len(ret.Results) != 1 || !p.newObject(ret.Results[0], depth+1) || !p.staysOwn(ret.Results[0], depth+1)) {
				return false
			}
		}
		return true
	}
	return false
}

// staysOwn reports whether the function of the object v gives it to no other code than the
// goroutines that it starts.
func (p *Program) staysOwn(v ssa.Value, depth int) bool {
	root := Origin(v)
	keeps := func(call *ssa.CallCommon, i int) bool {
		if i == ReceiverArg || i >= len(call.Args) {
			return false
		}
		if _, isFunc := call.Args[i].Type().Underlying().(*types.Signature); isFunc {
			return true // the search follows the object into the function literal
		}
		if _, ok := call.Value.(*ssa.Builtin); ok {
			return true
		}
		callee := call.StaticCallee()
		if callee == nil {
			return false
		}
		if callee = Declared(callee); len(callee.Blocks) == 0 {
			return i == 0 && callee.Signature.Recv() != nil // such as (*sync.WaitGroup).Done
		}
		return depth < maxOwnDepth && i < len(callee.Params) && p.staysOwn(callee.Params[i], depth+1)
	}
	return !slices.ContainsFunc(CallEscapes(root, func(call *ssa.Call, i int) bool { return !keeps(&call.Call, i) }), func(at ssa.Instruction) bool {
		start, ok := at.(*ssa.Go)
		if !ok {
			return true
		}
		for i, arg := range start.Call.Args {
			if Origin(arg) == root && !keeps(&start.Call, i) {
				return true
			}
		}
		return false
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
