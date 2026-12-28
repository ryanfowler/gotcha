package engine

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"
)

// HiddenWait reports whether a call can wait in a function that canWait does not follow, or
// can leave a lock that the lock sets do not show. Such a function is far away, or the call
// gets to it through a value: an interface, a method value, a generic function, or an
// argument that the called function runs.
func (p *Program) HiddenWait(call ssa.CallInstruction) bool {
	p.needWaiters()
	return p.reachesWait(call) || p.unknownValue(call.Common())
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
	value := Origin(call.Value)
	switch value.(type) {
	case *ssa.Function, *ssa.MakeClosure:
		return false // eachTarget knows it
	}
	return !IsCancelFunc(value) // a cancel function does not wait
}

// IsCancelFunc reports whether v is the cancel function that a function of the standard library made for a context.
func IsCancelFunc(v ssa.Value) bool {
	result, ok := v.(*ssa.Extract)
	if !ok || result.Index != 1 {
		return false
	}
	call, ok := result.Tuple.(*ssa.Call)
	return ok && SSAFuncIs(call.Call.StaticCallee(), "context.WithCancel", "context.WithCancelCause", "context.WithTimeout",
		"context.WithTimeoutCause", "context.WithDeadline", "context.WithDeadlineCause", "os/signal.NotifyContext")
}

// ForeignCall tells what a function of another package does.
type ForeignCall struct {
	Waits  bool // see MayWait
	Claims bool // see Claims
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
// the same run does not count. For a defer statement, the result is for the deferred call; see BeforeRun.
func (p *Program) TurnBefore(instr ssa.Instruction) bool {
	return p.BeforeRun(instr, p.turnBefore, func(call ssa.CallInstruction) Wait {
		if p.HiddenWait(call) {
			return MayWait
		}
		return NoWait
	}) != NoWait
}

func (p *Program) turnBefore(instr ssa.Instruction) Wait {
	before, after := Before(instr), After(instr)
	for _, at := range p.waitsOf(instr.Parent()).turns {
		if _, isCall := at.(*ssa.Call); before(at) && (isCall || !after(at)) {
			return MayWait
		}
	}
	return NoWait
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
	// methods has the invoked methods of the package that give a turn, by name.
	methods map[string][]*ssa.Function
	foreign func(*types.Func) ForeignCall
}

// lockChange has the locks that a function possibly has at its return but not at its start, and
// those that each run of it releases for its caller.
type lockChange struct {
	takes, releases []lockName
	// unfinished tells that the search still examines the function, because it calls itself.
	unfinished bool
}

// lockName names a lock by its field or its package variable. The locks of two objects of one
// type have one name. If the code does not show such a name, it is a value that only the
// function of the lock has, so no other function can release the lock.
type lockName struct{ is any }

// reachesWait is HiddenWait for the functions that findWaiters knows.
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
	if len(p.waiters.methods) == 0 {
		return false
	}
	common := call.Common()
	if !common.IsInvoke() {
		return false
	}
	methods := p.waiters.methods[common.Method.Name()]
	if len(methods) == 0 || len(p.Callees(call)) > 0 {
		return false
	}
	face, ok := common.Value.Type().Underlying().(*types.Interface)
	return ok && !p.endsHere(call) && slices.ContainsFunc(methods, func(method *ssa.Function) bool {
		return types.Implements(method.Signature.Recv().Type(), face)
	})
}

// UnknownCallee reports whether a call through an interface can take a turn in a way that the
// package does not show, because the object is of a different package; see TakesTurn.
func (p *Program) UnknownCallee(call ssa.CallInstruction) bool {
	return call.Common().IsInvoke() && len(p.Callees(call)) == 0 && !WorksAsLock(call.Common())
}

// findWaiters examines all functions of the package, and the wrappers that their calls use.
func (p *Program) findWaiters(foreign func(*types.Func) ForeignCall) {
	p.waiters = waiters{foreign: foreign, waits: make(map[*ssa.Function]bool), holds: make(map[*ssa.Function]lockChange)}
	callers := make(map[*ssa.Function][]ssa.CallInstruction)
	invoked := make(map[string]bool)
	for _, fn := range p.Funcs {
		p.findLockChange(fn, callers, invoked)
	}
	if len(invoked) > 0 {
		for _, fn := range p.Funcs {
			if fn.Signature.Recv() != nil && invoked[fn.Name()] && p.givesTurn(fn) {
				if p.waiters.methods == nil {
					p.waiters.methods = make(map[string][]*ssa.Function)
				}
				p.waiters.methods[fn.Name()] = append(p.waiters.methods[fn.Name()], fn)
			}
		}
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
// calls of each function to callers, and the names of invoked interface methods to invoked. A
// recursive call has no effect.
func (p *Program) findLockChange(fn *ssa.Function, callers map[*ssa.Function][]ssa.CallInstruction, invoked map[string]bool) lockChange {
	if known, ok := p.waiters.holds[fn]; ok {
		return known
	}
	p.waiters.holds[fn] = lockChange{unfinished: true}
	var change lockChange
	if obj, ok := fn.Object().(*types.Func); ok && len(fn.Blocks) == 0 {
		if p.waiters.foreign(obj).Locks {
			change.takes = []lockName{{fn}}
		}
		p.waiters.holds[fn] = change
		return change
	}
	takes, releases := make(map[lockName][]ssa.Instruction), make(map[lockName][]ssa.Instruction)
	calling := false // fn calls a function whose changes are not known yet
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch instr.(type) {
			case *ssa.Call, *ssa.Defer:
			default:
				continue
			}
			call := instr.(ssa.CallInstruction)
			if call.Common().IsInvoke() {
				invoked[call.Common().Method.Name()] = true
			}
			if op, ok := MutexCall(call.Common()); ok {
				if name := nameOfLock(lockOf(call.Common())); op.Acquire {
					takes[name] = append(takes[name], instr)
				} else {
					releases[name] = append(releases[name], instr)
				}
				continue
			}
			p.eachTarget(call, func(target *ssa.Function, direct bool) {
				callers[target] = append(callers[target], call)
				inner := p.findLockChange(target, callers, invoked)
				calling = calling || inner.unfinished
				for _, lock := range inner.takes {
					lock = lock.atCall(call.Common(), target, direct)
					takes[lock] = append(takes[lock], instr)
				}
				for _, lock := range inner.releases {
					lock = lock.atCall(call.Common(), target, direct)
					releases[lock] = append(releases[lock], instr)
				}
			})
		}
	}
	for lock, at := range takes {
		ends := make(map[ssa.Instruction]bool, len(releases[lock]))
		for _, release := range releases[lock] {
			ends[release] = true
		}
		// A deferred call of Lock runs after the calls of Unlock.
		if slices.ContainsFunc(at, isDeferred) || stayAtReturn(at, func(instr ssa.Instruction) bool { return ends[instr] }) {
			change.takes = append(change.takes, lock)
		}
	}
	for lock, at := range releases {
		start := fn.Blocks[0].Instrs[0]
		ends := func(instr ssa.Instruction) bool { return slices.Contains(at, instr) }
		if !calling && len(takes[lock]) == 0 && (ends(start) || !stayAtReturn([]ssa.Instruction{start}, ends)) {
			change.releases = append(change.releases, lock)
		}
	}
	p.waiters.holds[fn] = change
	return change
}

func isDeferred(instr ssa.Instruction) bool {
	_, ok := instr.(*ssa.Defer)
	return ok
}

// lockOf returns the address of the lock of a call for which MutexCall finds an operation.
func lockOf(call *ssa.CallCommon) ssa.Value {
	if made, ok := call.Value.(*ssa.MakeClosure); ok { // a method value
		return made.Bindings[0]
	}
	return receiverOf(call)
}

// nameOfLock returns the name of the lock at an address. If the field or the variable has a
// pointer to the lock, each use loads it again, thus the name comes from the field.
func nameOfLock(addr ssa.Value) lockName {
	from := addr
	if load, ok := addr.(*ssa.UnOp); ok && isLoad(load) {
		from = load.X
	}
	switch x := from.(type) {
	case *ssa.Global:
		return lockName{x}
	case *ssa.FieldAddr:
		if key, ok := ResolveFieldKey(x); ok {
			return lockName{key}
		}
	}
	return lockName{Origin(addr)}
}

// atCall returns the name that a lock of the function target has in a function that calls it.
func (l lockName) atCall(call *ssa.CallCommon, target *ssa.Function, direct bool) lockName {
	if param, ok := l.is.(*ssa.Parameter); ok && direct {
		if i := slices.Index(target.Params, param); i >= 0 && i < len(call.Args) {
			return nameOfLock(call.Args[i])
		}
	}
	return l
}

// stayAtReturn reports whether the function can return after one of the instructions, without an
// instruction for which ends returns true. The instructions of a block are in their order. A defer statement for which it does counts too, also
// if it always comes before.
func stayAtReturn(at []ssa.Instruction, ends func(ssa.Instruction) bool) bool {
	returns := false
	// through reports whether the instructions lead to the end of their block.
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
	deferredIn := func(instrs []ssa.Instruction) bool {
		return slices.ContainsFunc(instrs, func(instr ssa.Instruction) bool {
			_, deferred := instr.(*ssa.Defer)
			return deferred && ends(instr)
		})
	}
	// always tells which blocks have such a defer statement before them on each path.
	always := make(map[*ssa.BasicBlock]bool)
	var before func(b *ssa.BasicBlock) bool
	before = func(b *ssa.BasicBlock) bool {
		known, ok := always[b]
		if !ok {
			known = b.Idom() != nil && (deferredIn(b.Idom().Instrs) || before(b.Idom()))
			always[b] = known
		}
		return known
	}
	last := make(map[*ssa.BasicBlock]ssa.Instruction) // decides for all of them in its block
	for _, instr := range at {
		last[instr.Block()] = instr
	}
	var work []*ssa.BasicBlock
	for b, instr := range last {
		i := slices.Index(b.Instrs, instr)
		if !before(b) && !deferredIn(b.Instrs[:i]) && through(b.Instrs[i+1:]) {
			work = append(work, b.Succs...)
		}
	}
	seen := make(map[*ssa.BasicBlock]bool)
	for len(work) > 0 && !returns {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if !seen[b] {
			seen[b] = true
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
	switch x := instr.(type) {
	case *ssa.UnOp:
		return p.forOthers(x.X)
	case *ssa.Send:
		return p.forOthers(x.Chan)
	case *ssa.Select:
		return slices.ContainsFunc(x.States, func(s *ssa.SelectState) bool { return p.forOthers(s.Chan) && !IsTimerChannel(s.Chan) })
	}
	return true
}

// forOthers reports whether other runs can use the channel ch.
func (p *Program) forOthers(ch ssa.Value) bool {
	if made := channelMade(ch); made != nil {
		ch = made
	}
	return !p.ownObject(ch)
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
	return object != nil && WorksAsLock(call.Common()) && !stayAtReturn([]ssa.Instruction{call}, func(instr ssa.Instruction) bool {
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
func (p *Program) ownObject(v ssa.Value) bool { return p.newObject(v, 0) && p.staysOwn(v, 0, false) }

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
				(len(ret.Results) != 1 || !p.newObject(ret.Results[0], depth+1) || !p.staysOwn(ret.Results[0], depth+1, true)) {
				return false
			}
		}
		return true
	}
	return false
}

// staysOwn reports whether only the function of the object v, the functions that it calls, and the
// goroutines that it starts can use v. returned tells that the function can also return v.
func (p *Program) staysOwn(v ssa.Value, depth int, returned bool) bool {
	object := Origin(v)
	u := ownUses{prog: p, seen: make(map[ssa.Value]bool)}
	if returned {
		u.returnedBy = object.Parent()
	}
	return u.object(object, depth)
}

// ownUses examines each use of an object. The object stays own only if all the uses are of a kind
// that surely keeps it so: a kind that is not known here can give the object to other code.
type ownUses struct {
	prog       *Program
	returnedBy *ssa.Function // can return the object, or nil
	seen       map[ssa.Value]bool
}

// all reports whether each use of v, apart from debug information, is own.
func (u *ownUses) all(v ssa.Value, own func(ssa.Instruction) bool) bool {
	if u.seen[v] {
		return true
	}
	u.seen[v] = true
	return v.Referrers() != nil && !slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		_, debug := ref.(*ssa.DebugRef)
		return !debug && !own(ref)
	})
}

// object examines the uses of a value that is the object.
func (u *ownUses) object(v ssa.Value, depth int) bool {
	return u.all(v, func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.UnOp:
			return x.Op == token.ARROW
		case *ssa.Send:
			return x.X != v
		case *ssa.Select:
			return !slices.ContainsFunc(x.States, func(s *ssa.SelectState) bool { return s.Send == v })
		case *ssa.BinOp:
			return true
		case *ssa.ChangeType, *ssa.Phi:
			return u.object(x.(ssa.Value), depth)
		case *ssa.Store:
			return x.Val != v || u.variable(x.Addr, depth, u.object)
		case *ssa.MakeClosure:
			return u.captured(x, v, depth, u.object)
		case *ssa.Return:
			return x.Parent() == u.returnedBy
		case ssa.CallInstruction:
			return u.arguments(x.Common(), v, depth, u.object)
		}
		return false
	})
}

// function examines the uses of a function literal that has the object.
func (u *ownUses) function(v ssa.Value, depth int) bool {
	return u.all(v, func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.ChangeType, *ssa.Phi:
			return u.function(x.(ssa.Value), depth)
		case *ssa.Store:
			return u.variable(x.Addr, depth, u.function)
		case *ssa.MakeClosure:
			return u.captured(x, v, depth, u.function)
		case ssa.CallInstruction:
			return u.arguments(x.Common(), v, depth, u.function)
		}
		return false
	})
}

// variable examines the uses of a local variable. value examines what a load of it gives.
func (u *ownUses) variable(addr ssa.Value, depth int, value func(ssa.Value, int) bool) bool {
	switch addr.(type) {
	case *ssa.Alloc, *ssa.FreeVar:
	default:
		return false
	}
	return u.all(addr, func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.UnOp:
			return value(x, depth)
		case *ssa.Store:
			return x.Addr == addr
		case *ssa.MakeClosure:
			return u.captured(x, addr, depth, func(v ssa.Value, depth int) bool { return u.variable(v, depth, value) })
		}
		return false
	})
}

// captured examines a function literal that captures v. inside examines v in its code.
func (u *ownUses) captured(literal *ssa.MakeClosure, v ssa.Value, depth int, inside func(ssa.Value, int) bool) bool {
	fn, ok := literal.Fn.(*ssa.Function)
	if !ok || !u.function(literal, depth) {
		return false
	}
	for i, bound := range literal.Bindings {
		if bound == v && !inside(fn.FreeVars[i], depth) {
			return false
		}
	}
	return true
}

// arguments examines a call that gets v. inside examines v in the code of the called function.
func (u *ownUses) arguments(call *ssa.CallCommon, v ssa.Value, depth int, inside func(ssa.Value, int) bool) bool {
	if !slices.Contains(call.Args, v) {
		return !call.IsInvoke() // the call of the function v
	}
	if builtin, ok := call.Value.(*ssa.Builtin); ok {
		return builtin.Name() == "close" || builtin.Name() == "len" || builtin.Name() == "cap"
	}
	callee := Declared(call.StaticCallee())
	if callee == nil {
		return false
	}
	if len(callee.Blocks) == 0 {
		// A method such as (*sync.WaitGroup).Done, or a function that runs the literal.
		obj, ok := callee.Object().(*types.Func)
		_, isFunc := v.Type().Underlying().(*types.Signature)
		return ok && !u.prog.waiters.foreign(obj).Module &&
			(isFunc || callee.Signature.Recv() != nil && !slices.Contains(call.Args[1:], v))
	}
	for i, arg := range call.Args {
		if arg == v && (depth >= maxOwnDepth || i >= len(callee.Params) || !inside(callee.Params[i], depth+1)) {
			return false
		}
	}
	return true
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

// MutexCall returns the operation of a direct call of a method of a mutex. The mutex is argument 0. A call of a method value has no
// argument for it, and does not count.
func MutexCall(call *ssa.CallCommon) (LockOp, bool) {
	callee := call.StaticCallee()
	if callee == nil || len(call.Args) == 0 {
		return LockOp{}, false
	}
	method, ok := callee.Object().(*types.Func)
	if !ok {
		return LockOp{}, false
	}
	return MutexOpOf(method)
}
