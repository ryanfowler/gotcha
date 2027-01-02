package engine

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// maxWaitDepth is the largest number of calls that WaitsBefore follows to a wait.
const maxWaitDepth = 3

// Wait tells whether code can wait for an event or for a lock that is not of package
// sync. Such a wait can put the code after the work of other goroutines. A larger value
// is a better sign of an order.
type Wait int

const (
	// NoWait: the code shows no such wait.
	NoWait Wait = iota
	// MayWait: the code possibly waits, but most code of this form gives no order. An
	// example is a send on a channel, which often only tells something to another
	// goroutine.
	MayWait
	// Waits: the code waits, and code of this form usually gives an order.
	Waits
)

// WaitsBefore tells whether the function of instr, or a function of the package that it
// calls, can wait before instr. These are the operations on channels:
//
//   - A receive is a wait. A receive in a loop gets events, and does not count in the loop,
//     unless the event is the end of a goroutine.
//   - An operation that gets a semaphore is a wait: the function does the opposite
//     operation on the same channel after instr. This is also so in a loop.
//   - Any other send, and any other select statement without a default case, is only
//     MayWait, and does not count in its loop.
//   - A wait on only some paths of a called function is also only MayWait. This is also so
//     for a wait or a lock that the call hides; see HiddenWait.
//   - After its loop, an operation in a loop is also only MayWait.
//
// For a defer statement, the result is for the deferred call; see BeforeRun.
//
// Several analyzers can call WaitsBefore at the same time.
func (p *Program) WaitsBefore(instr ssa.Instruction) Wait {
	return p.BeforeRun(instr, p.waitsBefore, func(call ssa.CallInstruction) Wait { return p.callWait(call, 0) })
}

// BeforeRun returns the result of before for instr. It is for functions such as WaitsBefore, which look for a wait before an
// instruction. A deferred call runs only at an end of its function, so the code between the two can wait too:
//
//	defer s.finish()
//	s.wg.Wait()
//
// Thus for a defer statement, BeforeRun also calls before for each end that runs the deferred call. The ends are alternatives: one
// run without a wait is sufficient, so the end with the smallest result counts. A later defer statement runs its call first. The
// function call gives the result for such a call.
func (p *Program) BeforeRun(instr ssa.Instruction, before func(ssa.Instruction) Wait, call func(ssa.CallInstruction) Wait) Wait {
	found := before(instr)
	if _, ok := instr.(*ssa.Defer); !ok || found == Waits {
		return found
	}
	fn, after := p.waitsOf(instr.Parent()), After(instr)
	atEnd, returns := Waits, false
	for _, end := range fn.ends {
		if !after(end) || onOtherSide(instr, end) {
			continue
		}
		here, beforeEnd := before(end), Before(end)
		for _, x := range fn.defers {
			if here == Waits {
				break
			}
			if !after(x) || !beforeEnd(x) {
				continue
			}
			kind := call(x)
			if kind == Waits && Reaches(instr, end, func(at ssa.Instruction) bool { return at == x }, nil) {
				kind = MayWait // a run can come to the end without this defer statement
			}
			here = max(here, kind)
		}
		if here <= found { // the other ends cannot change the result
			return found
		}
		atEnd, returns = min(atEnd, here), true
	}
	if !returns { // the function ends only with a panic
		return found
	}
	return atEnd
}

// WaitsAfter reports whether the function of start can wait from start on, and before its caller continues after ret. A deferred call
// runs at the return, and can wait for each goroutine of the function:
//
//	defer s.wg.Wait()
//	go s.run()
func (p *Program) WaitsAfter(start ssa.Instruction, ret *ssa.Return) bool {
	between := func(at ssa.Instruction) bool {
		return (at == start || MayPrecede(start, at, nil)) && MayPrecede(at, ret, nil)
	}
	known := p.waitsOf(ret.Parent())
	return slices.ContainsFunc(known.waits, func(w wait) bool { return between(w.at) }) || slices.ContainsFunc(known.turns, between) ||
		slices.ContainsFunc(known.defers, func(deferred *ssa.Defer) bool {
			return MayPrecede(deferred, ret, nil) && p.callWait(deferred, 0) != NoWait
		})
}

// onOtherSide reports whether a and b are on different sides of one condition, so that no run has both.
func onOtherSide(a, b ssa.Instruction) bool {
	sides := make(map[ssa.Value]bool)
	Conditions(a, func(branch *ssa.If, holds bool) {
		cond, holds := PeelNot(branch.Cond, holds)
		sides[cond] = holds
	})
	found := false
	Conditions(b, func(branch *ssa.If, holds bool) {
		cond, holds := PeelNot(branch.Cond, holds)
		side, known := sides[cond]
		found = found || known && side != holds
	})
	return found
}

func (p *Program) waitsBefore(instr ssa.Instruction) Wait {
	if afterEnd(instr) {
		return Waits
	}
	fn := p.waitsOf(instr.Parent())
	found, before, after := NoWait, Before(instr), After(instr)
	for _, w := range fn.waits {
		if w.kind > found && before(w.at) && !(w.loop && after(w.at)) {
			found = w.kind
		}
	}
	if found == Waits || fn.holdsSemaphore(instr) || p.afterReceive(instr) {
		return Waits
	}
	return found
}

// functionWaits holds the instructions of a function that can wait, and all its
// operations on channels.
type functionWaits struct {
	waits  []wait
	turns  []ssa.Instruction // see TurnBefore
	ops    []channelOp
	defers []*ssa.Defer
	ends   []*ssa.RunDefers // where the deferred calls run
}

type wait struct {
	at   ssa.Instruction
	kind Wait // MayWait or Waits
	loop bool // the operation is in a loop, and counts only after the loop
}

// channelOp is a send or a receive. at is the call or the defer statement if a function
// literal does the operation.
type channelOp struct {
	at       ssa.Instruction
	ch       ssa.Value
	receives bool
	deferred bool
}

// waitsOf returns the waits of fn. The program keeps the result.
func (p *Program) waitsOf(fn *ssa.Function) *functionWaits {
	if known, ok := p.waits.Load(fn); ok {
		return known.(*functionWaits)
	}
	p.needWaiters()
	out := new(functionWaits)
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if kind := p.canWait(instr, 0); kind != NoWait {
				out.waits = append(out.waits, wait{at: instr, kind: kind})
			} else if p.waitsForChannel(instr) {
				out.waits = append(out.waits, wait{at: instr, kind: MayWait, loop: true})
			}
			if call, ok := instr.(*ssa.Call); ok && p.HiddenWait(call) || p.waitsForOthers(instr) {
				out.turns = append(out.turns, instr)
			}
			switch x := instr.(type) {
			case *ssa.Defer:
				out.defers = append(out.defers, x)
			case *ssa.RunDefers:
				out.ends = append(out.ends, x)
			}
			switch x := instr.(type) {
			case *ssa.UnOp:
				if x.Op == token.ARROW {
					out.ops = append(out.ops, channelOp{at: x, ch: x.X, receives: true})
				}
			case *ssa.Send:
				out.ops = append(out.ops, channelOp{at: x, ch: x.Chan})
			case *ssa.Select:
				for _, s := range x.States {
					out.ops = append(out.ops, channelOp{at: x, ch: s.Chan, receives: s.Dir == types.RecvOnly})
				}
			case *ssa.Call, *ssa.Defer:
				lit := x.(ssa.CallInstruction).Common().StaticCallee()
				if lit == nil || lit.Parent() != fn {
					continue
				}
				_, deferred := x.(*ssa.Defer)
				for _, op := range p.waitsOf(lit).ops {
					out.ops = append(out.ops, channelOp{at: x, ch: op.ch, receives: op.receives, deferred: deferred})
				}
			}
		}
	}
	known, _ := p.waits.LoadOrStore(fn, out)
	return known.(*functionWaits)
}

// holdsSemaphore reports whether the function gets a semaphore before instr, and releases
// it after instr:
//
//	s.sem <- struct{}{}
//	defer func() { <-s.sem }()
//
// The channel can also hold a token, which a receive gets and a send gives back.
func (w *functionWaits) holdsSemaphore(instr ssa.Instruction) bool {
	releases := func(get channelOp) bool {
		return slices.ContainsFunc(w.ops, func(op channelOp) bool {
			after := MayPrecede(instr, op.at, get.at) || op.deferred && MayPrecede(op.at, instr, nil)
			return after && op.receives != get.receives && sameObject(op.ch, get.ch)
		})
	}
	for _, get := range w.ops {
		// An operation on only some of the paths to instr often does something else, and only
		// some paths after a select statement have done the operation.
		if _, isSelect := get.at.(*ssa.Select); !isSelect && !get.deferred && Dominates(get.at, instr) && releases(get) {
			return true
		}
	}
	return selected(instr, func(at *ssa.Select, s *ssa.SelectState) bool {
		return releases(channelOp{at: at, ch: s.Chan, receives: s.Dir == types.RecvOnly})
	})
}

// afterReceive reports whether instr is in the case of a select statement that receives,
// and that is not in a loop.
func (p *Program) afterReceive(instr ssa.Instruction) bool {
	return selected(instr, func(at *ssa.Select, s *ssa.SelectState) bool { return s.Dir == types.RecvOnly && !p.InLoop(at) })
}

// selected reports whether instr runs only after a case of a select statement for which
// accept returns true.
func selected(instr ssa.Instruction, accept func(*ssa.Select, *ssa.SelectState) bool) bool {
	for b := instr.Block(); b.Idom() != nil; b = b.Idom() {
		if len(b.Preds) != 1 {
			continue
		}
		if at, state := Selected(b.Preds[0], b); state != nil && accept(at, state) {
			return true
		}
	}
	return false
}

// sameObject reports whether a and b are the value of one variable or one field.
func sameObject(a, b ssa.Value) bool {
	if Origin(a) == Origin(b) {
		return true
	}
	key, ok := ResolveLockKey(a, nil)
	other, same := ResolveLockKey(b, nil)
	return ok && same && key == other
}

// afterEnd reports whether instr is in the case of a select statement that
// receives the end of a goroutine:
//
//	case <-done:
//		use(s.result)
func afterEnd(instr ssa.Instruction) bool {
	return selected(instr, func(_ *ssa.Select, s *ssa.SelectState) bool {
		return s.Dir == types.RecvOnly && tellsEnd(s.Chan, instr.Parent())
	})
}

// tellsEnd reports whether fn makes the channel ch, and starts a goroutine whose
// last operation is a send on ch or a close of ch.
func tellsEnd(ch ssa.Value, fn *ssa.Function) bool {
	made := channelMade(ch)
	if made == nil {
		return false
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			start, ok := instr.(*ssa.Go)
			if !ok {
				continue
			}
			lit, ok := start.Call.Value.(*ssa.MakeClosure)
			if !ok {
				continue
			}
			for i, bound := range lit.Bindings {
				if (bound == ch || channelMade(bound) == made) && endsWith(lit.Fn.(*ssa.Function), lit.Fn.(*ssa.Function).FreeVars[i]) {
					return true
				}
			}
		}
	}
	return false
}

// channelMade returns the statement that makes a channel, for the channel or for a
// variable that always holds it. It returns nil if the code does not show it.
func channelMade(v ssa.Value) *ssa.MakeChan {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		v = load.X
	}
	if cell, ok := v.(*ssa.Alloc); ok {
		v = nil
		for _, ref := range *cell.Referrers() {
			if store, ok := ref.(*ssa.Store); ok && store.Addr == cell {
				if v != nil {
					return nil
				}
				v = store.Val
			}
		}
	}
	made, _ := v.(*ssa.MakeChan)
	return made
}

// endsWith reports whether fn sends on the channel ch, or closes it, and then
// returns. ch is the channel or its variable.
func endsWith(fn *ssa.Function, ch ssa.Value) bool {
	is := func(v ssa.Value) bool {
		load, ok := v.(*ssa.UnOp)
		return v == ch || ok && load.Op == token.MUL && load.X == ch
	}
	closes := func(call *ssa.CallCommon) bool {
		b, ok := call.Value.(*ssa.Builtin)
		return ok && b.Name() == "close" && is(call.Args[0])
	}
	for _, b := range fn.Blocks {
		told := false
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Send:
				told = is(x.Chan)
			case *ssa.Defer:
				if closes(&x.Call) {
					return true
				}
			case *ssa.Call:
				told = closes(&x.Call)
			case *ssa.Store, *ssa.MapUpdate, *ssa.Go:
				told = false // the goroutine still works
			case *ssa.Return:
				if told {
					return true
				}
			}
		}
	}
	return false
}

// canWait tells whether instr can wait, itself or in a function of the package that it
// calls. depth is the number of calls that lead to instr.
func (p *Program) canWait(instr ssa.Instruction, depth int) Wait {
	switch x := instr.(type) {
	case *ssa.UnOp:
		if x.Op == token.ARROW && !p.InLoop(x) {
			return Waits
		}
	case *ssa.Send:
		if !p.InLoop(x) {
			return MayWait
		}
	case *ssa.Select:
		if x.Blocking && !p.InLoop(x) {
			return MayWait
		}
	case *ssa.Call:
		return p.callWait(x, depth)
	}
	return NoWait
}

// callWait is canWait for a call.
func (p *Program) callWait(call ssa.CallInstruction, depth int) Wait {
	callee := call.Common().StaticCallee()
	if depth > 0 && (examinesCallers(callee) || unlocksToo(call)) {
		return NoWait // this has no effect after the called function
	}
	if WorksAsLock(call.Common()) {
		return Waits
	}
	if callee != nil && callee.Pkg != nil && callee.Pkg == call.Parent().Pkg && depth < maxWaitDepth {
		if known := p.calleeWait(callee, depth+1); known != NoWait {
			return known
		}
	}
	if p.HiddenWait(call) {
		return MayWait
	}
	return NoWait
}

// waitsForChannel reports whether instr is an operation on a channel that can wait for a
// goroutine. A loop that receives from a channel which the function gets only for this loop
// gets events:
//
//	for item := range s.list(ctx) {
func (p *Program) waitsForChannel(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.UnOp:
		if x.Op != token.ARROW || IsTimerChannel(x.X) {
			return false
		}
		_, got := Origin(x.X).(*ssa.Call)
		return !got || !p.InLoop(x)
	case *ssa.Send:
		return true
	case *ssa.Select:
		return x.Blocking
	}
	return false
}

type calleeDepth struct {
	fn    *ssa.Function
	depth int
}

// calleeWait tells whether a call of fn can wait. The program keeps the result.
func (p *Program) calleeWait(fn *ssa.Function, depth int) Wait {
	key := calleeDepth{fn, depth}
	if known, ok := p.calleeWaits.Load(key); ok {
		return known.(Wait)
	}
	found := NoWait
	for _, b := range fn.Blocks {
		here := NoWait
		for _, instr := range b.Instrs {
			here = max(here, p.canWait(instr, depth))
		}
		if here == Waits && !always(b) {
			here = MayWait // a wait on some paths can be for something else
		}
		found = max(found, here)
	}
	p.calleeWaits.Store(key, found)
	return found
}

// always reports whether each call of the function of b that returns runs b.
func always(b *ssa.BasicBlock) bool {
	for _, end := range b.Parent().Blocks {
		if _, ok := end.Instrs[len(end.Instrs)-1].(*ssa.Return); ok && !b.Dominates(end) {
			return false
		}
	}
	return true
}

// WorksAsLock reports whether a call can have the effect of a lock. The lock
// sets know the locks of package sync.
func WorksAsLock(call *ssa.CallCommon) bool {
	name := calledName(call)
	if callee := call.StaticCallee(); callee != nil {
		switch pkg := callee.Pkg; {
		case pkg == nil:
		case pkg.Pkg.Path() == "sync":
			return name == "Wait" && callee.Signature.Recv() != nil && strings.HasSuffix(callee.Signature.Recv().Type().String(), "sync.WaitGroup")
		case pkg.Pkg.Path() == "sync/atomic":
			return strings.Contains(name, "Swap")
		case pkg.Pkg.Path() == "runtime":
			return strings.HasPrefix(name, "Caller")
		}
	}
	return StartsWithWord(name, "lock", "rlock", "trylock", "tryrlock", "acquire", "tryacquire", "getlock", "wait")
}

// calledName returns the name of the method or the function that a call names, or "".
func calledName(call *ssa.CallCommon) string {
	if call.IsInvoke() {
		return call.Method.Name()
	}
	if callee := call.StaticCallee(); callee != nil {
		return callee.Name()
	}
	return ""
}

// StartsWithWord reports whether name starts with one of the words, in upper or lower case.
// The word must end there: Lock and lockAll start with lock, but lockfile and Locked do not.
func StartsWithWord(name string, words ...string) bool {
	return slices.ContainsFunc(words, func(word string) bool {
		if len(name) < len(word) || !strings.EqualFold(name[:len(word)], word) {
			return false
		}
		rest := name[len(word):]
		return rest == "" || rest[0] < 'a' || rest[0] > 'z'
	})
}
