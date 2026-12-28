package reach

import (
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

// ordered reports whether two runs of fn possibly start their goroutines with the instruction at so that they never run at the same time.
// held has the locks of fn at this instruction. There are three forms:
//
//   - fn holds a lock and waits until the goroutine ends.
//   - fn takes a lock, and the goroutine releases it.
//   - fn first waits for an event, such as the end of the last goroutine, and this goroutine makes the next one.
func (s *summarizer) ordered(fn *ssa.Function, at ssa.CallInstruction, held lockset.Held) bool {
	gives := s.signals.At(at)
	if len(gives) == 0 {
		return false
	}
	mayHold := held.MayHold()
	frees := func(instr ssa.Instruction) bool { return freesAll(instr, held) }
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if call, ok := instr.(*ssa.Call); ok && s.signals.LocksElse(call) && engine.MayPrecede(call, at, nil) {
				mayHold = true
			}
		}
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if _, starts := instr.(*ssa.Go); starts || instr == at {
				continue // the waits of another goroutine
			}
			_, deferred := instr.(*ssa.Defer)
			for _, w := range s.signals.At(instr) {
				if !w.WaitsFor(gives) {
					continue
				}
				if !w.Made() && !deferred && engine.MayPrecede(instr, at, nil) && (!w.TakesLock() || handsOver(instr, at)) {
					return true
				}
				if mayHold && (deferred || engine.Reaches(at, instr, frees, nil)) {
					return true
				}
			}
		}
	}
	return false
}

// handsOver reports whether the lock that instr takes possibly is still held when the function of at ends, so that the goroutine that at
// starts must release it.
func handsOver(instr ssa.Instruction, at ssa.CallInstruction) bool {
	lock, ok := instr.(*ssa.Call)
	if !ok {
		return true
	}
	if _, ok = engine.MutexCall(lock.Common()); !ok {
		return true
	}
	key, ok := engine.ResolveLockKey(lock.Call.Args[0], nil)
	if !ok {
		return true
	}
	frees := func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		if !ok {
			return false
		}
		op, ok := engine.MutexCall(call.Common())
		if !ok || op.Acquire {
			return false
		}
		freed, ok := engine.ResolveLockKey(call.Common().Args[0], nil)
		return ok && freed == key
	}
	if !engine.Reaches(lock, at, frees, nil) {
		return false
	}
	for _, b := range at.Parent().Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && engine.Reaches(at, ret, frees, nil) {
			return true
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
	op, ok := engine.MutexCall(call.Common())
	if !ok || op.Acquire {
		return false
	}
	key, ok := engine.ResolveLockKey(call.Call.Args[0], nil)
	return ok && held.HoldsOnly(key)
}
