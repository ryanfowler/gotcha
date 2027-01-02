package reach

import (
	"slices"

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

// funcWaits holds the instructions of a function that ordered examines for each goroutine that the function starts.
type funcWaits struct {
	fn    *ssa.Function
	locks []*ssa.Call // the calls for which Signals.LocksElse is true
	waits []wait
}

// wait is an instruction, which starts no goroutine, with its signals.
type wait struct {
	instr   ssa.Instruction
	signals []engine.Signal
}

// waitsOf returns the waits of fn. It keeps them for the next call, which is usually for the same function.
func (s *summarizer) waitsOf(fn *ssa.Function) *funcWaits {
	if s.waits != nil && s.waits.fn == fn {
		return s.waits
	}
	s.waits = &funcWaits{fn: fn}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if call, ok := instr.(*ssa.Call); ok && s.signals.LocksElse(call) {
				s.waits.locks = append(s.waits.locks, call)
			}
			if _, starts := instr.(*ssa.Go); starts {
				continue // the waits of another goroutine
			}
			if signals := s.signals.At(instr); len(signals) > 0 {
				s.waits.waits = append(s.waits.waits, wait{instr, signals})
			}
		}
	}
	return s.waits
}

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
	known := s.waitsOf(fn)
	mayHold := held.MayHold() || slices.ContainsFunc(known.locks, func(call *ssa.Call) bool { return engine.MayPrecede(call, at, nil) })
	frees := func(instr ssa.Instruction) bool { return freesAll(instr, held) }
	for _, e := range known.waits {
		if e.instr == at {
			continue
		}
		_, deferred := e.instr.(*ssa.Defer)
		for _, w := range e.signals {
			if !w.WaitsFor(gives) {
				continue
			}
			if !w.Made() && !deferred && engine.MayPrecede(e.instr, at, nil) && (!w.TakesLock() || handsOver(e.instr, at)) {
				return true
			}
			if mayHold && (deferred || engine.Reaches(at, e.instr, frees, nil)) {
				return true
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
