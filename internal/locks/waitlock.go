package locks

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// signal is a WaitGroup or a channel through which a goroutine tells that it
// ends. A signal in a field or a package variable has a key. A signal in a local
// variable has only the variable, which function literals share.
type signal struct {
	key   engine.LockKey
	local *ssa.Alloc
}

// signalAt returns the signal in the variable that addr points to.
func signalAt(addr ssa.Value, fn *ssa.Function) (signal, bool) {
	for {
		free, ok := addr.(*ssa.FreeVar)
		if !ok {
			break
		}
		if addr, ok = engine.CapturedValue(free); !ok {
			return signal{}, false
		}
	}
	if alloc, ok := addr.(*ssa.Alloc); ok {
		return signal{local: alloc}, true
	}
	key, ok := engine.ResolveLockKey(addr, fn)
	return signal{key: key}, ok
}

// ending is a goroutine that gives a signal at its end.
type ending struct {
	fn     *ssa.Function
	signal signal // in the frame of fn
	start  ssa.Instruction
	// instr gives the signal, or defers it. It is nil if the goroutine gives the
	// signal each time that it ends.
	instr ssa.Instruction
}

// after reports whether the goroutine can still give the signal after at.
func (e *ending) after(at ssa.Instruction) bool {
	_, deferred := e.instr.(*ssa.Defer)
	return e.instr == nil || canReach(at, e.instr) || deferred && canReach(e.instr, at)
}

// canReach reports whether to can run after from in one call of their function.
func canReach(from, to ssa.Instruction) bool {
	if from.Block() == to.Block() {
		for _, instr := range from.Block().Instrs {
			if instr == from {
				return true
			}
			if instr == to {
				break
			}
		}
	}
	seen := make(map[*ssa.BasicBlock]bool)
	work := append([]*ssa.BasicBlock(nil), from.Block().Succs...)
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if b == to.Block() {
			return true
		}
		if !seen[b] {
			seen[b] = true
			work = append(work, b.Succs...)
		}
	}
	return false
}

// checkWaitsWithLock reports a function that holds a lock while it waits for the
// end of a goroutine, if that goroutine takes the same lock before it ends.
func (ds *deadlockState) checkWaitsWithLock(taken []blocking) {
	byFunc := make(map[*ssa.Function][]*blocking)
	for i := range taken {
		byFunc[taken[i].in.Fn] = append(byFunc[taken[i].in.Fn], &taken[i])
	}
	ends := ds.endings()
	if len(ends) == 0 {
		return
	}
	waits := ds.blockings(ds.waitsIn)
	for i := range waits {
		wait := &waits[i]
		for _, k := range wait.ownLocks() {
			if ds.reportWait(wait, k, ends, byFunc) {
				break
			}
		}
	}
}

func (ds *deadlockState) reportWait(wait *blocking, k engine.LockKey, ends []ending, taken map[*ssa.Function][]*blocking) bool {
	fn := wait.in.Fn
	held, ok := ownerOf(fn, k)
	if !ok {
		return false
	}
	for _, e := range ends {
		if !ds.sameSignal(wait, k, &e) {
			continue
		}
		for _, t := range taken[e.fn] {
			lock, ok := ownerOf(e.fn, t.on.key)
			if !ok || lock != held || !e.after(t.instr) ||
				wait.at.Locks[k] != facts.LockExclusive && t.on.mode != facts.LockExclusive {
				continue
			}
			// The goroutine and the function must use the lock of one object.
			if e.signal.local != nil && t.on.key != k || e.signal.local == nil && !validOrderPair(t.on.key, e.signal.key) {
				continue
			}
			if start, ok := e.start.(ssa.CallInstruction); ok && !passes(start.Common(), e.fn, flagsFor(t.instr)) {
				continue
			}
			evidence := []report.Evidence{
				{Pos: e.start.Pos(), Label: "the goroutine starts here", Kind: report.StepConflict},
				{Pos: t.instr.Pos(), Label: "the goroutine needs " + held.name + " here", Kind: report.StepConflict},
			}
			if t.callee != nil {
				evidence = append(evidence, report.Evidence{Pos: t.on.pos, Label: held.name + " acquired here", Kind: report.StepConflict})
			}
			by := ""
			if wait.callee != nil {
				by = "this call of " + wait.callee.Name() + " "
				evidence = append(evidence, report.Evidence{Pos: wait.on.pos, Label: "waits for the goroutine here", Kind: report.StepConflict})
			}
			msg := fmt.Sprintf("%swaits for a goroutine while holding %s, but the goroutine can need %s at %s before it ends; this can cause a deadlock",
				by, held.name, held.name, ds.r.atPos(t.instr.Pos()))
			ds.emit(fn, report.RuleWaitWithLock, wait.instr.Pos(), held.name, "A wait with "+held.name+" held can block forever", msg, evidence)
			return true
		}
	}
	return false
}

// sameSignal reports whether a wait with lock k held can be for the signal of e.
func (ds *deadlockState) sameSignal(wait *blocking, k engine.LockKey, e *ending) bool {
	if wait.on.local != nil || e.signal.local != nil {
		return wait.on.local == e.signal.local
	}
	a, ok := ownerOf(wait.in.Fn, wait.on.key)
	if !ok || !validOrderPair(k, wait.on.key) {
		return false
	}
	b, ok := ownerOf(e.fn, e.signal.key)
	return ok && a == b
}

// waitsIn returns the places where fi itself waits for a WaitGroup or for the
// close of a channel, with no other way to continue.
func (ds *deadlockState) waitsIn(fi *lockset.FuncInfo) []blocking {
	var out []blocking
	add := func(addr ssa.Value, at lockset.Point, instr ssa.Instruction) {
		if s, ok := signalAt(addr, fi.Fn); ok {
			out = append(out, blocking{in: fi, at: at, on: takenLock{signal: s, pos: instr.Pos()}, instr: instr})
		}
	}
	for _, site := range fi.Calls {
		if m, recv := groupMethod(site.Instr.Common()); m == "Wait" && !site.Async {
			add(recv, fi.AtCall(site), site.Instr)
		}
	}
	for _, b := range fi.Fn.Blocks {
		// The lock state is known at the load of the channel. No call can change
		// it between the load and the receive.
		var loads []ssa.Value
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case ssa.CallInstruction:
				loads = nil
			case *ssa.UnOp:
				switch {
				case x.Op == token.MUL && isChan(x.Type()):
					loads = append(loads, x)
				case x.Op == token.ARROW && slices.Contains(loads, x.X):
					load := x.X.(*ssa.UnOp)
					if at, ok := fi.PointAt(load); ok {
						add(load.X, at, x)
					}
				}
			}
		}
	}
	return out
}

func isChan(t types.Type) bool {
	_, ok := t.Underlying().(*types.Chan)
	return ok
}

// groupMethod returns the name of a method of sync.WaitGroup or errgroup.Group that
// call names, and its receiver.
func groupMethod(call *ssa.CallCommon) (string, ssa.Value) {
	callee := call.StaticCallee()
	if callee == nil || callee.Signature.Recv() == nil || len(call.Args) == 0 {
		return "", nil
	}
	ptr, ok := callee.Signature.Recv().Type().(*types.Pointer)
	if !ok {
		return "", nil
	}
	named, ok := types.Unalias(ptr.Elem()).(*types.Named)
	if !ok || named.Obj().Pkg() == nil {
		return "", nil
	}
	switch named.Obj().Pkg().Path() + "." + named.Obj().Name() {
	case "sync.WaitGroup", "golang.org/x/sync/errgroup.Group":
		recv := call.Args[0]
		// A field can hold a pointer to the group.
		if load, ok := recv.(*ssa.UnOp); ok && load.Op == token.MUL {
			recv = load.X
		}
		return callee.Name(), recv
	}
	return "", nil
}

// endings returns the goroutines of the package that signal their end.
func (ds *deadlockState) endings() []ending {
	var out []ending
	sched := ds.r.schedule()
	for _, fi := range ds.r.locks.Funcs {
		for _, site := range sched.starts[fi.Fn] {
			if !ds.r.cfg.IncludeTests && ds.r.inTestFile(site.Instr.Pos()) {
				continue
			}
			// The function that starts a literal has the same frame.
			if m, recv := groupMethod(site.Instr.Common()); m == "Go" && fi.Fn.Parent() != nil {
				if s, ok := signalAt(recv, site.Caller); ok {
					out = append(out, ending{fn: fi.Fn, signal: s, start: site.Instr})
				}
			}
			for _, b := range fi.Fn.Blocks {
				for _, instr := range b.Instrs {
					call, ok := instr.(ssa.CallInstruction)
					if !ok {
						continue
					}
					addr := givenSignal(call.Common())
					if addr == nil {
						continue
					}
					if s, ok := signalAt(addr, fi.Fn); ok {
						out = append(out, ending{fn: fi.Fn, signal: s, start: site.Instr, instr: instr})
					}
				}
			}
		}
	}
	return out
}

// givenSignal returns the address of the WaitGroup of a call of Done, or of the
// channel that a call closes. It returns nil for another call.
func givenSignal(call *ssa.CallCommon) ssa.Value {
	if m, recv := groupMethod(call); m == "Done" {
		return recv
	}
	if b, ok := call.Value.(*ssa.Builtin); ok && b.Name() == "close" {
		if load, ok := call.Args[0].(*ssa.UnOp); ok && load.Op == token.MUL {
			return load.X
		}
	}
	return nil
}
