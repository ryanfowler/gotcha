package locks

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds two goroutines that take the locks of two objects in opposite orders:
//
//	go swap1(x, y) // locks x.a, then y.b
//	go swap2(y, x) // locks y.b, then x.a
//
// The functions alone show no defect, because their parameters can be any objects; see validOrderPair. Here, one function starts
// both runs, so its values tell which locks the runs take.
//
// The analysis follows only the code that each run surely executes first, up to the second lock. It gives up at a branch, at an
// operation that can wait or release a lock, and at a call that it cannot follow. Thus no condition, common lock, or event can
// separate the two runs.

// maxRunDepth is the largest number of calls that a run is followed into.
const maxRunDepth = 4

// exactLock is a mutex of one object. Two equal values are the same mutex, for one execution of the code that starts the runs.
type exactLock struct {
	root ssa.Value // a value of the function that starts the runs, or a package variable
	path string    // the fields from root to the mutex
}

// exactAcquire is a place where a run takes a lock.
type exactAcquire struct {
	lock   exactLock
	field  *types.Var // the field that has the mutex, or nil if the code passes the mutex itself
	name   string
	shared bool
	at     ssa.Instruction
	calls  []ssa.Instruction // the calls that lead to at
}

// runFrame is one call in a run. The frame without a parent is the function that starts the runs.
type runFrame struct {
	fn      *ssa.Function
	call    *ssa.CallCommon  // nil if the call passes no arguments
	literal *ssa.MakeClosure // the called function value, or nil
	parent  *runFrame
}

// firstLocks follows a run from its start to its second lock.
type firstLocks struct {
	taken []exactAcquire
	calls []ssa.Instruction
	// started is called for each goroutine that the first frame starts.
	started func(ssa.CallInstruction)
}

// checkPairOrders reports opposite orders in two runs that one function starts. reported has the orders of the lock pairs for which
// the rule already has a finding.
//
// The locks that the starter and its callers hold do not matter. They can delay a run, but each run can still get its first lock
// before the other run gets its second one.
func (ds *deadlockState) checkPairOrders(reported []*lockOrder) {
	for _, fi := range ds.r.locks.Funcs {
		if !ds.examined(fi) {
			continue
		}
		base := &runFrame{fn: fi.Fn}
		for _, site := range fi.Calls {
			if run := startedRun(base, site.Instr); run != nil {
				ds.checkRunsFrom(base, site.Instr, run.firstLocks(), reported)
			}
		}
	}
}

// checkRunsFrom compares the run that start begins, which takes the locks first, with the starter itself after start, and with the
// runs that the starter then begins.
func (ds *deadlockState) checkRunsFrom(base *runFrame, start ssa.CallInstruction, first []exactAcquire, reported []*lockOrder) {
	if len(first) < 2 {
		return
	}
	compare := func(other ssa.Instruction, second []exactAcquire) {
		if !blockEachOther(first, second) || haveFinding(first, second, reported) {
			return
		}
		if _, possible := ds.r.outcomes.Together(start, other); possible {
			ds.reportPairOrder(start, other, first, second)
		}
	}
	rest := &firstLocks{}
	rest.started = func(next ssa.CallInstruction) {
		if run := startedRun(base, next); run != nil {
			compare(next, run.firstLocks())
		}
	}
	rest.follow(base, start, 0)
	if len(rest.taken) == 2 {
		own := rest.taken[1].at
		if calls := rest.taken[1].calls; len(calls) > 0 {
			own = calls[0]
		}
		compare(own, rest.taken)
	}
}

// haveFinding reports whether reported has the orders of both runs as two opposite orders.
func haveFinding(a, b []exactAcquire, reported []*lockOrder) bool {
	return slices.ContainsFunc(reported, func(x *lockOrder) bool {
		return x.isOf(a) && slices.ContainsFunc(reported, func(y *lockOrder) bool {
			return y.isOf(b) && x.from == y.to && x.to == y.from
		})
	})
}

// isOf reports whether o is the order in which run takes its two locks.
func (o *lockOrder) isOf(run []exactAcquire) bool {
	second := run[1]
	if o.callee == nil {
		return o.instr == second.at
	}
	return o.taken == second.at.Pos() && slices.Contains(second.calls, o.instr)
}

// startedRun returns the first call of the goroutine that start begins in the frame base, or nil if start begins none.
func startedRun(base *runFrame, start ssa.CallInstruction) *runFrame {
	run := &runFrame{parent: base}
	switch start.(type) {
	case *ssa.Go:
		run.fn, run.call = start.Common().StaticCallee(), start.Common()
		run.literal, _ = start.Common().Value.(*ssa.MakeClosure)
	case *ssa.Call:
		// Other functions with this name, such as that of errgroup, can have a limit of one goroutine.
		if !engine.FuncIs(engine.CalleeOf(start.Common()), "(*sync.WaitGroup).Go") {
			return nil
		}
		switch f := start.Common().Args[1].(type) {
		case *ssa.Function:
			run.fn = f
		case *ssa.MakeClosure: // of a literal, or of a method value
			run.fn, run.literal = f.Fn.(*ssa.Function), f
		}
	}
	if run.fn == nil || len(run.fn.Blocks) == 0 {
		return nil
	}
	return run
}

// firstLocks returns the first locks of the run that begins with the call f.
func (f *runFrame) firstLocks() []exactAcquire {
	run := &firstLocks{}
	run.follow(f, nil, 0)
	return run.taken
}

// follow adds the locks that the function of frame surely takes after the instruction after, or after its entry if after is nil.
// It returns false if the run must not be followed further.
func (r *firstLocks) follow(frame *runFrame, after ssa.Instruction, depth int) bool {
	block := frame.fn.Blocks[0]
	if after != nil {
		block = after.Block()
	}
	seen := make(map[*ssa.BasicBlock]bool)
	for !seen[block] {
		seen[block] = true
		for _, instr := range block.Instrs {
			if after != nil {
				if instr == after {
					after = nil
				}
				continue
			}
			switch x := instr.(type) {
			case *ssa.Return:
				return true
			case *ssa.Call:
				if !r.call(frame, x, depth) {
					return false
				}
			case *ssa.Go:
				if frame.parent == nil && r.started != nil {
					r.started(x)
				}
			case *ssa.UnOp:
				if x.Op == token.ARROW {
					return false
				}
			case *ssa.If, *ssa.Panic, *ssa.Select, *ssa.Send, *ssa.RunDefers:
				return false
			}
		}
		if len(block.Succs) != 1 {
			return false
		}
		block = block.Succs[0]
	}
	return false
}

// call follows one call of a run. It returns false if the run must not be followed further.
func (r *firstLocks) call(frame *runFrame, call *ssa.Call, depth int) bool {
	common := call.Common()
	if op, ok := engine.MutexCall(common); ok {
		if !op.Acquire || op.Try {
			return false
		}
		lock, ok := frame.lock(common.Args[0])
		if !ok {
			return false
		}
		lock.shared, lock.at, lock.calls = op.Shared, call, slices.Clone(r.calls)
		r.taken = append(r.taken, lock)
		return len(r.taken) < 2
	}
	if _, ok := common.Value.(*ssa.Builtin); ok {
		return true
	}
	callee := engine.CalleeOf(common)
	switch {
	case engine.FuncIs(callee, "(*sync.WaitGroup).Add", "(*sync.WaitGroup).Done"):
		return true
	case engine.FuncIs(callee, "(*sync.WaitGroup).Go"):
		if frame.parent == nil && r.started != nil {
			r.started(call)
		}
		return true
	case engine.FuncIs(callee, "time.Sleep"):
		// A delay before the first lock is usually there to put the runs in an order. A delay between the locks is not.
		return len(r.taken) > 0
	}
	fn := common.StaticCallee()
	if fn == nil || len(fn.Blocks) == 0 || depth == maxRunDepth {
		return false
	}
	r.calls = append(r.calls, call)
	defer func() { r.calls = r.calls[:len(r.calls)-1] }()
	return r.follow(&runFrame{fn: fn, call: common, parent: frame}, nil, depth+1)
}

// lock names the mutex at the address v. It fails if the function that starts the runs does not have a value that leads to the
// mutex through the fields of one struct. A pointer in a field does not count: other code can change it between the two runs.
func (f *runFrame) lock(v ssa.Value) (exactAcquire, bool) {
	var out exactAcquire
	for range engine.MaxSteps {
		v = engine.Origin(v)
		// The value of a captured variable is in the function around the literal.
		for f.parent != nil && v.Parent() != nil && v.Parent() != f.fn {
			f = f.parent
		}
		switch x := v.(type) {
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(x)
			if !ok {
				return out, false
			}
			if out.field == nil {
				out.field, out.name = field, field.Name()
				if key, ok := engine.ResolveFieldKey(x); ok {
					out.name = key.String()
				}
			}
			out.lock.path = field.Name() + "." + out.lock.path
			v = x.X
			continue
		case *ssa.FreeVar:
			// The receiver of a method value.
			if i := slices.Index(f.fn.FreeVars, x); i >= 0 && f.literal != nil {
				v, f = f.literal.Bindings[i], f.parent
				continue
			}
		case *ssa.Parameter:
			if f.call != nil {
				arg, ok := lockset.CallArg(f.call, f.fn, slices.Index(f.fn.Params, x))
				if !ok {
					return out, false
				}
				v, f = arg, f.parent
				continue
			}
		}
		break
	}
	_, global := v.(*ssa.Global)
	out.lock.root = v
	if out.name == "" {
		out.name = v.Name()
		if alloc, ok := v.(*ssa.Alloc); ok && alloc.Comment != "" {
			out.name = alloc.Comment
		}
	}
	return out, global || f.parent == nil
}

// blockEachOther reports whether two runs can each hold the lock that the other one needs.
func blockEachOther(a, b []exactAcquire) bool {
	return len(a) == 2 && len(b) == 2 && a[0].lock == b[1].lock && a[1].lock == b[0].lock && differentLocks(a[0], a[1]) &&
		!(a[0].shared && b[1].shared) && !(a[1].shared && b[0].shared)
}

// differentLocks reports whether a and b are surely two locks. Each mutex is in only one field. For the same field, one object must
// have both, or the code must make the two objects itself: two parameters can be one object.
func differentLocks(a, b exactAcquire) bool {
	made := func(v ssa.Value) bool {
		switch v.(type) {
		case *ssa.Alloc, *ssa.Global:
			return true
		}
		return false
	}
	if a.lock.root == b.lock.root {
		return a.lock.path != b.lock.path
	}
	return a.field != nil && b.field != nil && a.field != b.field || made(a.lock.root) && made(b.lock.root)
}

func (ds *deadlockState) reportPairOrder(start, other ssa.Instruction, a, b []exactAcquire) {
	held, taken := b[0], b[1]
	msg := fmt.Sprintf("lock %s is acquired while holding %s, opposite to the order at %s for the same two objects; the runs from %s and %s can cause a deadlock",
		taken.name, held.name, ds.r.atPos(a[1].at.Pos()), ds.r.atPos(start.Pos()), ds.r.atPos(other.Pos()))
	title := fmt.Sprintf("%s and %s are locked in opposite orders", a[0].name, a[1].name)
	evidence := []report.Evidence{
		{Pos: start.Pos(), Label: "first run starts here", Kind: report.StepConflict},
		{Pos: a[1].at.Pos(), Label: fmt.Sprintf("%s acquired while holding %s", a[1].name, a[0].name), Kind: report.StepConflict},
		{Pos: other.Pos(), Label: "second run is here", Kind: report.StepConflict},
		{Pos: taken.at.Pos(), Label: fmt.Sprintf("%s acquired while holding %s", taken.name, held.name), Kind: report.StepConflict},
	}
	ds.emit(taken.at.Parent(), report.RuleLockOrder, taken.at.Pos(), a[0].name+"<->"+a[1].name, title, msg, evidence)
}
