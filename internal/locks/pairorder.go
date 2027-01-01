package locks

import (
	"fmt"
	"go/token"
	"go/types"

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
	fn     *ssa.Function
	call   *ssa.CallCommon // nil if the call passes no arguments
	parent *runFrame
}

// firstLocks follows a run from its start to its second lock.
type firstLocks struct {
	taken []exactAcquire
	calls []ssa.Instruction
	// started is called for each goroutine that the first frame starts.
	started func(ssa.CallInstruction)
}

// checkPairOrders reports opposite orders in two runs that one function starts. orders has the orders that the rule already
// compared by the types of the objects.
func (ds *deadlockState) checkPairOrders(orders []*lockOrder) {
	compared := make(map[ssa.Instruction]bool)
	for _, o := range orders {
		compared[o.instr] = true
	}
	for _, fi := range ds.r.locks.Funcs {
		if !ds.examined(fi) {
			continue
		}
		for _, site := range fi.Calls {
			// A lock that the starter holds can let one run end before the other one continues.
			if at := fi.AtCall(site); len(at.Locks) > 0 || len(at.Maybe) > 0 || at.LocalUnknown {
				continue
			}
			ds.checkRunsFrom(fi.Fn, site.Instr, compared)
		}
	}
}

// checkRunsFrom compares the run that start begins with fn itself after start, and with the runs that fn then starts.
func (ds *deadlockState) checkRunsFrom(fn *ssa.Function, start ssa.CallInstruction, compared map[ssa.Instruction]bool) {
	base := &runFrame{fn: fn}
	first := locksOfRun(base, start)
	if len(first) < 2 {
		return
	}
	compare := func(other ssa.Instruction, second []exactAcquire) {
		if !blockEachOther(first, second) || byTypes(first, compared) && byTypes(second, compared) {
			return
		}
		if _, possible := ds.r.outcomes.Together(start, other); possible {
			ds.reportPairOrder(start, other, first, second)
		}
	}
	rest := &firstLocks{}
	rest.started = func(next ssa.CallInstruction) {
		if len(rest.taken) == 0 {
			compare(next, locksOfRun(base, next))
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

// byTypes reports whether the rule already compared the order of a run by the types of its objects.
func byTypes(run []exactAcquire, compared map[ssa.Instruction]bool) bool {
	found := compared[run[1].at]
	for _, call := range run[1].calls {
		found = found || compared[call]
	}
	return found
}

// locksOfRun returns the first locks of the goroutine that start begins in the frame base. It returns nil if start begins none.
func locksOfRun(base *runFrame, start ssa.CallInstruction) []exactAcquire {
	frame := &runFrame{parent: base}
	if _, ok := start.(*ssa.Go); ok {
		frame.fn, frame.call = start.Common().StaticCallee(), start.Common()
	} else if _, ok := start.(*ssa.Call); ok && engine.FuncIs(engine.CalleeOf(start.Common()), "(*sync.WaitGroup).Go") {
		// Other functions with this name, such as that of errgroup, can have a limit of one goroutine.
		if literal, ok := start.Common().Args[1].(*ssa.MakeClosure); ok {
			frame.fn = literal.Fn.(*ssa.Function)
		}
	}
	if frame.fn == nil || len(frame.fn.Blocks) == 0 {
		return nil
	}
	run := &firstLocks{}
	run.follow(frame, nil, 0)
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
		lock.shared, lock.at, lock.calls = op.Shared, call, append([]ssa.Instruction(nil), r.calls...)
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
		case *ssa.Parameter:
			if f.call != nil {
				arg, ok := lockset.CallArg(f.call, f.fn, parameterIndex(x))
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

func parameterIndex(p *ssa.Parameter) int {
	for i, other := range p.Parent().Params {
		if other == p {
			return i
		}
	}
	return -1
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
