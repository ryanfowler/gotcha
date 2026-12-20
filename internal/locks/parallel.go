package locks

import (
	"go/ast"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// schedule tells which code of a package can run at the same time.
type schedule struct {
	infos   map[*ssa.Function]*lockset.FuncInfo
	callers map[*ssa.Function][]*lockset.CallSite // without starts
	starts  map[*ssa.Function][]*lockset.CallSite // go statements, and calls such as WaitGroup.Go
	// kept holds the methods that the package keeps as values in its own
	// structs. Their callers are in the package, but they are not known.
	kept map[types.Object]bool
	// replicas holds one method of each type that implements raft.FSM. It
	// stands for all the methods that the raft library calls one at a time.
	replicas map[*types.TypeName]*ssa.Function
}

// root is a place where a run of the package begins.
type root struct {
	fn *ssa.Function
	// started is true for a goroutine of the package, and false for a
	// function that other code calls.
	started bool
}

func newSchedule(funcs []*lockset.FuncInfo) *schedule {
	s := &schedule{
		infos:   make(map[*ssa.Function]*lockset.FuncInfo),
		callers: make(map[*ssa.Function][]*lockset.CallSite),
		starts:  make(map[*ssa.Function][]*lockset.CallSite),
		kept:    make(map[types.Object]bool),

		replicas: make(map[*types.TypeName]*ssa.Function),
	}
	for _, fi := range funcs {
		s.infos[fi.Fn] = fi
		s.noteKept(fi.Fn)
		for _, site := range fi.Calls {
			to := s.callers
			if site.Async {
				to = s.starts
			}
			for _, callee := range site.Callees {
				to[callee] = append(to[callee], site)
			}
			if fn := startedArg(site.Instr.Common()); fn != nil {
				s.starts[fn] = append(s.starts[fn], site)
			}
		}
	}
	return s
}

// noteKept records the methods that fn stores as values in the structs of the
// package.
func (s *schedule) noteKept(fn *ssa.Function) {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			store, ok := instr.(*ssa.Store)
			if !ok {
				continue
			}
			method, ok := store.Val.(*ssa.MakeClosure)
			if !ok {
				continue
			}
			obj := method.Fn.(*ssa.Function).Object() // nil for a function literal
			fa, ok := store.Addr.(*ssa.FieldAddr)
			if ok && obj != nil {
				if fv := fieldVarOf(fa); fv != nil && fv.Pkg() == obj.Pkg() {
					s.kept[obj] = true
				}
			}
		}
	}
}

// startedArg returns the function that a call such as WaitGroup.Go(f)
// starts as a goroutine, or nil.
func startedArg(call *ssa.CallCommon) *ssa.Function {
	callee := call.StaticCallee()
	if callee == nil || callee.Name() != "Go" || len(call.Args) == 0 {
		return nil
	}
	switch f := call.Args[len(call.Args)-1].(type) {
	case *ssa.Function:
		return f
	case *ssa.MakeClosure:
		return f.Fn.(*ssa.Function)
	}
	return nil
}

// above calls visit for fn and for each function that runs fn as part of its
// own run, with the instruction that leads to fn. It starts with at, an
// instruction of fn.
func (s *schedule) above(at ssa.Instruction, visit func(fn *ssa.Function, at ssa.Instruction)) {
	type step struct {
		fn *ssa.Function
		at ssa.Instruction
	}
	seen := make(map[step]bool)
	var walk func(at ssa.Instruction)
	walk = func(at ssa.Instruction) {
		fn := at.Parent()
		if seen[step{fn, at}] {
			return
		}
		seen[step{fn, at}] = true
		visit(fn, at)
		for _, site := range s.callers[fn] {
			walk(site.Instr)
		}
		// Other code gets the closure from its parent, and can call it
		// during the run of the parent.
		if fn.Parent() != nil && len(s.callers[fn]) == 0 && len(s.starts[fn]) == 0 && !keptInField(fn) {
			for _, b := range fn.Parent().Blocks {
				for _, instr := range b.Instrs {
					if mc, ok := instr.(*ssa.MakeClosure); ok && mc.Fn == fn {
						walk(mc)
					}
				}
			}
		}
	}
	walk(at)
}

// anyRoot and fromOutside select the roots that a function wants.
func anyRoot(root) bool       { return true }
func fromOutside(r root) bool { return !r.started }

// roots returns the places where the runs that execute at can begin, and
// that want accepts.
func (s *schedule) roots(at ssa.Instruction, want func(root) bool) []root {
	var out []root
	s.above(at, func(fn *ssa.Function, _ ssa.Instruction) {
		for _, r := range []root{{fn, true}, {fn, false}} {
			if r.started && len(s.starts[fn]) == 0 || !r.started && !s.calledFromOutside(fn) {
				continue
			}
			r.fn = s.serialized(r.fn)
			if want(r) && !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	})
	return out
}

// serialized returns one function that stands for all the functions that never
// run at the same time as fn: the raft library calls the methods of a
// raft.FSM one at a time.
func (s *schedule) serialized(fn *ssa.Function) *ssa.Function {
	switch fn.Name() {
	case "Apply", "ApplyBatch", "Snapshot", "Restore":
	default:
		return fn
	}
	recv := fn.Signature.Recv()
	if recv == nil || !isRaftFSM(recv.Type()) {
		return fn
	}
	t := recv.Type()
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok {
		return fn
	}
	if s.replicas[named.Obj()] == nil {
		s.replicas[named.Obj()] = fn
	}
	return s.replicas[named.Obj()]
}

// isRaftFSM reports whether t has the method Apply(*raft.Log).
func isRaftFSM(t types.Type) bool {
	obj, _, _ := types.LookupFieldOrMethod(t, true, nil, "Apply")
	apply, ok := obj.(*types.Func)
	if !ok || apply.Signature().Params().Len() != 1 {
		return false
	}
	ptr, ok := apply.Signature().Params().At(0).Type().(*types.Pointer)
	if !ok {
		return false
	}
	log, ok := types.Unalias(ptr.Elem()).(*types.Named)
	return ok && log.Obj().Name() == "Log" && log.Obj().Pkg() != nil && log.Obj().Pkg().Path() == "github.com/hashicorp/raft"
}

// calledFromOutside reports whether code that the analysis does not see can
// call fn.
func (s *schedule) calledFromOutside(fn *ssa.Function) bool {
	if fn.Parent() != nil {
		return keptInField(fn)
	}
	if len(s.callers[fn]) == 0 && len(s.starts[fn]) == 0 {
		return !s.kept[fn.Object()]
	}
	if !ast.IsExported(fn.Name()) {
		return false
	}
	recv := fn.Signature.Recv()
	if recv == nil || s.infos[fn] == nil || s.infos[fn].Entry.Unknown {
		return true
	}
	t := recv.Type()
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	return !ok || named.Obj().Exported()
}

// parallel reports whether a and b can run at the same time: they belong to
// two different runs, and neither always ends before the other run starts. If
// one run can execute both, that run can be the only one that does.
//
// The analysis does not see whether other code calls two functions at the
// same time. outside tells that the package is ready for such calls.
func (s *schedule) parallel(a, b ssa.Instruction, outside bool) bool {
	rootsA, rootsB := s.roots(a, anyRoot), s.roots(b, anyRoot)
	if slices.ContainsFunc(rootsA, func(r root) bool { return slices.Contains(rootsB, r) }) {
		return false
	}
	for _, ra := range rootsA {
		for _, rb := range rootsB {
			if !ra.started && !rb.started && !outside {
				continue
			}
			if !s.beforeStart(a, rb) && !s.beforeStart(b, ra) {
				return true
			}
		}
	}
	return false
}

// beforeStart reports whether the code that executes at also starts the
// goroutine r, and at comes first.
func (s *schedule) beforeStart(at ssa.Instruction, r root) bool {
	if !r.started {
		return false
	}
	ways := make(map[*ssa.Function][]ssa.Instruction)
	s.above(at, func(fn *ssa.Function, at ssa.Instruction) { ways[fn] = append(ways[fn], at) })
	common, after := false, false
	for _, site := range s.starts[r.fn] {
		s.above(site.Instr, func(fn *ssa.Function, start ssa.Instruction) {
			for _, way := range ways[fn] {
				if way == start {
					continue // the order is visible in a callee
				}
				common = true
				after = after || engine.MayPrecede(start, way, nil)
			}
		})
	}
	return common && !after
}

// inherited returns the locks that the starter of a goroutine holds during
// the whole run of fn, named in the frame of the starter: the starter waits
// for the goroutine, and then releases the lock.
func (s *schedule) inherited(fn *ssa.Function, visit func(starter *ssa.Function, k engine.LockKey)) {
	if len(fn.Blocks) == 0 || len(fn.Blocks[0].Instrs) == 0 {
		return
	}
	s.above(fn.Blocks[0].Instrs[0], func(fn *ssa.Function, _ ssa.Instruction) {
		for _, start := range s.starts[fn] {
			fi := s.infos[start.Caller]
			if fi == nil {
				continue
			}
			held, _, _ := fi.Entry.Extend(start.Held)
			for _, wait := range fi.Calls {
				callee := wait.Instr.Common().StaticCallee()
				if callee == nil || callee.Name() != "Wait" || !engine.MayPrecede(start.Instr, wait.Instr, nil) {
					continue
				}
				still, _, _ := fi.Entry.Extend(wait.Held)
				for k := range held {
					if still[k] != facts.LockNone {
						visit(start.Caller, k)
					}
				}
			}
		}
	})
}
