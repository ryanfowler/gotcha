package locks

import (
	"go/ast"
	"go/token"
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

	// goInvokes holds the names of the interface methods that go statements
	// call. goValues is true if a go statement calls a function value.
	goInvokes map[string]bool
	goValues  bool
	// taken holds the functions that the package uses as values.
	taken map[*ssa.Function]bool
	// values holds the declared functions behind taken: a method value stands
	// for its method. invokes holds the names of the interface methods that the
	// package calls.
	values  map[types.Object]bool
	invokes map[string]bool
	// runs keeps the results of onlyRun.
	runs map[*ssa.Function]onlyRunResult
	// allRoots caches the roots for each function.
	allRoots map[*ssa.Function][]root
	// inheritedLocks caches the inherited locks for each function.
	inheritedLocks map[*ssa.Function][]inheritedLock
}

type inheritedLock struct {
	starter *ssa.Function
	key     engine.LockKey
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

		goInvokes:      make(map[string]bool),
		taken:          make(map[*ssa.Function]bool),
		values:         make(map[types.Object]bool),
		invokes:        make(map[string]bool),
		runs:           make(map[*ssa.Function]onlyRunResult),
		allRoots:       make(map[*ssa.Function][]root),
		inheritedLocks: make(map[*ssa.Function][]inheritedLock),
	}
	for _, fi := range funcs {
		s.infos[fi.Fn] = fi
		s.noteKept(fi.Fn)
		s.noteValues(fi.Fn)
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

// noteValues records the go statements of fn that do not name their function,
// and the functions that fn uses as values.
func (s *schedule) noteValues(fn *ssa.Function) {
	var ops []*ssa.Value
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if g, ok := instr.(*ssa.Go); ok {
				switch {
				case g.Call.IsInvoke():
					s.goInvokes[g.Call.Method.Name()] = true
				case g.Call.StaticCallee() == nil:
					s.goValues = true
				}
			}
			var callee ssa.Value
			if call, ok := instr.(ssa.CallInstruction); ok {
				callee = call.Common().Value
				if call.Common().IsInvoke() {
					s.invokes[call.Common().Method.Name()] = true
				}
			}
			ops = instr.Operands(ops[:0])
			for _, op := range ops {
				if f, ok := (*op).(*ssa.Function); ok && *op != callee {
					s.take(f)
				}
			}
			if mc, ok := instr.(*ssa.MakeClosure); ok {
				s.take(mc.Fn.(*ssa.Function))
			}
		}
	}
}

// take records that the package uses fn as a value.
func (s *schedule) take(fn *ssa.Function) {
	s.taken[fn] = true
	if obj := fn.Object(); obj != nil {
		s.values[obj] = true
	}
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
		return engine.Declared(f)
	case *ssa.MakeClosure:
		return engine.Declared(f.Fn.(*ssa.Function))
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
			if refs := fn.Referrers(); refs != nil {
				for _, ref := range *refs {
					if mc, ok := ref.(*ssa.MakeClosure); ok && mc.Fn == fn && mc.Parent() == fn.Parent() {
						walk(mc)
					}
				}
			}
		}
	}
	walk(at)
}

// aboveFuncs calls visit once for start and for each function that runs start
// as part of its own run.
func (s *schedule) aboveFuncs(start *ssa.Function, visit func(fn *ssa.Function)) {
	seen := make(map[*ssa.Function]bool)
	var walk func(fn *ssa.Function)
	walk = func(fn *ssa.Function) {
		if seen[fn] {
			return
		}
		seen[fn] = true
		visit(fn)
		for _, site := range s.callers[fn] {
			walk(site.Caller)
		}
		if fn.Parent() != nil && len(s.callers[fn]) == 0 && len(s.starts[fn]) == 0 && !keptInField(fn) && hasMakeClosure(fn) {
			walk(fn.Parent())
		}
	}
	walk(start)
}

func hasMakeClosure(fn *ssa.Function) bool {
	refs := fn.Referrers()
	if refs == nil {
		return false
	}
	for _, ref := range *refs {
		if mc, ok := ref.(*ssa.MakeClosure); ok && mc.Fn == fn && mc.Parent() == fn.Parent() {
			return true
		}
	}
	return false
}

// anyRoot and fromOutside select the roots that a function wants.
func anyRoot(root) bool       { return true }
func fromOutside(r root) bool { return !r.started }

// roots returns the places where the runs that execute at can begin, and
// that want accepts.
func (s *schedule) roots(at ssa.Instruction, want func(root) bool) []root {
	fn := at.Parent()
	all, ok := s.allRoots[fn]
	if !ok {
		s.aboveFuncs(fn, func(caller *ssa.Function) {
			for _, r := range [2]root{{caller, true}, {caller, false}} {
				if r.started && len(s.starts[caller]) == 0 || !r.started && !s.calledFromOutside(caller) {
					continue
				}
				r.fn = s.serialized(r.fn)
				if !slices.Contains(all, r) {
					all = append(all, r)
				}
			}
		})
		s.allRoots[fn] = all
	}
	var out []root
	for _, r := range all {
		if want(r) {
			out = append(out, r)
		}
	}
	return out
}

// onlyRun returns the run that executes the instructions of fn, if there is
// exactly one: a goroutine that the package starts once, or a function that
// other code calls.
//
// The analysis assumes that other code does not call a function twice at the
// same time. Only the whole program can show that it does, as for a request
// handler. A function that a go statement of the package can start through an
// interface or a function value is not such a run: the package can start it
// many times.
func (s *schedule) onlyRun(fn *ssa.Function) (root, bool) {
	if run, ok := s.runs[fn]; ok {
		return run.root, run.ok
	}
	r, ok := s.findOnlyRun(fn)
	s.runs[fn] = onlyRunResult{r, ok}
	return r, ok
}

type onlyRunResult struct {
	root root
	ok   bool
}

func (s *schedule) findOnlyRun(fn *ssa.Function) (root, bool) {
	if len(fn.Blocks) == 0 || len(fn.Blocks[0].Instrs) == 0 {
		return root{}, false
	}
	roots := s.roots(fn.Blocks[0].Instrs[0], anyRoot)
	if len(roots) != 1 {
		return root{}, false
	}
	r := roots[0]
	if r.started && !s.startedOnce(r.fn) {
		return root{}, false
	}
	if !r.started && s.dynamicStart(r.fn) {
		return root{}, false
	}
	return r, true
}

// dynamicStart reports whether a go statement of the package can start fn
// without naming it: through an interface method of the same name, or
// through a function value.
func (s *schedule) dynamicStart(fn *ssa.Function) bool {
	if fn.Signature.Recv() != nil && s.goInvokes[fn.Name()] {
		return true
	}
	return s.goValues && s.taken[fn]
}

// startedOnce reports whether a run of the package can start goroutine fn only
// once. It cannot if one of these can run the go statement more than once:
//
//   - a loop or a recursive call;
//   - two callers of a function;
//   - a closure that code the analysis does not see calls, such as a callback
//     or the body of a range-over-func loop;
//   - other code, unless each call that starts fn also makes the object that
//     the goroutine gets.
func (s *schedule) startedOnce(fn *ssa.Function) bool {
	if len(s.starts[fn]) != 1 {
		return false
	}
	site := s.starts[fn][0].Instr
	once := true
	visits := make(map[*ssa.Function]int)
	s.above(site, func(caller *ssa.Function, at ssa.Instruction) {
		visits[caller]++
		switch {
		case visits[caller] > 1, len(s.callers[caller]) > 1, inLoop(at.Block()):
			once = false
		case caller.Parent() != nil && len(s.callers[caller]) == 0 && len(s.starts[caller]) == 0:
			once = false
		case s.calledFromOutside(caller) && (caller != site.Parent() || !startsNewObject(site)):
			once = false
		}
	})
	return once
}

// startsNewObject reports whether the go statement site gives the goroutine an
// object that its function makes.
func startsNewObject(site ssa.Instruction) bool { return newObjectOf(site) != nil }

// newObjectOf returns the object that startsNewObject finds, or nil.
func newObjectOf(site ssa.Instruction) *ssa.Alloc {
	call, ok := site.(ssa.CallInstruction)
	if !ok {
		return nil
	}
	common := call.Common()
	values := append([]ssa.Value{common.Value}, common.Args...)
	for i := 0; i < len(values); i++ {
		if mc, ok := values[i].(*ssa.MakeClosure); ok {
			values = append(values, mc.Bindings...)
			continue
		}
		object := engine.ObjectRoot(values[i])
		if stored := storedBefore(object); stored != nil {
			object = engine.ObjectRoot(stored)
		}
		if alloc, ok := object.(*ssa.Alloc); ok && alloc.Heap && alloc.Parent() == site.Parent() {
			return alloc
		}
	}
	return nil
}

// storedBefore returns the value that the function of v always stores in a
// package variable before it reads v from there. It returns nil if v is a
// different value, or if a different store can come between.
func storedBefore(v ssa.Value) ssa.Value {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return nil
	}
	global, ok := load.X.(*ssa.Global)
	if !ok {
		return nil
	}
	var only *ssa.Store
	for _, b := range load.Parent().Blocks {
		for _, instr := range b.Instrs {
			if store, ok := instr.(*ssa.Store); ok && store.Addr == global {
				if only != nil {
					return nil
				}
				only = store
			}
		}
	}
	if only == nil || !engine.Dominates(only, load) {
		return nil
	}
	for _, b := range load.Parent().Blocks {
		for _, instr := range b.Instrs {
			if call, ok := instr.(*ssa.Call); ok && canStoreGlobal(&call.Call) && engine.MayPrecede(only, call, nil) && engine.MayPrecede(call, load, nil) {
				return nil
			}
		}
	}
	return only.Val
}

// canStoreGlobal reports whether a call can run code of the package of its caller, which can
// store in the variables of the package.
func canStoreGlobal(call *ssa.CallCommon) bool {
	if _, ok := call.Value.(*ssa.Builtin); ok {
		return false
	}
	callee := call.StaticCallee()
	return callee == nil || callee.Pkg == nil || len(callee.Blocks) > 0
}

// inLoop reports whether block b can run again after it runs.
func inLoop(b *ssa.BasicBlock) bool {
	if b == nil || len(b.Instrs) == 0 {
		return false
	}
	return runsAfter(b.Instrs[0], b.Instrs[0], nil)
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
	named, ok := types.Unalias(engine.Deref(recv.Type())).(*types.Named)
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
	return ok && engine.TypeIs(types.Unalias(ptr.Elem()), "github.com/hashicorp/raft.Log")
}

// runsApart reports whether fn can run in a goroutine that did not take the lock key itself. If fn then releases this lock, a different
// goroutine took it. A function that the package gives to code that the analysis does not see can also run there. This does not apply to an
// exported function: a caller outside of the package is not known.
func (s *schedule) runsApart(fn *ssa.Function, key engine.LockKey) bool {
	type run struct {
		fn    *ssa.Function
		key   engine.LockKey
		named bool // fn has a name for the lock, which is key
	}
	seen := make(map[run]bool)
	var apart func(run) bool
	apart = func(r run) bool {
		if seen[r] {
			return false
		}
		seen[r] = true
		if len(s.starts[r.fn]) > 0 || s.dynamicStart(r.fn) {
			return true
		}
		if r.fn.Parent() != nil && len(s.callers[r.fn]) == 0 && apart(run{r.fn.Parent(), r.key, r.named}) { // as for sync.Once.Do
			return true
		}
		return s.isGiven(r.fn) || slices.ContainsFunc(s.callers[r.fn], func(site *lockset.CallSite) bool {
			caller := run{fn: site.Caller}
			if r.named {
				caller.key, caller.named = lockset.KeyInCaller(r.key, site.Instr.Common(), r.fn, site.Caller)
			}
			return !(caller.named && site.Held.MustLocal(caller.key)) && apart(caller)
		})
	}
	return apart(run{fn, key, true})
}

// isGiven reports whether some use of the function fn as a value possibly gives it to code that the analysis does not see. Parameters and local
// variables of the package are not such code: the calls of their functions are in callers.
func (s *schedule) isGiven(fn *ssa.Function) bool {
	seen := make(map[ssa.Value]bool)
	var leaves func(v ssa.Value, use ssa.Instruction) bool
	anyLeaves := func(v ssa.Value) bool {
		if seen[v] {
			return false
		}
		seen[v] = true
		return v.Referrers() == nil || slices.ContainsFunc(*v.Referrers(), func(use ssa.Instruction) bool { return leaves(v, use) })
	}
	leaves = func(v ssa.Value, use ssa.Instruction) bool {
		switch x := use.(type) {
		case *ssa.DebugRef, *ssa.BinOp:
			return false
		case ssa.CallInstruction:
			if call, ok := x.(*ssa.Call); ok && fn.Parent() != nil {
				if _, _, runsHere := isOnceDoCall(call); runsHere {
					return false
				}
			}
			callee := engine.Declared(x.Common().StaticCallee())
			for i, arg := range x.Common().Args {
				if arg == v && (s.infos[callee] == nil || i >= len(callee.Params) || anyLeaves(callee.Params[i])) {
					return true
				}
			}
			return false
		case *ssa.MakeClosure: // of fn, or of a literal that captures v
			i := slices.Index(x.Bindings, v)
			return i < 0 && anyLeaves(x) || i >= 0 && anyLeaves(x.Fn.(*ssa.Function).FreeVars[i])
		case *ssa.Store:
			variable, ok := engine.Variable(x.Addr)
			_, isLocal := variable.(*ssa.Alloc)
			return x.Addr != v && (!ok || !isLocal || anyLeaves(variable))
		case *ssa.UnOp, *ssa.Phi, *ssa.ChangeType:
			return anyLeaves(use.(ssa.Value))
		}
		return true
	}
	var operands []*ssa.Value
	usedIn := func(user *ssa.Function) bool {
		return engine.AnyInstr(user, func(instr ssa.Instruction) bool {
			operands = instr.Operands(operands[:0])
			return slices.ContainsFunc(operands, func(op *ssa.Value) bool {
				used, ok := (*op).(*ssa.Function)
				return ok && engine.DeclaredMethod(used) == fn && leaves(used, instr)
			})
		})
	}
	if fn.Parent() != nil {
		return usedIn(fn.Parent())
	}
	if s.values[fn.Object()] {
		for user := range s.infos {
			if usedIn(user) {
				return true
			}
		}
	}
	return false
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
	named, ok := types.Unalias(engine.Deref(recv.Type())).(*types.Named)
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

// startsLater reports whether each run that executes change is a goroutine that
// starts after use, in the only run that executes use.
func (s *schedule) startsLater(change, use ssa.Instruction) bool {
	if _, ok := s.onlyRun(use.Parent()); !ok {
		return false
	}
	roots := s.roots(change, anyRoot)
	return len(roots) > 0 && !slices.ContainsFunc(roots, func(r root) bool { return !s.beforeStart(use, r) })
}

// inherited returns the locks that the starter of a goroutine holds during
// the whole run of fn, named in the frame of the starter: the starter waits
// for the goroutine, and then releases the lock.
func (s *schedule) inherited(fn *ssa.Function, visit func(starter *ssa.Function, k engine.LockKey)) {
	if len(fn.Blocks) == 0 || len(fn.Blocks[0].Instrs) == 0 {
		return
	}
	cached, ok := s.inheritedLocks[fn]
	if !ok {
		s.aboveFuncs(fn, func(caller *ssa.Function) {
			for _, start := range s.starts[caller] {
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
							cached = append(cached, inheritedLock{start.Caller, k})
						}
					}
				}
			}
		})
		s.inheritedLocks[fn] = cached
	}
	for _, lock := range cached {
		visit(lock.starter, lock.key)
	}
}
