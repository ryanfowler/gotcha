package reach

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// guards holds the instructions of a function after which the function can be the
// only one that runs, although it holds no lock of package sync:
//
//   - a call of a method such as Acquire;
//   - an operation on a channel, which can be a semaphore;
//   - a change of a flag, under a lock or with an atomic operation. Other runs
//     that see the flag can return;
//   - a call of runtime.Callers. The code then depends on its callers.
type guards []ssa.Instruction

func guardsOf(fi *lockset.FuncInfo, prog *engine.Program) guards {
	var out guards
	for _, t := range fi.Touches {
		if t.Kind == facts.AccessWrite && len(t.Locks)+len(t.Maybe) > 0 {
			out = append(out, t.At())
		}
	}
	for _, b := range fi.Fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Send:
				out = append(out, instr)
			case *ssa.Select:
				if slices.ContainsFunc(x.States, func(s *ssa.SelectState) bool { return s.Dir == types.SendOnly }) {
					out = append(out, instr)
				}
			case *ssa.UnOp:
				// A loop that receives gets events, and not a lock.
				if x.Op == token.ARROW && !prog.InLoop(x) {
					out = append(out, instr)
				}
			case *ssa.Call:
				if worksAsLock(&x.Call) {
					out = append(out, instr)
				}
			}
		}
	}
	return out
}

// repeats reports whether instr is in a loop. It is for WaitsBefore, whose callers have no
// engine.Program. Other code uses the method InLoop, which keeps its results.
func repeats(instr ssa.Instruction) bool {
	return engine.Reaches(instr, instr, func(ssa.Instruction) bool { return false }, nil)
}

// protect reports whether other runs of the code possibly cannot run instr at
// the same time: a guard can come before instr, or instr is for tests, or instr
// does nothing after a sync.Once.
func (g guards) protect(instr ssa.Instruction) bool {
	if onlyInTests(instr) || claimed(instr) || reserved(instr, 0) || setByOnce(instr) {
		return true
	}
	for _, at := range g {
		if at != instr && engine.MayPrecede(at, instr, nil) {
			return true
		}
	}
	return false
}

// claimed reports whether instr calls a method of an object that only one run gets:
// a function takes the object out of a map first, and instr runs only if it did.
//
//	if !s.take(job) {
//		return
//	}
//	job.finish()
func claimed(instr ssa.Instruction) bool {
	use, ok := instr.(*ssa.Call)
	if !ok {
		return false
	}
	found := false
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		cond := branch.Cond
		if result, ok := cond.(*ssa.Extract); ok {
			cond = result.Tuple
		}
		take, ok := cond.(*ssa.Call)
		if found || !ok || !holds {
			return
		}
		callee := take.Call.StaticCallee()
		if callee == nil || callee.Pkg != instr.Parent().Pkg || !removes(callee, 0) {
			return
		}
		for i, arg := range take.Call.Args {
			_, object := arg.Type().Underlying().(*types.Pointer)
			if object && (i > 0 || callee.Signature.Recv() == nil) && slices.Contains(use.Call.Args, arg) {
				found = true
			}
		}
	})
	return found
}

// reserved reports whether instr runs only if a function of the package gave this run a flag that no other run
// has:
//
//	func (s *server) tryStart() bool {
//		s.mu.Lock()
//		defer s.mu.Unlock()
//		if s.running {
//			return false
//		}
//		s.running = true
//		return true
//	}
//
//	if !s.tryStart() {
//		return
//	}
func reserved(instr ssa.Instruction, depth int) bool {
	found := false
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		call, ok := branch.Cond.(*ssa.Call)
		if found || !ok || !holds {
			return
		}
		callee := call.Call.StaticCallee()
		found = callee != nil && callee.Pkg == instr.Parent().Pkg && reserves(callee, depth)
	})
	return found
}

// maxReserveDepth is the number of functions that reserves follows.
const maxReserveDepth = 2

// reserves reports whether fn returns true only after it, or a function that it calls, set a flag to true under a
// lock, and only if the flag was false.
func reserves(fn *ssa.Function, depth int) bool {
	sets := setsFreeFlag(fn)
	gives := false
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover {
			continue
		}
		if len(ret.Results) != 1 {
			return false
		}
		result, ok := engine.ReturnedValue(ret, 0).(*ssa.Const)
		if !ok || result.Value == nil {
			return false
		}
		if !isTrue(result) {
			continue
		}
		gives = true
		if !slices.ContainsFunc(sets, func(store *ssa.Store) bool { return engine.Dominates(store, ret) }) &&
			(depth == maxReserveDepth || !reserved(ret, depth+1)) {
			return false
		}
	}
	return gives
}

// setsFreeFlag returns the instructions of fn that set a flag to true if it was false, and that hold one lock from
// the check of the flag to this change.
func setsFreeFlag(fn *ssa.Function) (sets []*ssa.Store) {
	var locks, unlocks []ssa.Instruction
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || call.Call.StaticCallee() == nil {
				continue
			}
			switch callee := call.Call.StaticCallee(); {
			case engine.SSAFuncIs(callee, "(*sync.Mutex).Lock", "(*sync.RWMutex).Lock"):
				locks = append(locks, instr)
			case engine.SSAFuncIs(callee, "(*sync.Mutex).Unlock", "(*sync.RWMutex).Unlock"):
				unlocks = append(unlocks, instr)
			}
		}
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			store, ok := instr.(*ssa.Store)
			if !ok || !isTrue(store.Val) {
				continue
			}
			read := freeCheck(store)
			if read != nil && slices.ContainsFunc(locks, func(lock ssa.Instruction) bool {
				return engine.Dominates(lock, read) && !slices.ContainsFunc(unlocks, func(unlock ssa.Instruction) bool {
					return engine.MayPrecede(lock, unlock, nil) && engine.MayPrecede(unlock, store, nil)
				})
			}) {
				sets = append(sets, store)
			}
		}
	}
	return sets
}

// freeCheck returns the instruction that reads the variable of store, if store runs only if the variable was false.
func freeCheck(store *ssa.Store) (read ssa.Instruction) {
	field, ok := store.Addr.(*ssa.FieldAddr)
	if !ok {
		return nil
	}
	engine.Conditions(store, func(branch *ssa.If, holds bool) {
		load, ok := branch.Cond.(*ssa.UnOp)
		if !ok || holds || load.Op != token.MUL {
			return
		}
		if from, ok := load.X.(*ssa.FieldAddr); ok && from.X == field.X && from.Field == field.Field {
			read = load
		}
	})
	return read
}

// removes reports whether fn, or a function of the package that it calls, deletes
// an element of a map.
func removes(fn *ssa.Function, depth int) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			if b, ok := call.Call.Value.(*ssa.Builtin); ok && b.Name() == "delete" {
				return true
			}
			if callee := call.Call.StaticCallee(); callee != nil && callee.Pkg == fn.Pkg && depth < 2 && removes(callee, depth+1) {
				return true
			}
		}
	}
	return false
}

// onlyInTests reports whether instr runs only if a flag for tests is set.
func onlyInTests(instr ssa.Instruction) bool {
	found := false
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		name := ""
		switch x := branch.Cond.(type) {
		case *ssa.UnOp:
			if isVariable(x) {
				name = variableName(x)
			}
		case *ssa.Call:
			if callee := x.Call.StaticCallee(); callee != nil {
				name = callee.Name()
			}
		}
		found = found || holds && engine.NamesTest(name[strings.LastIndex(name, ".")+1:])
	})
	return found
}

// maxWaitDepth is the largest number of calls that WaitsBefore follows to a wait.
const maxWaitDepth = 3

// WaitsBefore reports whether the function of instr, or a function of the package
// that it calls, can wait before instr for an event or for a lock that is not of
// package sync. The wait can put instr after the work of other goroutines. A
// receive in a loop gets events, and does not count, unless the event is the end
// of a goroutine.
func WaitsBefore(instr ssa.Instruction) bool {
	if afterEnd(instr) {
		return true
	}
	for _, b := range instr.Parent().Blocks {
		for _, w := range b.Instrs {
			if waits(w, 0) && engine.MayPrecede(w, instr, nil) {
				return true
			}
		}
	}
	return false
}

// afterEnd reports whether instr is in the case of a select statement that
// receives the end of a goroutine:
//
//	case <-done:
//		use(s.result)
func afterEnd(instr ssa.Instruction) bool {
	for b := instr.Block(); b.Idom() != nil; b = b.Idom() {
		if len(b.Preds) != 1 {
			continue
		}
		st := engine.SelectedCase(b.Preds[0], b)
		if st != nil && st.Dir == types.RecvOnly && tellsEnd(st.Chan, instr.Parent()) {
			return true
		}
	}
	return false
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

func waits(instr ssa.Instruction, depth int) bool {
	switch x := instr.(type) {
	case *ssa.UnOp:
		return x.Op == token.ARROW && !repeats(x)
	case *ssa.Call:
		if worksAsLock(&x.Call) {
			return true
		}
		callee := x.Call.StaticCallee()
		if callee == nil || callee.Pkg == nil || callee.Pkg != instr.Parent().Pkg || depth == maxWaitDepth {
			return false
		}
		for _, b := range callee.Blocks {
			if !always(b) {
				continue // a wait on some paths can be for something else
			}
			for _, w := range b.Instrs {
				if waits(w, depth+1) {
					return true
				}
			}
		}
	}
	return false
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

// worksAsLock reports whether a call can have the effect of a lock. The lock
// sets know the locks of package sync.
func worksAsLock(call *ssa.CallCommon) bool {
	name := ""
	if call.IsInvoke() {
		name = call.Method.Name()
	} else if callee := call.StaticCallee(); callee != nil {
		name = callee.Name()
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
	return startsWithWord(name, "lock", "rlock", "trylock", "tryrlock", "acquire", "tryacquire", "getlock", "wait")
}

// startsWithWord reports whether name starts with one of the words, in upper or lower case.
// The word must end there: Lock and lockAll start with lock, but lockfile and Locked do not.
func startsWithWord(name string, words ...string) bool {
	return slices.ContainsFunc(words, func(word string) bool {
		if len(name) < len(word) || !strings.EqualFold(name[:len(word)], word) {
			return false
		}
		rest := name[len(word):]
		return rest == "" || rest[0] < 'a' || rest[0] > 'z'
	})
}

// ifNotSet reports whether instr runs only if a variable has no value yet, and
// the function or a function that it calls then sets the variable. Such code does
// nothing if the start of the program sets the variable. A condition on a
// variable that this code does not set, such as a configuration flag, can hold
// for each request.
func (s *setters) ifNotSet(instr ssa.Instruction) bool {
	return slices.ContainsFunc(unsetVariables(instr), func(v ssa.Value) bool {
		return s.sets(instr.Parent(), variableName(v))
	})
}

// unsetVariables returns the addresses of the variables that have no value yet if
// instr runs.
func unsetVariables(instr ssa.Instruction) []ssa.Value {
	var unset []ssa.Value
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		if isVariable(branch.Cond) && !holds {
			unset = append(unset, branch.Cond.(*ssa.UnOp).X) // a flag such as s.initialized
		}
		cmp, ok := branch.Cond.(*ssa.BinOp)
		if !ok {
			return
		}
		v := cmp.X
		if call, ok := v.(*ssa.Call); ok && len(call.Call.Args) == 1 { // len(s.items) == 0
			if b, ok := call.Call.Value.(*ssa.Builtin); ok && b.Name() == "len" {
				v = call.Call.Args[0]
			}
		}
		if !isVariable(v) {
			return
		}
		zero, ok := cmp.Y.(*ssa.Const)
		if ok && (zero.Value == nil || zero.Value.ExactString() == `""` || zero.Value.ExactString() == "0") &&
			((cmp.Op == token.EQL || cmp.Op == token.LEQ) && holds || (cmp.Op == token.NEQ || cmp.Op == token.GTR) && !holds) {
			unset = append(unset, v.(*ssa.UnOp).X)
		}
	})
	return unset
}

// setByOnce reports whether instr runs only if a package variable has no
// value, but a sync.Once gives it one first:
//
//	once.Do(func() { service = &Service{name: name} })
//	if service == nil {
//		service = &Service{} // does not run
//	}
func setByOnce(instr ssa.Instruction) bool {
	unset := unsetVariables(instr)
	if len(unset) == 0 {
		return false
	}
	for b := instr.Block(); b != nil; b = b.Idom() {
		for _, before := range b.Instrs {
			if before == instr {
				break
			}
			call, ok := before.(*ssa.Call)
			if !ok {
				continue
			}
			if init := onceInit(call); init != nil && slices.ContainsFunc(unset, func(v ssa.Value) bool { return alwaysSets(init, v) }) {
				return true
			}
		}
	}
	return false
}

// onceInit returns the function that a call of the method Do of a sync.Once gets,
// or nil.
func onceInit(call *ssa.Call) *ssa.Function {
	callee := call.Call.StaticCallee()
	if !engine.SSAFuncIs(callee, "(*sync.Once).Do") {
		return nil
	}
	switch f := call.Call.Args[1].(type) {
	case *ssa.Function:
		return f
	case *ssa.MakeClosure:
		return f.Fn.(*ssa.Function)
	}
	return nil
}

// alwaysSets reports whether v is a package variable that holds a new object after
// each run of fn. A panic also ends the run of a sync.Once.
func alwaysSets(fn *ssa.Function, v ssa.Value) bool {
	g, ok := v.(*ssa.Global)
	if !ok || len(fn.Blocks) == 0 {
		return false
	}
	sets := make(map[*ssa.BasicBlock]bool)
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if store, ok := instr.(*ssa.Store); ok && store.Addr == g {
				if _, object := store.Val.(*ssa.Alloc); !object {
					return false // it can remove the object
				}
				sets[b] = true
			}
		}
	}
	seen := make(map[*ssa.BasicBlock]bool)
	var ends func(b *ssa.BasicBlock) bool // on a path that does not set g
	ends = func(b *ssa.BasicBlock) bool {
		if seen[b] || sets[b] {
			return false
		}
		seen[b] = true
		return len(b.Succs) == 0 || slices.ContainsFunc(b.Succs, ends)
	}
	return !ends(fn.Blocks[0])
}

// callDepth is the number of calls that sets follows. An initialization usually
// assigns its variable in the function with the condition, or near to it.
const callDepth = 3

// setters knows which variables the functions of a package can change.
type setters struct {
	changes map[*ssa.Function]*changes
	known   map[setKey]bool // the results of sets
}

// changes holds what one function can change itself, and the functions that it calls.
type changes struct {
	// variables holds the addresses and the maps that the function changes, by the last
	// part of their names. The full names are slow to build.
	variables map[string][]ssa.Value
	callees   []*ssa.Function
}

type setKey struct {
	fn   *ssa.Function
	name string
}

func newSetters() *setters {
	return &setters{changes: make(map[*ssa.Function]*changes), known: make(map[setKey]bool)}
}

// sets reports whether fn can change the variable with the given name, itself or
// through static calls.
func (s *setters) sets(fn *ssa.Function, name string) bool {
	key := setKey{fn, name}
	known, ok := s.known[key]
	if !ok {
		known = s.search(fn, name)
		s.known[key] = known
	}
	return known
}

// search is sets without the known results. It examines each function one time, at its
// smallest distance from fn, so functions that call each other do not repeat the work.
func (s *setters) search(fn *ssa.Function, name string) bool {
	last := name[strings.LastIndex(name, ".")+1:]
	seen := map[*ssa.Function]bool{fn: true}
	level := []*ssa.Function{fn}
	for depth := 0; len(level) > 0; depth++ {
		var next []*ssa.Function
		for _, fn := range level {
			c := s.changesOf(fn)
			if slices.ContainsFunc(c.variables[last], func(v ssa.Value) bool { return variableName(v) == name }) {
				return true
			}
			if depth == callDepth {
				continue
			}
			for _, callee := range c.callees {
				if !seen[callee] {
					seen[callee] = true
					next = append(next, callee)
				}
			}
		}
		level = next
	}
	return false
}

func (s *setters) changesOf(fn *ssa.Function) *changes {
	if known, ok := s.changes[fn]; ok {
		return known
	}
	c := &changes{variables: make(map[string][]ssa.Value)}
	s.changes[fn] = c
	add := func(v ssa.Value) {
		if owner, last := variableParts(v); owner != nil {
			c.variables[last] = append(c.variables[last], v)
		}
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				add(x.Addr)
			case *ssa.MapUpdate:
				add(x.Map)
			case ssa.CallInstruction:
				// The call can change the variable through its address.
				for _, arg := range x.Common().Args {
					if _, load := arg.(*ssa.UnOp); !load {
						add(arg)
					}
				}
				if callee := x.Common().StaticCallee(); callee != nil {
					c.callees = append(c.callees, callee)
				}
			}
		}
	}
	return c
}

// isVariable reports whether v is the value of a field or of a package variable.
func isVariable(v ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	switch load.X.(type) {
	case *ssa.FieldAddr, *ssa.Global:
		return true
	}
	return false
}

// passesLock reports whether fn uses the Lock or RLock method of a lock as a
// value. The code that gets the value can take the lock for fn, so fn can hold
// the lock at each of its calls.
func passesLock(fn *ssa.Function) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if method, ok := instr.(*ssa.MakeClosure); ok && (method.Fn.Name() == "Lock$bound" || method.Fn.Name() == "RLock$bound") {
				return true
			}
		}
	}
	return false
}

// ifLastUser reports whether instr runs only if an atomic counter has a given value
// after the code decreased it:
//
//	if atomic.AddInt32(&c.users, -1) == 0 {
//		c.close()
//	}
func ifLastUser(instr ssa.Instruction) bool {
	found := false
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		cmp, ok := branch.Cond.(*ssa.BinOp)
		if !ok || !(cmp.Op == token.EQL && holds || cmp.Op == token.NEQ && !holds) {
			return
		}
		call, ok := cmp.X.(*ssa.Call)
		found = found || ok && decreases(call.Common())
	})
	return found
}

// decreases reports whether a call adds a negative constant to an atomic
// variable.
func decreases(common *ssa.CallCommon) bool {
	callee := common.StaticCallee()
	if callee == nil || callee.Pkg == nil || callee.Pkg.Pkg.Path() != "sync/atomic" || !strings.HasPrefix(callee.Name(), "Add") {
		return false
	}
	delta, ok := common.Args[len(common.Args)-1].(*ssa.Const)
	return ok && delta.Value != nil && constant.Sign(delta.Value) < 0
}
