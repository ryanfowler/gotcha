package reach

import (
	"go/constant"
	"go/token"
	"go/types"
	"math"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// guards tells after which instructions of a function the function can be the
// only one that runs, although it holds no lock of package sync:
//
//   - a call of a method such as Acquire;
//   - an operation on a channel, which can be a semaphore;
//   - a change of a flag, under a lock or with an atomic operation. Other runs
//     that see the flag can return;
//   - a call of runtime.Callers. The code then depends on its callers.
type guards struct {
	prog *engine.Program
	at   []ssa.Instruction
}

func guardsOf(fi *lockset.FuncInfo, prog *engine.Program) guards {
	var out []ssa.Instruction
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
				if engine.WorksAsLock(&x.Call) {
					out = append(out, instr)
				}
			}
		}
	}
	return guards{prog, out}
}

// before tells whether other runs of the code possibly cannot run instr at the same time.
// The result is engine.Waits if a guard can come before instr, or instr is for tests, or
// instr does nothing after a sync.Once. It is engine.MayWait if the function only shows
// that it can wait before instr, for example in a function that it calls.
func (g guards) before(instr ssa.Instruction) engine.Wait {
	if onlyInTests(instr) || claimed(instr) || reserved(instr, 0) || setByOnce(instr) {
		return engine.Waits
	}
	return g.prog.BeforeRun(instr, g.waitBefore, func(call ssa.CallInstruction) engine.Wait {
		switch {
		case engine.WorksAsLock(call.Common()):
			return engine.Waits
		case g.prog.HiddenWait(call):
			return engine.MayWait
		}
		return engine.NoWait
	})
}

// waitBefore is before for the guards and the turns that come before an instruction.
func (g guards) waitBefore(instr ssa.Instruction) engine.Wait {
	for _, at := range g.at {
		if at != instr && engine.MayPrecede(at, instr, nil) {
			return engine.Waits
		}
	}
	if g.prog.TurnBefore(instr) {
		return engine.MayWait
	}
	return engine.NoWait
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

// reservedBefore is guards.before for a statement that starts a goroutine. Only a flag counts:
// the goroutine runs after the other guards of its starter.
func reservedBefore(instr ssa.Instruction) engine.Wait {
	if reserved(instr, 0) {
		return engine.Waits
	}
	return engine.NoWait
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

// dependence tells how a write depends on the old value of its variable.
type dependence struct {
	// old is true if a condition that decides if the write runs examines the old value.
	old bool
	// zero is true if the write also runs for the value that the variable has before the program sets it.
	zero bool
}

// replaces tells how instr, a write of the variable with the given name, depends on the old value. The condition can also be
// in a function that leads to the function of instr.
//
//	if c.token == nil || c.token.expired() {
//		c.token = newToken()
//	}
func (s *setters) replaces(instr ssa.Instruction, name string) dependence {
	return s.locally(instr, name).and(s.called(instr.Parent(), name))
}

// and returns the dependence of a write that needs the conditions of both d and other.
func (d dependence) and(other dependence) dependence {
	return dependence{old: d.old || other.old, zero: d.zero && other.zero}
}

// locally is replaces with only the conditions in the function of instr.
func (s *setters) locally(instr ssa.Instruction, name string) dependence {
	e := s.examines(instr.Parent(), name)
	if e == nil {
		return dependence{zero: true}
	}
	i := instr.Block().Index
	old := e.decided[i] || !e.possible[i] // for example, the block is after a loop that never ends for the zero value
	return dependence{old: old, zero: !old || e.zero[i]}
}

// called tells how the calls that lead to fn in the package depend on the old value of the variable with the given name.
func (s *setters) called(fn *ssa.Function, name string) dependence {
	fn = engine.Declared(fn)
	key := setKey{fn, name}
	known, ok := s.guarded[key]
	if ok {
		return known
	}
	known = dependence{zero: true}
	seen := map[*ssa.Function]bool{fn: true}
	for work := []*ssa.Function{fn}; len(work) > 0; {
		callee := work[len(work)-1]
		work = work[:len(work)-1]
		for _, call := range s.callsOf(callee) {
			if known = known.and(s.locally(call, name)); known.old && !known.zero {
				s.guarded[key] = known // no other call can change this
				return known
			}
			if caller := engine.Declared(call.Parent()); !seen[caller] {
				seen[caller] = true
				work = append(work, caller)
			}
		}
	}
	s.guarded[key] = known
	return known
}

// ofZero returns the result of cond if the variable with the given name has its zero value.
func ofZero(cond ssa.Value, name string) (holds, known bool) {
	isOld := func(v ssa.Value) bool { return isVariable(v) && variableName(v) == name }
	if isOld(cond) {
		return false, true
	}
	if not, ok := cond.(*ssa.UnOp); ok && not.Op == token.NOT {
		holds, known = ofZero(not.X, name)
		return !holds, known
	}
	cmp, ok := cond.(*ssa.BinOp)
	if !ok {
		return false, false
	}
	x, limit := cmp.X, cmp.Y
	op := cmp.Op
	if _, ok := x.(*ssa.Const); ok {
		x, limit = limit, x
		op = map[token.Token]token.Token{token.LSS: token.GTR, token.GTR: token.LSS, token.LEQ: token.GEQ, token.GEQ: token.LEQ,
			token.EQL: token.EQL, token.NEQ: token.NEQ}[op]
	}
	if call, ok := x.(*ssa.Call); ok && len(call.Call.Args) == 1 { // len(s.items) == 0
		if b, ok := call.Call.Value.(*ssa.Builtin); ok && b.Name() == "len" {
			x = call.Call.Args[0]
		}
	}
	k, ok := limit.(*ssa.Const)
	if !ok || !isOld(x) {
		return false, false
	}
	if k.Value == nil { // nil, or the zero value of a struct
		return op == token.EQL, true
	}
	var zero constant.Value
	switch k.Value.Kind() {
	case constant.Bool:
		zero = constant.MakeBool(false)
	case constant.String:
		zero = constant.MakeString("")
	default:
		zero = constant.MakeInt64(0)
	}
	return constant.Compare(zero, op, k.Value), true
}

// callsOf returns the calls of fn in the package. An instruction that uses fn as a value, such as run(c.write) or a function
// literal, counts as a call: the code can call fn after it.
func (s *setters) callsOf(fn *ssa.Function) []ssa.Instruction {
	if s.calls == nil {
		s.calls = make(map[*ssa.Function][]ssa.Instruction)
		for _, caller := range s.funcs {
			for _, b := range caller.Blocks {
				for _, instr := range b.Instrs {
					var buf [8]*ssa.Value
					for _, v := range instr.Operands(buf[:0]) {
						if callee, ok := (*v).(*ssa.Function); ok {
							callee = declaredMethod(callee)
							s.calls[callee] = append(s.calls[callee], instr)
						}
					}
				}
			}
		}
	}
	return s.calls[engine.Declared(fn)]
}

// declaredMethod returns the function of the source that fn calls, if fn is a wrapper that the compiler makes for a method value
// such as c.write. If not, it returns fn itself, without type arguments.
func declaredMethod(fn *ssa.Function) *ssa.Function {
	if strings.HasPrefix(fn.Synthetic, "bound method") || strings.HasPrefix(fn.Synthetic, "thunk") {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if call, ok := instr.(*ssa.Call); ok && call.Call.StaticCallee() != nil {
					return engine.Declared(call.Call.StaticCallee())
				}
			}
		}
	}
	return engine.Declared(fn)
}

// examination tells how the blocks of a function, by their index, depend on the old value of a variable.
type examination struct {
	// decided is true if a condition that depends on the old value decides if the block runs.
	decided []bool
	// zero is true if the block surely can run for the zero value: no condition with an unknown result for this value comes first.
	zero []bool
	// possible is true if the block can run for the zero value, if each unknown result can occur.
	possible []bool
}

// examines returns how the blocks of fn depend on the old value of the variable with the given name, also through the
// functions of the package that fn calls. The result is nil if fn does not read the variable.
func (s *setters) examines(fn *ssa.Function, name string) *examination {
	readers := s.readersOf(name)
	if !readers[engine.Declared(fn)] {
		return nil
	}
	key := setKey{fn, name}
	known, ok := s.examined[key]
	if !ok {
		known = s.examine(fn, name, readers)
		s.examined[key] = known
	}
	return known
}

func (s *setters) examine(fn *ssa.Function, name string, readers map[*ssa.Function]bool) *examination {
	var work []ssa.Value
	seen := make(map[ssa.Value]bool)
	add := func(v ssa.Value) {
		if !seen[v] {
			seen[v] = true
			work = append(work, v)
		}
	}
	for _, load := range s.loadsOf(name)[fn] {
		add(load)
	}
	for _, called := range s.calleesOf(fn) {
		if readers[called.fn] {
			add(called.call)
		}
	}
	if len(work) == 0 {
		return nil
	}
	children := s.controlledBy(fn)
	e := &examination{decided: make([]bool, len(fn.Blocks))}
	examining := make([]bool, len(fn.Blocks)) // the blocks that end with a condition that depends on the old value
	// The block that a run comes from selects the value of a phi.
	selects := func(b *ssa.BasicBlock) {
		for _, succ := range b.Succs {
			for _, instr := range succ.Instrs {
				phi, ok := instr.(*ssa.Phi)
				if !ok {
					break
				}
				add(phi)
			}
		}
	}
	decide := func(branch *ssa.BasicBlock) {
		selects(branch)
		for blocks := slices.Clone(children[branch.Index]); len(blocks) > 0; {
			b := blocks[len(blocks)-1]
			blocks = blocks[:len(blocks)-1]
			if !e.decided[b.Index] {
				e.decided[b.Index] = true
				selects(b)
				blocks = append(blocks, children[b.Index]...)
			}
		}
	}
	for len(work) > 0 {
		v := work[len(work)-1]
		work = work[:len(work)-1]
		for _, ref := range *v.Referrers() {
			if branch, ok := ref.(*ssa.If); ok && !examining[branch.Block().Index] {
				examining[branch.Block().Index] = true
				decide(branch.Block())
			}
			if next, ok := ref.(ssa.Value); ok {
				add(next)
			}
		}
	}
	e.zero, e.possible = runsForZero(fn, name, examining, false), runsForZero(fn, name, examining, true)
	return e
}

// runsForZero returns the blocks of fn that a run can get to if the variable with the given name has its zero value. The
// blocks in examining end with a condition that depends on the variable. If its result is not known, a run continues only if
// guess is true.
func runsForZero(fn *ssa.Function, name string, examining []bool, guess bool) []bool {
	runs := make([]bool, len(fn.Blocks))
	for work := []*ssa.BasicBlock{fn.Blocks[0]}; len(work) > 0; {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if runs[b.Index] {
			continue
		}
		runs[b.Index] = true
		if !examining[b.Index] {
			work = append(work, b.Succs...)
			continue
		}
		switch holds, known := ofZero(b.Instrs[len(b.Instrs)-1].(*ssa.If).Cond, name); {
		case known && holds:
			work = append(work, b.Succs[0])
		case known:
			work = append(work, b.Succs[1])
		case guess:
			work = append(work, b.Succs...)
		}
	}
	return runs
}

// controlledBy returns the result of controlled for fn.
func (s *setters) controlledBy(fn *ssa.Function) [][]*ssa.BasicBlock {
	known, ok := s.controls[fn]
	if !ok {
		known = controlled(fn)
		s.controls[fn] = known
	}
	return known
}

// readersOf returns the functions of the package that read the variable with the given name, or that call such a function.
func (s *setters) readersOf(name string) map[*ssa.Function]bool {
	if known, ok := s.readers[name]; ok {
		return known
	}
	readers := make(map[*ssa.Function]bool)
	s.readers[name] = readers
	var work []*ssa.Function
	add := func(fn *ssa.Function) {
		if fn = engine.Declared(fn); !readers[fn] {
			readers[fn] = true
			work = append(work, fn)
		}
	}
	for fn := range s.loadsOf(name) {
		add(fn)
	}
	for len(work) > 0 {
		fn := work[len(work)-1]
		work = work[:len(work)-1]
		for _, call := range s.callsOf(fn) {
			add(call.Parent())
		}
	}
	return readers
}

// calleesOf returns the calls of fn that have a known function.
func (s *setters) calleesOf(fn *ssa.Function) []calledFunction {
	known, ok := s.callees[fn]
	if !ok {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if call, ok := instr.(*ssa.Call); ok {
					if callee := call.Call.StaticCallee(); callee != nil {
						known = append(known, calledFunction{call, engine.Declared(callee)})
					}
				}
			}
		}
		s.callees[fn] = known
	}
	return known
}

// loadsOf returns the reads of the variable with the given name in the package, by the function.
func (s *setters) loadsOf(name string) map[*ssa.Function][]ssa.Value {
	if s.loads == nil {
		s.loads = make(map[string]map[*ssa.Function][]ssa.Value)
		for _, fn := range s.funcs {
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if load, ok := instr.(*ssa.UnOp); ok && isVariable(load) {
						if name := variableName(load); name != "" {
							if s.loads[name] == nil {
								s.loads[name] = make(map[*ssa.Function][]ssa.Value)
							}
							s.loads[name][fn] = append(s.loads[name][fn], load)
						}
					}
				}
			}
		}
	}
	return s.loads[name]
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
	changes  map[*ssa.Function]*changes
	known    map[setKey]bool // the results of sets
	funcs    []*ssa.Function
	calls    map[*ssa.Function][]ssa.Instruction      // see callsOf; nil before the first use
	guarded  map[setKey]dependence                    // the results of called
	readers  map[string]map[*ssa.Function]bool        // the results of readersOf
	examined map[setKey]*examination                  // the results of examines
	controls map[*ssa.Function][][]*ssa.BasicBlock    // the results of controlledBy
	loads    map[string]map[*ssa.Function][]ssa.Value // the reads of each variable, by its name; see loadsOf
	callees  map[*ssa.Function][]calledFunction       // see calleesOf
}

// calledFunction is a call with its declared function.
type calledFunction struct {
	call *ssa.Call
	fn   *ssa.Function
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

func newSetters(funcs []*ssa.Function) *setters {
	return &setters{funcs: funcs, guarded: make(map[setKey]dependence), readers: make(map[string]map[*ssa.Function]bool), examined: make(map[setKey]*examination), controls: make(map[*ssa.Function][][]*ssa.BasicBlock), callees: make(map[*ssa.Function][]calledFunction), changes: make(map[*ssa.Function]*changes), known: make(map[setKey]bool)}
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
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		method, ok := instr.(*ssa.MakeClosure)
		return ok && (method.Fn.Name() == "Lock$bound" || method.Fn.Name() == "RLock$bound")
	})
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
// variable, including the two's-complement form for unsigned counters.
func decreases(common *ssa.CallCommon) bool {
	callee := common.StaticCallee()
	if callee == nil || callee.Pkg == nil || callee.Pkg.Pkg.Path() != "sync/atomic" || !strings.HasPrefix(callee.Name(), "Add") {
		return false
	}
	delta, ok := common.Args[len(common.Args)-1].(*ssa.Const)
	if !ok || delta.Value == nil {
		return false
	}
	if constant.Sign(delta.Value) < 0 {
		return true
	}
	v, ok := constant.Uint64Val(delta.Value)
	if !ok {
		return false
	}
	b, ok := delta.Type().Underlying().(*types.Basic)
	if !ok {
		return false
	}
	switch b.Kind() {
	case types.Uint32:
		return v > math.MaxInt32
	case types.Uint64, types.Uintptr:
		return v > math.MaxInt64
	}
	return false
}
