package outcome

import (
	"go/token"
	"go/types"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// This file finds the functions that can fail for a reason outside of the program. A function can fail if a run surely gets from
// its start to a call that can fail, and from there to a return statement that gives an error:
//
//	func check(remove bool) error {
//		if remove {
//			return os.Remove(name)
//		}
//		return nil
//	}
//
// This function can fail only if its argument is true. Thus the fact about a function keeps the conditions about its parameters,
// and each call examines them with its arguments. The answer "no" means that the code does not show a failure.

const (
	maxFailureWays   = 6  // of one function; the other ways are not known
	maxFailureNeeds  = 32 // conditions that the search for the ways of a function tries
	maxFailureChoice = 16 // combinations of constants that it tries
	// maxFailureSearches is the number of searches for the ways of a function. Then, the ways have conditions that are not necessary.
	maxFailureSearches = 16
	maxObjectDepth     = 5 // objects that contain each other
)

// failures has the facts about the functions that a package has or calls.
type failures struct {
	r *Results
	// ways has the ways to a failure of each function that has code.
	ways   map[*ssa.Function][]facts.FailureWay
	always map[*ssa.Function]*facts.AlwaysFails
	given  map[*ssa.Function][]facts.GivenError
	// successes has the functions with a run that gives no error, and the needs of this run; see success.go.
	successes   map[*ssa.Function]success
	called      map[successOfCall]success // for examine; see canSucceed
	calledLater sync.Map                  // successOfCall to success; after examine
	isSettled   bool                      // successes does not change anymore
	succeeding  sync.Map                  // *ssa.CallCommon to bool; see succeedsAfter
	possible    sync.Map                  // successAt to bool; see isPossible
	// variables are the package variables with an error that the code of the package sets one time, and to which no code assigns nil.
	variables map[*ssa.Global]bool
	// globals has the values that the package assigns to its variables and to their fields. A value that the search does not know is nil.
	globals map[place][]ssa.Value
	// reassigned has the fields that the package changes in objects that already exist.
	reassigned map[*types.Var]bool
	kept       keptErrors // the errors that it assigns to fields

	// asked has the answers of canFail after the end of examine, or is nil. The rules use it and tested at the same time.
	mu         sync.Mutex
	asked      map[*ssa.CallCommon]bool
	conditions sync.Map // *ssa.Function to relation; see conditionsOf
	// tested has the places that the conditions of a function examine.
	tested map[*ssa.Function]map[place]bool
}

// isComplete reports whether the facts do not change anymore.
func (f *failures) isComplete() bool { return f.asked != nil }

func (f *failures) export(pass *analysis.Pass) {
	for fn, ways := range f.ways {
		if obj, ok := fn.Object().(*types.Func); ok && obj.Origin() == obj && obj.Pkg() == pass.Pkg && len(ways) > 0 {
			pass.ExportObjectFact(obj, &facts.CanFail{Ways: ways, OnlyNamed: !obj.Exported() || f.givesOnlyNamed(fn)})
		}
	}
	for fn, always := range f.always {
		if obj, ok := fn.Object().(*types.Func); ok && obj.Origin() == obj && obj.Pkg() == pass.Pkg {
			pass.ExportObjectFact(obj, always)
		}
	}
	for fn := range f.ways {
		obj, ok := fn.Object().(*types.Func)
		if !ok || obj.Origin() != obj || obj.Pkg() != pass.Pkg || !givesError(fn.Signature) || f.usuallySucceeds() {
			continue
		}
		if known := f.successOf(fn); !known.possible || len(known.needs) > 0 {
			pass.ExportObjectFact(obj, &facts.SeldomSucceeds{Never: !known.possible, Needs: known.needs})
		}
	}
	for fn, given := range f.given {
		if obj, ok := fn.Object().(*types.Func); ok && obj.Origin() == obj && obj.Pkg() == pass.Pkg {
			pass.ExportObjectFact(obj, &facts.GivesErrors{Errors: exported(given)})
		}
	}
	f.exportObjects()
	f.exportResponses()
	for variable := range f.variables {
		if obj := variable.Object(); obj != nil && obj.Pkg() == pass.Pkg && obj.Exported() {
			pass.ExportObjectFact(obj, &facts.AlwaysFails{})
		}
	}
}

// exported returns the errors that the code of a different package can name.
func exported(given []facts.GivenError) []facts.GivenError {
	return slices.DeleteFunc(slices.Clone(given), func(e facts.GivenError) bool {
		return e.Name != "" && !token.IsExported(e.Name[strings.LastIndex(e.Name, ".")+1:])
	})
}

// examine finds the facts about the functions of the package, and about the wrappers and the instances that they call.
func (f *failures) examine(r *Results) {
	defer func() {
		f.asked = make(map[*ssa.CallCommon]bool)
		for i := range r.last {
			r.last[i].Store(nil) // its answers can be about facts that were not complete
		}
	}()
	f.r = r
	f.ways = make(map[*ssa.Function][]facts.FailureWay)
	f.always = make(map[*ssa.Function]*facts.AlwaysFails)
	f.given = make(map[*ssa.Function][]facts.GivenError)
	f.successes = make(map[*ssa.Function]success)
	f.called = make(map[successOfCall]success)
	f.tested = make(map[*ssa.Function]map[place]bool)
	f.examineGlobals()

	var own []*ssa.Function
	callers := make(map[*ssa.Function][]*ssa.Function)
	seen := make(map[*ssa.Function]bool)
	add := func(fn *ssa.Function) {
		if fn == nil || seen[fn] {
			return
		}
		seen[fn] = true
		if len(fn.Blocks) > 0 {
			own, f.ways[fn] = append(own, fn), nil
		}
	}
	for _, fn := range r.prog.Funcs {
		add(fn)
	}
	for i := 0; i < len(own); i++ { // the list becomes longer
		for _, b := range own[i].Blocks {
			for _, instr := range b.Instrs {
				if boxed, ok := instr.(*ssa.MakeInterface); ok {
					for _, method := range f.failingMethods(boxed) {
						add(method)
						callers[method] = append(callers[method], own[i])
					}
				}
				call, ok := instr.(ssa.CallInstruction)
				if !ok {
					continue
				}
				callees := []*ssa.Function{call.Common().StaticCallee()}
				if call.Common().IsInvoke() && givesError(call.Common().Signature()) {
					callees = r.prog.Callees(call)
				}
				for _, arg := range call.Common().Args {
					callees = append(callees, engine.FuncValue(arg))
				}
				if load, ok := call.Common().Value.(*ssa.UnOp); ok {
					for _, value := range f.globals[place{base: load.X}] {
						callees = append(callees, engine.FuncValue(value))
					}
					callees = append(callees, f.storedIn(load.X)...)
				}
				for _, callee := range callees {
					if add(callee); callee == nil || len(callee.Blocks) == 0 {
						continue
					}
					// A function literal can assign the error to a variable of the function around it.
					for caller := own[i]; caller != nil; caller = caller.Parent() {
						callers[callee] = append(callers[callee], caller)
					}
				}
			}
		}
	}
	if r.standard() {
		f.kept.addCallers(callers)
	}
	own = slices.DeleteFunc(calleesFirst(own, callers), func(fn *ssa.Function) bool { return !givesError(fn.Signature) })
	// again calls update for each function until no answer changes. An answer can only add a failure, so this ends.
	again := func(update func(fn *ssa.Function) bool) {
		work, waits := slices.Clone(own), make(map[*ssa.Function]bool)
		for _, fn := range work {
			waits[fn] = true
		}
		for len(work) > 0 {
			fn := work[0]
			work = work[1:]
			waits[fn] = false
			if !update(fn) {
				continue
			}
			for _, caller := range callers[fn] {
				if !waits[caller] && givesError(caller.Signature) {
					waits[caller] = true
					work = append(work, caller)
				}
			}
		}
	}
	again(f.updateAlways)
	if callsSystem(r.pass.Pkg.Path()) {
		for _, member := range r.prog.SSA.Pkg.Members {
			if fn, ok := member.(*ssa.Function); ok && len(fn.Blocks) == 0 && givesError(fn.Signature) {
				f.given[fn] = systemErrors(fn)
				f.ways[fn] = []facts.FailureWay{{}} // a function of the operating system, or of the package syscall
			}
		}
		again(func(fn *ssa.Function) bool {
			if len(f.ways[fn]) > 0 || !f.reachesSystem(fn) {
				return false
			}
			f.ways[fn] = []facts.FailureWay{{}}
			return true
		})
		again(f.updateGiven)
		return
	}
	again(f.updateGiven)
	again(f.updateSuccess)
	f.isSettled = true
	again(f.updateWays)
}

// calleesFirst returns the functions in an order in which a function comes after those that it calls, if they do not call each other.
func calleesFirst(funcs []*ssa.Function, callers map[*ssa.Function][]*ssa.Function) []*ssa.Function {
	var order []*ssa.Function
	seen := make(map[*ssa.Function]bool)
	var visit func(fn *ssa.Function)
	visit = func(fn *ssa.Function) {
		if seen[fn] {
			return
		}
		seen[fn] = true
		for _, caller := range callers[fn] {
			visit(caller)
		}
		order = append(order, fn)
	}
	for _, fn := range funcs {
		visit(fn)
	}
	slices.Reverse(order)
	return order
}

// objectOf returns the declaration of fn, or nil for a function without one, such as a function literal.
func objectOf(fn *ssa.Function) *types.Func {
	if fn == nil {
		return nil
	}
	obj, _ := engine.Declared(fn).Object().(*types.Func)
	if obj == nil || obj.Pkg() == nil {
		return nil
	}
	return obj.Origin()
}

// waysOf returns the ways to a failure of fn.
func (f *failures) waysOf(fn *ssa.Function) []facts.FailureWay {
	if ways, ok := f.ways[fn]; ok {
		return ways
	}
	if obj := objectOf(fn); obj != nil && obj.Pkg() != f.r.pass.Pkg {
		var can facts.CanFail
		f.r.pass.ImportObjectFact(obj, &can)
		return can.Ways
	}
	return f.ways[engine.Declared(fn)]
}

// alwaysOf returns the fact that fn never gives nil, or nil.
func (f *failures) alwaysOf(fn *ssa.Function) *facts.AlwaysFails {
	if always := f.always[fn]; always != nil {
		return always
	}
	if obj := objectOf(fn); obj != nil && obj.Pkg() != f.r.pass.Pkg {
		if always := new(facts.AlwaysFails); f.r.pass.ImportObjectFact(obj, always) {
			return always
		}
		return nil
	}
	return f.always[engine.Declared(fn)]
}

// examineGlobals finds the package variables that always have an error.
func (f *failures) examineGlobals() {
	f.variables, f.globals = make(map[*ssa.Global]bool), make(map[place][]ssa.Value)
	changed := make(map[*ssa.Global]bool) // by code that the search does not know
	funcs := f.r.prog.Funcs
	if pkg := f.r.prog.SSA.Pkg; pkg != nil && pkg.Func("init") != nil {
		funcs = append(slices.Clone(funcs), pkg.Func("init"))
	}
	f.reassigned = make(map[*types.Var]bool)
	f.kept = makeKeptErrors(funcs)
	taken := func(addr ssa.Value) {
		if variable, ok := addr.(*ssa.Global); ok {
			changed[variable] = true
			if _, isStruct := variable.Type().(*types.Pointer).Elem().Underlying().(*types.Struct); !isStruct {
				f.globals[place{base: variable}] = append(f.globals[place{base: variable}], nil)
			}
		}
	}
	for _, fn := range funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if store, ok := instr.(*ssa.Store); ok {
					if at, value := assigned(store); at.base != nil {
						f.globals[at] = append(f.globals[at], value)
					} else if field := reassigns(store); field != nil {
						f.reassigned[field.Origin()] = true
					}
				}
				engine.TakenAddresses(instr, taken)
			}
		}
	}
	for at, values := range f.globals {
		variable := at.base.(*ssa.Global)
		if at.field == "" && !changed[variable] && isError(variable.Type().(*types.Pointer).Elem()) && every(values, f.isError) {
			f.variables[variable] = true
		}
	}
}

// assigned returns the package variable that the instruction changes, or its field, and the new value. The value is nil if only a part of
// the field, or of the elements of the variable, changes.
func assigned(store *ssa.Store) (at place, value ssa.Value) {
	at.base, value = store.Addr, store.Val
	for steps := 0; ; steps++ {
		switch x := at.base.(type) {
		case *ssa.Global:
			return at, value
		case *ssa.FieldAddr:
			if at.field != "" {
				value = nil
			}
			at.base = x.X
			if variable, ok := engine.FieldVar(x); ok {
				at.field = variable.Name()
			}
		case *ssa.IndexAddr:
			at.base, value = x.X, nil
		case *ssa.UnOp:
			if steps == 0 || x.Op != token.MUL {
				return place{}, nil // the variable has the address of a different one
			}
			at.base = x.X
		default:
			return place{}, nil
		}
	}
}

// reassigns returns the field that the instruction changes in an object that the function did not make, or nil.
func reassigns(store *ssa.Store) *types.Var {
	field, ok := store.Addr.(*ssa.FieldAddr)
	if !ok {
		return nil
	}
	if _, isNew := field.X.(*ssa.Alloc); isNew {
		return nil
	}
	variable, _ := engine.FieldVar(field)
	return variable
}

// isError reports whether v, the first value of a package variable, is an error.
func (f *failures) isError(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.ChangeInterface:
		return f.isError(x.X)
	case *ssa.Call:
		// The functions of the package have no facts at this time.
		if fn := x.Call.StaticCallee(); fn != nil && !newError(v) {
			always := f.alwaysOf(fn)
			return always != nil && always.ForAll()
		}
	case *ssa.UnOp:
		variable, ok := x.X.(*ssa.Global)
		return ok && x.Op == token.MUL && f.hasError(variable)
	}
	return newError(v)
}

// hasError reports whether the package variable always has an error.
func (f *failures) hasError(variable *ssa.Global) bool {
	if obj := variable.Object(); obj != nil && obj.Pkg() != f.r.pass.Pkg {
		return f.r.pass.ImportObjectFact(obj, new(facts.AlwaysFails))
	}
	return f.variables[variable]
}

// givesError reports whether the last result of a function is an error.
func givesError(sig *types.Signature) bool {
	results := sig.Results()
	return results.Len() > 0 && isError(results.At(results.Len()-1).Type())
}

// callsSystem reports whether the functions of the package with the path call the operating system.
func callsSystem(path string) bool {
	switch path {
	case "syscall", "internal/poll", "internal/syscall/unix", "internal/syscall/windows", "golang.org/x/sys/unix", "golang.org/x/sys/windows":
		return true
	}
	return false
}

// reachesSystem reports whether fn, a function of such a package, calls the operating system and gets the number of an error from it.
// Other functions, such as syscall.Setenv, fail only for a wrong argument.
func (f *failures) reachesSystem(fn *ssa.Function) bool {
	reaches := func(callee *ssa.Function) bool {
		if callee == nil {
			return false
		}
		results := callee.Signature.Results()
		if n := results.Len(); n > 0 {
			if named, ok := types.Unalias(results.At(n - 1).Type()).(*types.Named); ok && named.Obj().Name() == "Errno" {
				return true
			}
		}
		return len(f.waysOf(callee)) > 0
	}
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok {
			return false
		}
		callee := call.Call.StaticCallee()
		if callee == nil && !call.Call.IsInvoke() {
			_, isBuiltin := call.Call.Value.(*ssa.Builtin)
			return !isBuiltin && givesError(call.Call.Signature()) // a variable such as poll.CloseFunc
		}
		return reaches(callee) || slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool { return reaches(engine.FuncValue(arg)) })
	})
}

// CanFail reports whether the call can give an error for a reason outside of the program.
func (r *Results) CanFail(call *ssa.CallCommon) bool {
	return r.failures.canFail(call)
}

// canFail is Results.CanFail. In examine, a later answer can be different.
func (f *failures) canFail(call *ssa.CallCommon) bool {
	f.mu.Lock()
	can, ok := f.asked[call]
	f.mu.Unlock()
	if ok {
		return can
	}
	can = f.ask().canFail(call)
	if f.asked != nil {
		f.mu.Lock()
		f.asked[call] = can
		f.mu.Unlock()
	}
	return can
}

// CanGiveError is CanFail, but also true for a call that always gives an error, such as one of a method that is not implemented.
func (r *Results) CanGiveError(call *ssa.CallCommon) bool {
	if r.CanFail(call) {
		return true
	}
	always := r.failures.alwaysOf(call.StaticCallee())
	return always != nil && (always.ForAll() || getsNil(always, call))
}

// CanMatch reports whether cond, a test for one given error such as errors.Is(err, io.EOF), finds it in some run. The function that gives
// err must show that it can give this error: io.ReadAll, for example, never gives io.EOF.
func (r *Results) CanMatch(cond ssa.Value) bool {
	cond, _ = engine.PeelNot(cond, true)
	test, ok := errorTestOf(cond)
	return ok && r.failures.isOpen(test.err, test, make(map[ssa.Value]bool))
}

// isOpen reports whether a failure outside of the program can give the error that the test looks for. For a test for nil, this is each error.
func (f *failures) isOpen(v ssa.Value, test errorTest, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return true // the other values of the phi tell
	}
	seen[v] = true
	v = lastValue(v)
	if call := callOf(v); call != nil {
		return f.canFail(&call.Call) && f.canGive(v, test)
	}
	switch x := v.(type) {
	case *ssa.Phi:
		return every(x.Edges, func(edge ssa.Value) bool { return f.isOpen(edge, test, seen) })
	case *ssa.UnOp:
		variable, ok := x.X.(*ssa.Alloc)
		if !ok || x.Op != token.MUL {
			return false
		}
		values, known := valuesOf(variable)
		return known && len(values) > 0 && every(values, func(v ssa.Value) bool { return f.isOpen(v, test, seen) })
	}
	return false
}

// failureStep reports whether branch examines an error that is never nil, and which step the function then takes.
func (r *Results) failureStep(branch *ssa.If) (step int, ok bool) {
	test, isFirst, ok := nilTest(branch)
	if !ok || !r.failures.neverNil(test.err, branch.Block()) {
		return 0, false
	}
	if isFirst {
		return 1, true
	}
	return 0, true
}

// NeverNil reports whether the error v is never nil in a run that gets to the instruction at.
func (r *Results) NeverNil(v ssa.Value, at ssa.Instruction) bool {
	return r.failures.neverNil(v, at.Block())
}

// neverNil reports whether the error v is never nil in block b.
func (f *failures) neverNil(v ssa.Value, b *ssa.BasicBlock) bool {
	w := &view{f: f, fn: b.Parent(), allows: func(facts.FailureNeed) bool { return false }}
	return (&runs{view: w, fn: b.Parent()}).neverNilAt(v, step{block: b})
}

// nilTest returns the test of an error for nil of branch. isFirst reports whether the function takes the first step if the error is nil.
func nilTest(branch *ssa.If) (test errorTest, isFirst, ok bool) {
	cond, holds := engine.PeelNot(branch.Cond, true)
	test, ok = errorTestOf(cond)
	return test, holds == (test.op == token.EQL), ok && test.isNil
}

// AlwaysFails reports whether fn never gives a nil error, as a method that is not implemented.
func (r *Results) AlwaysFails(fn *ssa.Function) bool {
	always := r.failures.alwaysOf(fn)
	return always != nil && always.ForAll()
}

// convertsData reports whether an interface method only converts a value, as MarshalJSON does. Most values never give an
// error.
func convertsData(method *types.Func) bool {
	return strings.HasPrefix(method.Name(), "Marshal") || strings.HasPrefix(method.Name(), "Unmarshal") ||
		strings.HasPrefix(method.Name(), "Append") || method.Pkg() != nil && method.Pkg().Path() == "encoding"
}
