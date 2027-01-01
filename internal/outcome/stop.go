package outcome

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// This file finds the functions that possibly do not return. A defect after a call of such a function has no proof if the function
// can know about the condition that leads to the defect:
//
//	if err := run(); err != nil {
//		usage(true) // ends the process if the argument is true
//		return      // the lock stays locked
//	}
//
// Many functions that write a log can also stop, but only for a level that the caller selects. Thus the fact about a function
// keeps the condition about a parameter.

const maxStopConditions = 8 // of one function; a function with more of them has no condition

// examineStops finds the functions of the package that possibly do not return.
func (r *Results) examineStops() {
	r.stops = make(map[*ssa.Function]*facts.MayStop)
	engine.Repeat(r.prog.Funcs, func(fn *ssa.Function) bool {
		old := r.stops[fn]
		if old != nil && len(old.Only) == 0 {
			return false
		}
		now := r.stopsOf(fn)
		if now == nil {
			return false
		}
		if old != nil {
			if slices.ContainsFunc(old.Only, func(c facts.StopCondition) bool { return !slices.Contains(now.Only, c) }) {
				now = &facts.MayStop{} // the conditions only increase, so the search ends
			} else if len(now.Only) == len(old.Only) {
				return false // the same conditions, possibly in a different order
			}
		}
		r.stops[fn] = now
		return true
	})
	engine.Repeat(r.prog.Funcs, func(fn *ssa.Function) bool {
		stop := r.stops[fn]
		if stop == nil || stop.Always || fn.Recover != nil || r.returns(fn) {
			return false
		}
		stop.Always = true
		return true
	})
	engine.Repeat(r.prog.Funcs, func(fn *ssa.Function) bool {
		stop := r.stops[fn]
		if stop == nil || stop.Unwinds || engine.SSAFuncIs(fn, "os.Exit", "syscall.Exit") {
			return false
		}
		stop.Unwinds = engine.SSAFuncIs(fn, "runtime.Goexit") || engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			_, panics := instr.(*ssa.Panic)
			return r.Unwinds(instr) && !engine.Excluded(instr.Block()) && (!panics || r.showsPanics())
		})
		return stop.Unwinds
	})
}

// RunsDeferred reports whether the deferred call d possibly runs, on a way after it without a blocked step. It does not run if each way
// ends the process. A panic and the end of the goroutine run it.
func (r *Results) RunsDeferred(d ssa.Instruction, blocked func(from, to *ssa.BasicBlock) bool) bool {
	exits := false
	runs := engine.AnyInstr(d.Parent(), func(instr ssa.Instruction) bool {
		exit, runs := r.exits(instr), isReturn(instr) || r.Unwinds(instr) // a callback of a call that exits can panic before
		if !exit && !runs || !engine.Reaches(d, instr, r.exits, blocked) {
			return false
		}
		exits = exits || exit
		return runs
	})
	return runs || !exits
}

// MayExitAfter reports whether a call after the defer statement d possibly ends the process, so that the deferred call never runs. This can
// also be a later deferred call, because it runs first. The search takes no blocked step. A call for which the code shows a panic, or the end
// of the goroutine, does not count: the deferred call then runs.
func (r *Results) MayExitAfter(d ssa.Instruction, blocked func(from, to *ssa.BasicBlock) bool) bool {
	return engine.AnyInstr(d.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		return ok && instr != d && r.mayStop(call) != nil && !r.Unwinds(instr) &&
			engine.Reaches(d, instr, func(ssa.Instruction) bool { return false }, blocked)
	})
}

// exits reports whether instr is a call that surely ends the process. The name of a method of an interface is not sufficient.
func (r *Results) exits(instr ssa.Instruction) bool {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return false
	}
	funcs, isKnown := r.knownFuncs(call)
	return isKnown && !slices.ContainsFunc(funcs, func(fn *ssa.Function) bool {
		fact := r.factOf(fn)
		return fact == nil || !fact.Always || fact.Unwinds
	})
}

// Unwinds reports whether the code shows that instr can panic, or end the goroutine.
func (r *Results) Unwinds(instr ssa.Instruction) bool {
	if _, ok := instr.(*ssa.Panic); ok {
		// The SSA form also has a panic after a call that does not return, and after a select statement.
		return instr.Pos().IsValid() && !slices.ContainsFunc(instr.Block().Instrs, func(other ssa.Instruction) bool {
			call, ok := other.(*ssa.Call)
			return ok && r.prog.NeverReturns(call)
		})
	}
	call, ok := instr.(*ssa.Call)
	if !ok || r.mayStop(call) == nil {
		return false
	}
	common := call.Common()
	if common.IsInvoke() && (r.neverReturns(call) || strings.HasPrefix(common.Method.Name(), "Panic")) {
		return true
	}
	funcs, _ := r.prog.VariableFuncs(common)
	funcs = slices.Concat(funcs, r.prog.Callees(call), []*ssa.Function{common.StaticCallee()})
	for _, arg := range common.Args {
		funcs = append(funcs, engine.FuncValue(arg))
	}
	return slices.ContainsFunc(funcs, func(fn *ssa.Function) bool {
		if fn == nil {
			return false
		}
		fact := r.factOf(fn)
		return fact != nil && fact.Unwinds
	})
}

// showsPanics reports whether a panic in the package counts. The other functions of the standard library panic only for a wrong use.
func (r *Results) showsPanics() bool { return !r.standard() || r.pass.Pkg.Path() == "log" }

// returns reports whether a way through fn gets to a return statement without a call for which Ends is true.
func (r *Results) returns(fn *ssa.Function) bool {
	if engine.SSAFuncIs(fn, "os.Exit", "syscall.Exit", "runtime.Goexit") {
		return false
	}
	var ending []*ssa.BasicBlock
	for _, b := range fn.Blocks {
		if slices.ContainsFunc(b.Instrs, r.Ends) {
			ending = append(ending, b)
		}
	}
	return len(fn.Blocks) == 0 || returnsWithout(fn.Blocks[0], ending...)
}

// stopsOf returns the fact about fn, or nil. It uses the facts about the functions that fn calls.
func (r *Results) stopsOf(fn *ssa.Function) *facts.MayStop {
	if engine.SSAFuncIs(fn, "os.Exit", "syscall.Exit", "runtime.Goexit") {
		return &facts.MayStop{}
	}
	var only []facts.StopCondition
	for _, b := range fn.Blocks {
		if engine.Excluded(b) {
			continue
		}
		for _, instr := range b.Instrs {
			var conditions []facts.StopCondition
			switch x := instr.(type) {
			case *ssa.Panic:
				if !r.showsPanics() {
					continue
				}
			case ssa.CallInstruction:
				stop := r.mayStop(x)
				if stop == nil {
					continue
				}
				conditions = fromArguments(fn, x.Common(), stop.Only)
			default:
				continue
			}
			if len(conditions) == 0 {
				condition, ok := conditionAt(instr)
				if !ok {
					return &facts.MayStop{}
				}
				conditions = append(conditions, condition)
			}
			for _, c := range conditions {
				if !slices.Contains(only, c) {
					only = append(only, c)
				}
			}
		}
	}
	switch {
	case len(only) == 0:
		return nil
	case len(only) > maxStopConditions:
		return &facts.MayStop{}
	}
	return &facts.MayStop{Only: only}
}

// standard reports whether the package is one of the standard library.
func (r *Results) standard() bool { return engine.IsStdlibPkg(r.pass.Pkg.Path()) }

// MayStop reports whether call possibly does not return.
func (r *Results) MayStop(call ssa.CallInstruction) bool { return r.mayStop(call) != nil }

// mayStop returns the fact about the function that call runs, or nil if the call surely returns. The fact has only the conditions
// that the arguments do not exclude. A function that this package does not know, such as a method of an interface or a function
// value, returns, if the name of the method does not tell something different.
func (r *Results) mayStop(call ssa.CallInstruction) *facts.MayStop {
	common := call.Common()
	if _, ok := common.Value.(*ssa.Builtin); ok {
		return nil
	}
	// The called function can run a function that it gets.
	if slices.ContainsFunc(common.Args, func(arg ssa.Value) bool {
		fn := engine.FuncValue(arg)
		return fn != nil && r.factOf(fn) != nil
	}) {
		return &facts.MayStop{}
	}
	if callee := common.StaticCallee(); callee != nil {
		if x, ok := call.(*ssa.Call); ok && !r.standard() && r.prog.NeverReturns(x) {
			return &facts.MayStop{}
		}
		fact := r.factOf(callee)
		if fact == nil || len(fact.Only) == 0 {
			return fact
		}
		var open []facts.StopCondition
		for _, c := range fact.Only {
			if c.Param < len(common.Args) {
				if value, ok := numberOf(common.Args[c.Param]); ok && !constant.Compare(constant.MakeInt64(value), c.Op, constant.MakeInt64(c.Value)) {
					continue
				}
			}
			open = append(open, c)
		}
		if len(open) == 0 {
			return nil
		}
		return &facts.MayStop{Only: open}
	}
	callees := r.prog.Callees(call)
	funcs, all := r.prog.VariableFuncs(common)
	callees = slices.Concat(callees, funcs)
	if !all && !r.standard() {
		return &facts.MayStop{}
	}
	if slices.ContainsFunc(callees, func(fn *ssa.Function) bool { return r.factOf(fn) != nil }) {
		return &facts.MayStop{}
	}
	if common.IsInvoke() {
		if stopsByName(common.Method.Name()) {
			return &facts.MayStop{}
		}
	} else if endsByName(common) && (len(callees) == 0 || !r.prog.KnowsCallees(call)) {
		return &facts.MayStop{}
	} else if len(callees) == 0 && !r.standard() && r.prog.KnowsCallees(call) {
		return &facts.MayStop{} // the package makes the function, but in a form without a name, such as a method value
	}
	return nil
}

// stopsByName reports whether a method has the name of one that stops a test or the program, as in testing.TB and log.Logger.
func stopsByName(name string) bool {
	return strings.HasPrefix(name, "Fatal") || strings.HasPrefix(name, "Panic") || strings.HasPrefix(name, "Skip") || name == "FailNow" || name == "Exit"
}

// Ends reports whether instr is a call that ends the program or the goroutine, or panics, in each run. The code does not always show
// what the call runs, as in logger.Fatal("no data") for a logger that is an interface. The name of the method then decides.
func (r *Results) Ends(instr ssa.Instruction) bool {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return false
	}
	if r.prog.NeverReturns(call) {
		return true
	}
	funcs, isKnown := r.knownFuncs(call)
	if !isKnown {
		return endsByName(&call.Call)
	}
	return !slices.ContainsFunc(funcs, func(fn *ssa.Function) bool {
		fact := r.factOf(fn)
		return fact == nil || !fact.Always
	})
}

// knownFuncs returns the functions that call can run. isKnown is false if it possibly runs others. A package variable has the functions
// that its package gives it: other code usually changes it only for a test.
func (r *Results) knownFuncs(call *ssa.Call) (funcs []*ssa.Function, isKnown bool) {
	if callee := call.Call.StaticCallee(); callee != nil {
		return []*ssa.Function{callee}, true
	}
	if funcs, all := r.prog.VariableFuncs(&call.Call); len(funcs) > 0 {
		return funcs, all
	}
	funcs = r.prog.Callees(call)
	return funcs, len(funcs) > 0 && r.prog.KnowsCallees(call)
}

// endings has the names of the functions of log, klog, logrus, zap, and testing that end the program or the goroutine, or panic.
var endings = strings.Fields("Fatal Fatalf Fatalln Fatalw FatalContext FatalDepth Panic Panicf Panicln Panicw Exit Exitf Exitln ExitFunc FailNow")

// endsByName reports whether call runs a method of an interface, or a function in a field, with one of the names endings. Such a function
// has no result.
func endsByName(call *ssa.CallCommon) bool {
	if call.Signature().Results().Len() > 0 {
		return false
	}
	if call.IsInvoke() {
		return slices.Contains(endings, call.Method.Name())
	}
	load, ok := call.Value.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	field, ok := engine.FieldVar(addr)
	return ok && slices.Contains(endings, field.Name())
}

// factOf returns the fact about fn, or nil.
func (r *Results) factOf(fn *ssa.Function) *facts.MayStop {
	fn = engine.Declared(fn)
	if known, ok := r.stops[fn]; ok {
		return known
	}
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj.Pkg() == nil {
		return nil
	}
	if obj.Pkg() == r.pass.Pkg {
		// A method value or a method expression has a function that calls the method. Its parameters can be different.
		if method := fn.Prog.FuncValue(obj.Origin()); method != nil && method != fn && r.stops[method] != nil {
			return &facts.MayStop{Unwinds: r.stops[method].Unwinds}
		}
		return nil
	}
	fact := new(facts.MayStop)
	if !r.pass.ImportObjectFact(obj.Origin(), fact) {
		return nil
	}
	if fn.Signature.Recv() == nil && obj.Signature().Recv() != nil {
		return &facts.MayStop{Unwinds: fact.Unwinds} // a method value, as above
	}
	return fact
}

// fromArguments returns the conditions of a called function as conditions about the parameters of fn, or nil if fn can fulfil one of
// them in a different way.
func fromArguments(fn *ssa.Function, call *ssa.CallCommon, conditions []facts.StopCondition) []facts.StopCondition {
	var own []facts.StopCondition
	for _, c := range conditions {
		if c.Param >= len(call.Args) {
			return nil
		}
		i := parameterOf(fn, call.Args[c.Param])
		if i < 0 {
			return nil
		}
		own = append(own, facts.StopCondition{Param: i, Op: c.Op, Value: c.Value})
	}
	return own
}

// conditionAt returns the nearest condition around instr that compares a parameter with a constant.
func conditionAt(instr ssa.Instruction) (condition facts.StopCondition, ok bool) {
	fn := instr.Parent()
	engine.VisitConditions(instr, func(branch *ssa.If, holds bool) bool {
		cond, holds := engine.PeelNot(branch.Cond, holds)
		if i := parameterOf(fn, cond); i >= 0 {
			condition, ok = facts.StopCondition{Param: i, Op: token.EQL}, true
			if holds {
				condition.Value = 1
			}
			return false
		}
		test, isTest := cond.(*ssa.BinOp)
		if !isTest {
			return true
		}
		i, op := parameterOf(fn, test.X), test.Op
		value, isNumber := numberOf(test.Y)
		if i < 0 || !isNumber {
			i, op = parameterOf(fn, test.Y), mirrored[test.Op]
			value, isNumber = numberOf(test.X)
		}
		if !holds {
			op = negated[op]
		}
		if i >= 0 && isNumber && op != token.ILLEGAL {
			condition, ok = facts.StopCondition{Param: i, Op: op, Value: value}, true
		}
		return !ok
	})
	return condition, ok
}

var (
	mirrored = map[token.Token]token.Token{
		token.EQL: token.EQL, token.NEQ: token.NEQ, token.LSS: token.GTR, token.GTR: token.LSS, token.LEQ: token.GEQ, token.GEQ: token.LEQ,
	}
	negated = map[token.Token]token.Token{
		token.EQL: token.NEQ, token.NEQ: token.EQL, token.LSS: token.GEQ, token.GEQ: token.LSS, token.GTR: token.LEQ, token.LEQ: token.GTR,
	}
)

// parameterOf returns the index of the parameter v of fn, or -1.
func parameterOf(fn *ssa.Function, v ssa.Value) int {
	if change, ok := v.(*ssa.ChangeType); ok {
		v = change.X
	}
	p, ok := v.(*ssa.Parameter)
	if !ok {
		return -1
	}
	return slices.Index(fn.Params, p)
}

// numberOf returns the value of an integer constant, or of a bool constant as 0 or 1.
func numberOf(v ssa.Value) (int64, bool) {
	k, ok := v.(*ssa.Const)
	if !ok || k.Value == nil {
		return 0, false
	}
	switch k.Value.Kind() {
	case constant.Bool:
		if constant.BoolVal(k.Value) {
			return 1, true
		}
		return 0, true
	case constant.Int:
		return constant.Int64Val(k.Value)
	}
	return 0, false
}

// CanStop reports whether a call between the instructions from and to possibly does not return. Such a call can know about a failure at
// from, because the code gives it the error, or keeps the error in a place that the function reads. If from gives an error, a proof
// that a run gets to to after a failure must exclude this.
func (r *Results) CanStop(from, to ssa.Instruction) bool {
	return engine.AnyInstr(from.Parent(), func(instr ssa.Instruction) bool {
		call, ok := stopping(instr)
		return ok && instr != to && r.mayStop(call) != nil && engine.MayPrecede(from, instr, nil) && engine.MayPrecede(instr, to, from)
	})
}

// stopping returns instr as a call that runs at once, or in a new goroutine.
func stopping(instr ssa.Instruction) (ssa.CallInstruction, bool) {
	if _, ok := instr.(*ssa.Defer); ok {
		return nil, false
	}
	call, ok := instr.(ssa.CallInstruction)
	return call, ok
}

// StopsAfter returns a function that reports whether an instruction after start possibly does not return on the way that a search
// examines. A call that always runs returns in some run, because its function has a use. If the code compares the error that the call
// gives, this is also true under a condition, if each run that gets to the call is on the way: the code after the comparison has a use.
// But a different call that runs only under a condition, or a call that gets an error that the code then also examines, can know that
// this is the way to the defect. start is the first block of the way. end is the block to which each way goes, or nil: a call before it
// also returns, because the code of the block has a use.
func (r *Results) StopsAfter(start, end *ssa.BasicBlock) func(ssa.Instruction) bool {
	always := make(map[*ssa.BasicBlock]bool)
	return func(instr ssa.Instruction) bool {
		call, ok := stopping(instr)
		if !ok {
			return false
		}
		stop := r.mayStop(call)
		if stop == nil {
			return false
		}
		if slices.ContainsFunc(call.Common().Args, func(arg ssa.Value) bool { return isError(arg.Type()) && isExamined(arg) }) {
			return true
		}
		b := instr.Block()
		if end != nil && b.Dominates(end) && !r.neverReturns(call) {
			return false
		}
		if len(stop.Only) == 0 && start.Dominates(b) && givesComparedError(call) && !r.neverReturns(call) {
			return false
		}
		runs, known := always[b]
		if !known {
			runs = b == start || !returnsWithout(start, b)
			always[b] = runs
		}
		return !runs
	}
}

// givesComparedError reports whether the code compares the error that the call gives. A different use is not sufficient: a statement such
// as "return exitCode(err)" can have a result only because the compiler needs one.
func givesComparedError(call ssa.CallInstruction) bool {
	made, ok := call.(*ssa.Call)
	if !ok {
		return false
	}
	results := []ssa.Value{made}
	for _, ref := range *made.Referrers() {
		if result, ok := ref.(*ssa.Extract); ok {
			results = append(results, result)
		}
	}
	return slices.ContainsFunc(results, func(result ssa.Value) bool {
		return isError(result.Type()) && (isCompared(result) || slices.ContainsFunc(*result.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			if !ok {
				return false
			}
			variable, ok := store.Addr.(*ssa.Alloc)
			return ok && slices.ContainsFunc(*variable.Referrers(), func(use ssa.Instruction) bool {
				load, ok := use.(*ssa.UnOp)
				return ok && load.Block() == store.Block() && engine.Dominates(store, load) && isCompared(load)
			})
		}))
	})
}

func (r *Results) neverReturns(call ssa.CallInstruction) bool {
	made, ok := call.(*ssa.Call)
	return ok && r.prog.NeverReturns(made)
}

// isExamined reports whether the function possibly compares the error err.
func isExamined(err ssa.Value) bool {
	if load, ok := err.(*ssa.UnOp); ok {
		_, sole := engine.SoleValue(load.X)
		return !sole || slices.ContainsFunc(*load.X.Referrers(), func(ref ssa.Instruction) bool {
			other, ok := ref.(*ssa.UnOp)
			return ok && isCompared(other)
		})
	}
	return isCompared(err)
}

func isCompared(err ssa.Value) bool {
	return err.Referrers() != nil && slices.ContainsFunc(*err.Referrers(), func(ref ssa.Instruction) bool {
		_, ok := ref.(*ssa.BinOp)
		return ok
	})
}

// returnsWithout reports whether the function can get from block start to a return statement and not to one of the blocks without.
func returnsWithout(start *ssa.BasicBlock, without ...*ssa.BasicBlock) bool {
	seen := make(map[*ssa.BasicBlock]bool)
	for _, b := range without {
		seen[b] = true
	}
	work := []*ssa.BasicBlock{start}
	for len(work) > 0 {
		next := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[next] {
			continue
		}
		seen[next] = true
		if isReturn(next.Instrs[len(next.Instrs)-1]) {
			return true
		}
		work = append(work, next.Succs...)
	}
	return false
}
