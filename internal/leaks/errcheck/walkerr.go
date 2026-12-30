package errcheck

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// filepath.Walk calls its function also for a file that it cannot examine. The function then gets an error, and no
// file information:
//
//	filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
//		if info.IsDir() { // panics if dir does not exist
//			return nil
//		}

// walks holds the functions that walk a file tree, with the index of the argument for the top directory. The
// argument after it is the function.
var walks = map[string]int{
	"path/filepath.Walk": 0, "path/filepath.WalkDir": 0,
	"github.com/spf13/afero.Walk": 1,
}

// CheckWalkErrors reports the functions for filepath.Walk that use the file information before a check of the error.
func CheckWalkErrors(c *inspect.Checker) {
	inspect.EachCallInMap(c, walks, func(fn *ssa.Function, call *ssa.Call, name string, top int) {
		if top+1 >= len(call.Call.Args) || inspect.UnreachableBlock(call.Block()) || helpsTest(fn) || existsAlready(c, call, call.Call.Args[top]) {
			return
		}
		literal := inspect.LiteralOf(call.Call.Args[top+1])
		if literal == nil || len(literal.Params) < 3 || len(literal.Blocks) == 0 {
			return
		}
		visit := visitOf(literal, name, call.Call.Args[top])
		use := visit.useBeforeCheck()
		if use == nil {
			return
		}
		f := reportWalkError(c, literal, call, engine.CalleeOf(&call.Call).Name(), use.Pos())
		// Walk gives no information for each file that it cannot examine, and not only for the top directory: another program
		// can remove a file, and a directory can let a user read the names but not the files. Thus it is not important if the
		// top directory exists. WalkDir examines only the top directory itself, so another package must select it. Package afero has
		// file systems of all kinds.
		dir, isGiven := engine.Origin(call.Call.Args[top]).(*ssa.Parameter)
		canFail := name == "path/filepath.Walk" || name == "path/filepath.WalkDir" && isGiven && c.GivesOutside(dir)
		if f != nil && canFail && visit.alwaysUses(c, use) {
			confirmPanic(c, f, call)
		}
	})
}

// visit is the function that a walk calls for each file. known has the steps that it does not take if there is an error and no
// file information.
type visit struct {
	fn                  *ssa.Function
	path, info, failure *ssa.Parameter
	known               []inspect.Edge
}

// visitOf returns fn as the function for a walk with the name, which starts at the directory top.
func visitOf(fn *ssa.Function, name string, top ssa.Value) visit {
	params := fn.Params[len(fn.Params)-3:]
	v := visit{fn: fn, path: params[0], info: params[1], failure: params[2]}
	v.known = slices.Concat(inspect.NilCheckEdges(v.info, false), inspect.NilCheckEdges(v.failure, true))
	if name == "path/filepath.WalkDir" {
		// Only the top directory can have no information.
		for _, path := range inspect.LoadsOf(v.path) {
			v.known = append(v.known, inspect.EqualEdges(path, false, func(other ssa.Value) bool {
				return inspect.SameOrigin(engine.Origin(other), engine.Origin(top))
			})...)
		}
	}
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		// The walk could not examine the file, so these functions fail too.
		call, ok := instr.(*ssa.Call)
		if ok && engine.SSAFuncIs(call.Call.StaticCallee(), "os.Open", "os.ReadFile", "os.ReadDir", "os.Stat", "os.Lstat") && holds(call.Call.Args[0], v.path) {
			v.known = append(v.known, inspect.NilCheckEdges(errorOf(call), true)...)
		}
		return false
	})
	return v
}

func (v visit) excludes(from, to *ssa.BasicBlock) bool {
	return slices.Contains(v.known, inspect.Edge{from, to})
}

// useBeforeCheck returns the call that uses the file information, if this code also runs with an error. Otherwise, it returns nil.
func (v visit) useBeforeCheck() *ssa.Call {
	entry := v.fn.Blocks[0].Instrs[0]
	examined := func(instr ssa.Instruction) bool {
		if kind, ok := instr.(*ssa.TypeAssert); ok && holds(kind.X, v.failure) {
			return true
		}
		return examinesValue(instr, v.failure) || examinesValue(instr, v.info)
	}
	if examined(entry) {
		return nil
	}
	for _, b := range v.fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || !call.Call.IsInvoke() || !holds(call.Call.Value, v.info) {
				continue
			}
			if instr == entry || engine.Reaches(entry, instr, examined, v.excludes) {
				return call
			}
		}
	}
	return nil
}

// alwaysUses reports whether each run of the function with an error and no file information gets to use, whatever the file is. Before
// use, the function can only compare the error and the information, and call functions that return.
func (v visit) alwaysUses(c *inspect.Checker, use *ssa.Call) bool {
	entry := v.fn.Blocks[0].Instrs[0]
	if entry == use {
		return v.fn.Recover == nil
	}
	if call, ok := entry.(*ssa.Call); ok && !returnsAlways(call) || v.fn.Recover != nil || c.Outcomes().CanStop(entry, use) {
		return false
	}
	for _, param := range []*ssa.Parameter{v.info, v.failure} {
		for _, ref := range *param.Referrers() {
			switch ref.(type) {
			case *ssa.BinOp, *ssa.DebugRef:
				continue
			}
			if ref != use && (ref == entry || engine.MayPrecede(ref, use, nil)) {
				return false
			}
		}
	}
	// No way out of the function goes past use.
	return !slices.ContainsFunc(v.fn.Blocks, func(b *ssa.BasicBlock) bool {
		last := b.Instrs[len(b.Instrs)-1]
		return len(b.Succs) == 0 && (last == entry || engine.Reaches(entry, last, func(instr ssa.Instruction) bool { return instr == use }, v.excludes))
	})
}

// returnsAlways reports whether call runs a function of the standard library that returns.
func returnsAlways(call *ssa.Call) bool {
	return !call.Call.IsInvoke() && isStandard(engine.CalleeOf(&call.Call)) && !mayStop(&call.Call)
}

// confirmPanic settles the finding f about a function that surely panics in walk, if no function around walk stops the panic.
func confirmPanic(c *inspect.Checker, f *claim.Finding, walk *ssa.Call) {
	var open []string
	for fn := walk.Parent(); fn != nil; fn = fn.Parent() {
		stops, known := stopsPanic(c, fn)
		if stops {
			return
		}
		if !known || !runsDirectly(fn) {
			open = []string{"No deferred function stops the panic."}
		}
	}
	c.ConfirmAt(f, walk, open...)
}

// stopsPanic reports whether a deferred function of fn calls recover. known is false if the code of a deferred function is not known.
func stopsPanic(c *inspect.Checker, fn *ssa.Function) (stops, known bool) {
	known = true
	stops = engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		deferred, ok := instr.(*ssa.Defer)
		if !ok || isStandard(engine.CalleeOf(&deferred.Call)) {
			return false
		}
		if source := sourceOf(deferred.Call.Value); source != nil && isStandard(engine.CalleeOf(&source.Call)) {
			return false // for example, the function that context.WithCancel gives
		}
		callees := c.Prog.Callees(deferred)
		known = known && len(callees) > 0 && c.Prog.KnowsCallees(deferred) &&
			!slices.ContainsFunc(callees, func(fn *ssa.Function) bool { return len(fn.Blocks) == 0 }) // the code of a different package
		return slices.ContainsFunc(callees, func(fn *ssa.Function) bool {
			return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
				call, ok := instr.(ssa.CallInstruction)
				return ok && inspect.IsBuiltin(call.Common(), "recover")
			})
		})
	})
	return stops, known
}

// runsDirectly reports whether fn is a declared function, or a function literal that its parent does not give to other code. Such
// code can stop the panics of the literal.
func runsDirectly(fn *ssa.Function) bool {
	if fn.Parent() == nil {
		return true
	}
	return !engine.AnyInstr(fn.Parent(), func(instr ssa.Instruction) bool {
		if literal, ok := instr.(*ssa.MakeClosure); ok && engine.FuncValue(literal) == fn {
			return slices.ContainsFunc(*literal.Referrers(), func(ref ssa.Instruction) bool { return !isCallOf(ref, literal) })
		}
		return slices.ContainsFunc(instr.Operands(nil), func(op *ssa.Value) bool { return *op == fn }) && !isCallOf(instr, fn)
	})
}

// isCallOf reports whether the only use that instr makes of the function v is to call it.
func isCallOf(instr ssa.Instruction, v ssa.Value) bool {
	if _, ok := instr.(*ssa.DebugRef); ok {
		return true
	}
	call, ok := instr.(ssa.CallInstruction)
	return ok && call.Common().Value == v && !slices.Contains(call.Common().Args, v)
}

// isStandard reports whether callee is a function of the standard library.
func isStandard(callee *types.Func) bool {
	return callee != nil && callee.Pkg() != nil && engine.IsStdlibPkg(callee.Pkg().Path())
}

// existsAlready reports whether the top directory of a walk is there: it is the current directory or a new one, or
// the code examines it before the walk.
func existsAlready(c *inspect.Checker, walk *ssa.Call, dir ssa.Value) bool {
	from := engine.Origin(dir)
	switch x := from.(type) {
	case *ssa.Const:
		return true
	case *ssa.Extract:
		if made, ok := x.Tuple.(*ssa.Call); ok && slices.Contains([]string{"os.Getwd", "os.MkdirTemp", "io/ioutil.TempDir"}, inspect.CalleeName(made)) {
			return true
		}
	}
	return engine.AnyInstr(walk.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && call != walk && slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool { return inspect.SameOrigin(engine.Origin(arg), from) }) &&
			givesVerdict(&call.Call) && engine.MayPrecede(call, walk, nil)
	})
}

func reportWalkError(c *inspect.Checker, visit *ssa.Function, walk *ssa.Call, name string, use token.Pos) *claim.Finding {
	return c.Emit(visit, report.RuleUncheckedWalkError, use, engine.Frame(visit).RelString(c.Pass.Pkg),
		"the function for "+name+" does not examine its error first",
		name+" gives an error and no file information if it cannot examine the file, for example if the top directory does not exist, and this code then panics; return the error before you use the file information",
		[]report.Evidence{
			{Pos: walk.Pos(), Label: name + " calls the function here"},
			{Pos: use, Label: "the code uses the file information here", Kind: report.StepConflict},
		})
}
