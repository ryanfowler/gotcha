package errcheck

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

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
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		top, ok := walks[name]
		if !ok || top+1 >= len(call.Call.Args) || inspect.UnreachableBlock(call.Block()) || helpsTest(fn) || existsAlready(c, call, call.Call.Args[top]) {
			return
		}
		if visit := inspect.LiteralOf(call.Call.Args[top+1]); visit != nil && len(visit.Params) >= 3 && len(visit.Blocks) > 0 {
			if use := useBeforeCheck(visit); use.IsValid() {
				reportWalkError(c, visit, call, inspect.CalleeOf(&call.Call).Name(), use)
			}
		}
	})
}

// useBeforeCheck returns the position where visit uses its file information, if this code also runs with an error.
// The parameters are the last three: the path, the information, and the error.
func useBeforeCheck(visit *ssa.Function) token.Pos {
	info, failure := visit.Params[len(visit.Params)-2], visit.Params[len(visit.Params)-1]
	entry := visit.Blocks[0].Instrs[0]
	known := slices.Concat(inspect.NilCheckEdges(info, false), inspect.NilCheckEdges(failure, true))
	blocked := func(from, to *ssa.BasicBlock) bool { return slices.Contains(known, inspect.Edge{from, to}) }
	examined := func(instr ssa.Instruction) bool {
		if kind, ok := instr.(*ssa.TypeAssert); ok && holds(kind.X, failure) {
			return true
		}
		return examinesValue(instr, failure) || examinesValue(instr, info)
	}
	if examined(entry) {
		return token.NoPos
	}
	for _, b := range visit.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(ssa.CallInstruction)
			if !ok || !call.Common().IsInvoke() || !holds(call.Common().Value, info) {
				continue
			}
			if instr == entry || engine.Reaches(entry, instr, examined, blocked) {
				return call.Pos()
			}
		}
	}
	return token.NoPos
}

// existsAlready reports whether the top directory of a walk is there: it is the current directory or a new one, or
// the code examines it before the walk.
func existsAlready(c *inspect.Checker, walk *ssa.Call, dir ssa.Value) bool {
	from := engine.Origin(dir)
	switch x := from.(type) {
	case *ssa.Const:
		return true
	case *ssa.Extract:
		if made, ok := x.Tuple.(*ssa.Call); ok && slices.Contains([]string{"os.Getwd", "os.MkdirTemp", "io/ioutil.TempDir"}, inspect.FullNameOf(&made.Call)) {
			return true
		}
	}
	return slices.ContainsFunc(walk.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			return ok && call != walk && slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool { return inspect.SameOrigin(engine.Origin(arg), from) }) &&
				givesVerdict(&call.Call) && engine.MayPrecede(call, walk, nil)
		})
	})
}

func reportWalkError(c *inspect.Checker, visit *ssa.Function, walk *ssa.Call, name string, use token.Pos) {
	c.Emit(visit, report.RuleUncheckedWalkError, use, engine.Frame(visit).RelString(c.Pass.Pkg),
		"the function for "+name+" does not examine its error first",
		name+" gives an error and no file information if it cannot examine the file, for example if the top directory does not exist, and this code then panics; return the error before you use the file information",
		[]report.Evidence{
			{Pos: walk.Pos(), Label: name + " calls the function here"},
			{Pos: use, Label: "the code uses the file information here", Kind: report.StepConflict},
		})
}
