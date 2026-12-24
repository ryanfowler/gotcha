package leaks

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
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
	"github.com/spf13/afero.Walk": 1, "github.com/karrick/godirwalk.Walk": 0,
}

// checkWalkErrors reports the functions for filepath.Walk that use the file information before a check of the error.
func (c *checker) checkWalkErrors() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) || helpsTest(fn) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || unreachableBlock(b) {
					continue
				}
				callee := calleeOf(&call.Call)
				if callee == nil {
					continue
				}
				top, ok := walks[callee.FullName()]
				if !ok || top+1 >= len(call.Call.Args) || c.existsAlready(call, call.Call.Args[top]) {
					continue
				}
				if visit := literalOf(call.Call.Args[top+1]); visit != nil && len(visit.Params) >= 3 && len(visit.Blocks) > 0 {
					if use := useBeforeCheck(visit); use.IsValid() {
						c.reportWalkError(visit, call, callee.Name(), use)
					}
				}
			}
		}
	}
}

// literalOf returns the function that v is, or nil if it is not known.
func literalOf(v ssa.Value) *ssa.Function {
	switch x := engine.Origin(v).(type) {
	case *ssa.ChangeType:
		return literalOf(x.X)
	case *ssa.MakeClosure:
		return x.Fn.(*ssa.Function)
	case *ssa.Function:
		return x
	}
	return nil
}

// useBeforeCheck returns the position where visit uses its file information, if this code also runs with an error.
// The parameters are the last three: the path, the information, and the error.
func useBeforeCheck(visit *ssa.Function) token.Pos {
	info, failure := visit.Params[len(visit.Params)-2], visit.Params[len(visit.Params)-1]
	entry := visit.Blocks[0].Instrs[0]
	known := slices.Concat(nilCheckEdges(info, false), nilCheckEdges(failure, true))
	blocked := func(from, to *ssa.BasicBlock) bool { return slices.Contains(known, edge{from, to}) }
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
func (c *checker) existsAlready(walk *ssa.Call, dir ssa.Value) bool {
	from := engine.Origin(dir)
	switch x := from.(type) {
	case *ssa.Const:
		return true
	case *ssa.Extract:
		if made, ok := x.Tuple.(*ssa.Call); ok && slices.Contains([]string{"os.Getwd", "os.MkdirTemp", "io/ioutil.TempDir"}, fullNameOf(&made.Call)) {
			return true
		}
	}
	return slices.ContainsFunc(walk.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			return ok && call != walk && slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool { return sameOrigin(engine.Origin(arg), from) }) &&
				givesVerdict(&call.Call) && engine.MayPrecede(call, walk, nil)
		})
	})
}

// fullNameOf returns the full name of the function that call calls, or "".
func fullNameOf(call *ssa.CallCommon) string {
	if callee := calleeOf(call); callee != nil {
		return callee.FullName()
	}
	return ""
}

func (c *checker) reportWalkError(visit *ssa.Function, walk *ssa.Call, name string, use token.Pos) {
	c.emit(visit, report.RuleUncheckedWalkError, use, engine.Frame(visit).RelString(c.pass.Pkg),
		"the function for "+name+" does not examine its error first",
		name+" gives an error and no file information if it cannot examine the file, for example if the top directory does not exist, and this code then panics; return the error before you use the file information",
		[]report.Evidence{
			{Pos: walk.Pos(), Label: name + " calls the function here"},
			{Pos: use, Label: "the code uses the file information here", Kind: report.StepConflict},
		})
}
