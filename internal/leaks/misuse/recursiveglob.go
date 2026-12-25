package misuse

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// findsFiles holds the functions that get a pattern for paths, and the index of the pattern.
var findsFiles = map[string]int{"path/filepath.Glob": 0, "path/filepath.Match": 0, "path.Match": 0, "io/fs.Glob": 1}

// CheckRecursiveGlobs reports the patterns that have two stars to search all folders:
//
//	filepath.Glob("src/**/*.go") // the same as src/*/*.go
func CheckRecursiveGlobs(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		i, ok := findsFiles[name]
		if !ok || !hasDoubleStar(call.Call.Args[i]) {
			return
		}
		c.Emit(fn, report.RuleRecursiveGlob, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"two stars do not search all folders",
			inspect.CalleeOf(&call.Call).Name()+" gives ** the same meaning as *, so the pattern matches only the files in folders of one level; use filepath.WalkDir and examine each path",
			[]report.Evidence{{Pos: call.Pos(), Label: "the pattern has ** as the name of a folder", Kind: report.StepConflict}})
	})
}

// hasDoubleStar reports whether pattern has a constant part with ** as the name of a folder.
func hasDoubleStar(pattern ssa.Value) bool {
	pattern = engine.Origin(pattern)
	if text, ok := inspect.StringConst(pattern); ok {
		return isDoubleStar(text, true, true)
	}
	switch x := pattern.(type) {
	case *ssa.BinOp:
		// The compiler joins two constants. Thus a sum has an unknown part next to each constant one.
		if text, ok := inspect.StringConst(engine.Origin(x.Y)); ok && isDoubleStar(text, false, true) {
			return true
		}
		if text, ok := inspect.StringConst(engine.Origin(x.X)); ok {
			return isDoubleStar(text, true, false)
		}
		return hasDoubleStarInside(x.X)
	case *ssa.Call:
		if callee := inspect.CalleeOf(&x.Call); engine.FuncIs(callee, "path/filepath.Join", "path.Join") {
			return slices.ContainsFunc(inspect.ArgsOf(&x.Call), hasDoubleStar)
		}
	}
	return false
}

// hasDoubleStarInside is like hasDoubleStar for the start of a sum, whose last folder can continue in the next part.
func hasDoubleStarInside(start ssa.Value) bool {
	x, ok := engine.Origin(start).(*ssa.BinOp)
	if !ok {
		return false
	}
	if text, ok := inspect.StringConst(engine.Origin(x.Y)); ok && isDoubleStar(text, false, false) {
		return true
	}
	if text, ok := inspect.StringConst(engine.Origin(x.X)); ok {
		return isDoubleStar(text, true, false)
	}
	return hasDoubleStarInside(x.X)
}

// isDoubleStar reports whether text has ** as the complete name of a folder. first and last tell whether the text has the
// start and the end of the pattern.
func isDoubleStar(text string, first, last bool) bool {
	folders := strings.Split(text, "/")
	for i, folder := range folders {
		if folder == "**" && (i > 0 || first) && (i < len(folders)-1 || last) {
			return true
		}
	}
	return false
}
