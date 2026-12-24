package leaks

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// findsFiles holds the functions that get a pattern for paths, and the index of the pattern.
var findsFiles = map[string]int{"path/filepath.Glob": 0, "path/filepath.Match": 0, "path.Match": 0, "io/fs.Glob": 1}

// checkRecursiveGlobs reports the patterns that have two stars to search all folders:
//
//	filepath.Glob("src/**/*.go") // the same as src/*/*.go
func (c *checker) checkRecursiveGlobs() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		i, ok := findsFiles[name]
		if !ok || !hasDoubleStar(call.Call.Args[i]) {
			return
		}
		c.emit(fn, report.RuleRecursiveGlob, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
			"two stars do not search all folders",
			calleeOf(&call.Call).Name()+" gives ** the same meaning as *, so the pattern finds only the files in folders of one level; use filepath.WalkDir",
			[]report.Evidence{{Pos: call.Pos(), Label: "the pattern has ** as the name of a folder", Kind: report.StepConflict}})
	})
}

// hasDoubleStar reports whether pattern has a constant part with ** as the name of a folder.
func hasDoubleStar(pattern ssa.Value) bool {
	pattern = engine.Origin(pattern)
	if text, ok := stringConst(pattern); ok {
		return slices.Contains(strings.Split(text, "/"), "**")
	}
	switch x := pattern.(type) {
	case *ssa.BinOp:
		return hasDoubleStar(x.X) || hasDoubleStar(x.Y)
	case *ssa.Call:
		if callee := calleeOf(&x.Call); callee != nil && (callee.FullName() == "path/filepath.Join" || callee.FullName() == "path.Join") {
			return slices.ContainsFunc(argsOf(&x.Call), hasDoubleStar)
		}
	}
	return false
}
