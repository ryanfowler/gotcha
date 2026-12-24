package leaks

import (
	"go/constant"
	"regexp"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// constantSecond are the functions whose second argument is usually a constant, with the names of the first and the
// second argument.
var constantSecond = map[string][2]string{
	"strings.Split":       {"text", "separator"},
	"strings.SplitN":      {"text", "separator"},
	"strings.SplitAfter":  {"text", "separator"},
	"strings.TrimPrefix":  {"text", "prefix"},
	"strings.TrimSuffix":  {"text", "suffix"},
	"strings.CutPrefix":   {"text", "prefix"},
	"strings.CutSuffix":   {"text", "suffix"},
	"regexp.MatchString":  {"pattern", "text"},
	"time.Parse":          {"layout", "text"},
	"path/filepath.Match": {"pattern", "name"},
	"path.Match":          {"pattern", "name"},
}

// checkSwappedArguments reports a call whose two text arguments have the wrong order:
//
//	parts := strings.Split(",", list) // must be strings.Split(list, ",")
func (c *checker) checkSwappedArguments() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || unreachableBlock(b) {
					continue
				}
				callee := calleeOf(&call.Call)
				if callee == nil || len(call.Call.Args) < 2 {
					continue
				}
				names, ok := constantSecond[callee.FullName()]
				if !ok || !isSwapped(callee.FullName(), call.Call.Args[0], call.Call.Args[1]) {
					continue
				}
				c.emit(fn, report.RuleSwappedArguments, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
					"the arguments of "+callee.Name()+" have the wrong order",
					callee.FullName()+" expects first the "+names[0]+" and then the "+names[1]+
						", but this call gives them in the opposite order; exchange the two arguments",
					[]report.Evidence{{Pos: call.Pos(), Label: "the first argument is the " + names[1] + ", and the second one is the " + names[0], Kind: report.StepConflict}})
			}
		}
	}
}

// layoutText matches a layout of the package time, and patternText matches a regular expression or a file pattern that
// is not also a plain text.
var (
	layoutText  = regexp.MustCompile(`2006|15:04`)
	patternText = regexp.MustCompile(`^\^|\$$|\.\*|\[[^\]]+\]|\\[dws]`)
	globText    = regexp.MustCompile(`^\*|\*$|\*\.`)
)

// isSwapped reports whether the constant argument is on the wrong side: the text is constant, and the separator or the
// pattern is not.
func isSwapped(name string, first, second ssa.Value) bool {
	a, firstConst := textConst(first)
	b, secondConst := textConst(second)
	switch name {
	case "regexp.MatchString":
		return !firstConst && secondConst && patternText.MatchString(b)
	case "path.Match", "path/filepath.Match":
		return !firstConst && secondConst && globText.MatchString(b)
	case "time.Parse":
		return !firstConst && secondConst && layoutText.MatchString(b)
	}
	// A long constant can be a text that the code splits.
	return firstConst && !secondConst && a != "" && len(a) <= 3 && strings.Trim(a, " ,;:/|.-_=&\n\t\\") == ""
}

// textConst returns the text of a string constant.
func textConst(v ssa.Value) (string, bool) {
	x, ok := v.(*ssa.Const)
	if !ok || x.Value == nil || x.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(x.Value), true
}
