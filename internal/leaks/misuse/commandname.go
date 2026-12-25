package misuse

import (
	"go/constant"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// isCommandName reports whether text is the name of a program that has no directory. The name of a program for a
// desktop can contain a space, but it starts with a capital letter.
func isCommandName(text string) bool {
	return inspect.MadeOf(text, inspect.LowerLetters+inspect.Digits+"_.+-")
}

// CheckCommandNames reports the names of programs that contain the arguments:
//
//	exec.Command("git status") // there is no program with the name "git status"
func CheckCommandNames(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				callee := inspect.CalleeOf(&call.Call)
				if callee == nil {
					continue
				}
				arg := 0
				switch callee.FullName() {
				case "os/exec.Command":
				case "os/exec.CommandContext":
					arg = 1
				default:
					continue
				}
				name, ok := call.Call.Args[arg].(*ssa.Const)
				if !ok || name.Value == nil || name.Value.Kind() != constant.String {
					continue
				}
				if text := constant.StringVal(name.Value); hasArguments(text) {
					reportCommandName(c, fn, call, text)
				}
			}
		}
	}
}

// hasArguments reports whether the name of a program contains arguments. The name of a directory can contain a
// space.
func hasArguments(name string) bool {
	program, rest, ok := strings.Cut(name, " ")
	return ok && (isCommandName(program) || hasFlag(rest))
}

// hasFlag reports whether text contains a CLI flag token such as "-v" or "--config=/etc/app.conf" (not " - " or a
// directory name containing a hyphen before a path separator).
func hasFlag(text string) bool {
	for tok := range strings.FieldsSeq(text) {
		beforeEq, _, _ := strings.Cut(tok, "=")
		if len(tok) >= 2 && tok[0] == '-' && !strings.ContainsAny(beforeEq, `/\`) &&
			(tok[1] == '-' || strings.ContainsRune(inspect.WordBytes, rune(tok[1]))) {
			return true
		}
	}
	return false
}

func reportCommandName(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, name string) {
	c.Emit(fn, report.RuleCommandWithArguments, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the name of a program contains its arguments",
		"no program has the name "+strconv.Quote(name)+", because exec.Command does not use a shell and does not divide the text, so the command always fails; give each argument separately",
		[]report.Evidence{{Pos: call.Pos(), Label: "the code makes the command here", Kind: report.StepConflict}})
}
