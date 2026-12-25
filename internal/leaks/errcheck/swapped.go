package errcheck

import (
	"go/constant"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckSwappedErrors reports the calls of errors.Is that look for the error of a call in the chain of a fixed
// error:
//
//	if errors.Is(sql.ErrNoRows, err) { // false if err wraps sql.ErrNoRows
func CheckSwappedErrors(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		// A method Is gets the target as its argument.
		if !inspect.ComparesErrors.Has(name) || inspect.Outermost(fn).Name() == "Is" {
			return
		}
		if fixed := inspect.ErrorGlobal(call.Call.Args[0]); fixed != nil && isErrorOfCall(call.Call.Args[1]) {
			reportSwappedError(c, fn, call, fixed.Name())
		}
	})
}

// isErrorOfCall reports whether v is the error that a call gives, or a variable with the name of such an error.
func isErrorOfCall(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.Call, *ssa.Extract:
		return true
	}
	return inspect.ErrorGlobal(v) == nil && isErrorName(inspect.VariableName(v))
}

// errorName matches the usual names of a variable with an error.
var errorName = inspect.NameWords{MatchCase: true, Is: inspect.Words("e er err error"), Ends: inspect.Words("Err _err")}

// isErrorName reports whether name is that of a variable with an error, such as err, err2 or readErr.
func isErrorName(name string) bool {
	rest, ok := strings.CutPrefix(name, "err")
	return errorName.Matches(name) || ok && rest != "" && inspect.IsWordByte(rest[0]) && !inspect.IsLower(rest[0])
}

func reportSwappedError(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, fixed string) {
	c.Emit(fn, report.RuleSwappedErrorTarget, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the arguments of errors.Is are in the wrong order",
		"the call looks for the error in the chain of "+fixed+", so it is false if the error wraps "+fixed+"; the error must be the first argument, and "+fixed+" the second",
		[]report.Evidence{{Pos: call.Pos(), Label: "the call has the arguments in the wrong order here", Kind: report.StepConflict}})
}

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
	return ok && (isCommandName(program) || strings.HasPrefix(rest, "-") || strings.Contains(rest, " -"))
}

func reportCommandName(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, name string) {
	c.Emit(fn, report.RuleCommandWithArguments, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the name of a program contains its arguments",
		"no program has the name "+strconv.Quote(name)+", because exec.Command does not use a shell and does not divide the text, so the command always fails; give each argument separately",
		[]report.Evidence{{Pos: call.Pos(), Label: "the code makes the command here", Kind: report.StepConflict}})
}
