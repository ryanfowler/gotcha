package leaks

import (
	"go/constant"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds calls whose arguments are in the wrong place.

// comparesErrors matches the functions that look for an error in the chain of a different error.
var comparesErrors = regexp.MustCompile(`^(errors|golang\.org/x/(xerrors|exp/errors)|github\.com/(pkg|cockroachdb|pingcap|go-errors|go-faster)/errors)\.Is$`)

// checkSwappedErrors reports the calls of errors.Is that look for the error of a call in the chain of a fixed
// error:
//
//	if errors.Is(sql.ErrNoRows, err) { // false if err wraps sql.ErrNoRows
func (c *checker) checkSwappedErrors() {
	for _, fn := range c.prog.Funcs {
		// A method Is gets the target as its argument.
		if c.skip(fn.Pos()) || outermost(fn).Name() == "Is" {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				callee := calleeOf(&call.Call)
				if callee == nil || !comparesErrors.MatchString(callee.FullName()) {
					continue
				}
				if fixed := errorGlobal(call.Call.Args[0]); fixed != nil && isErrorOfCall(call.Call.Args[1]) {
					c.reportSwappedError(fn, call, fixed.Name())
				}
			}
		}
	}
}

// isErrorOfCall reports whether v is the error that a call gives, or a variable with the name of such an error.
func isErrorOfCall(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.Call, *ssa.Extract:
		return true
	}
	return errorGlobal(v) == nil && errorName.MatchString(variableName(v))
}

var errorName = regexp.MustCompile(`^(e|er|err|error|.*Err|err[A-Z0-9_].*|.*_err)$`)

func (c *checker) reportSwappedError(fn *ssa.Function, call *ssa.Call, fixed string) {
	c.emit(fn, report.RuleSwappedErrorTarget, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the arguments of errors.Is are in the wrong order",
		"the call looks for the error in the chain of "+fixed+", so it is false if the error wraps "+fixed+"; the error must be the first argument, and "+fixed+" the second",
		[]report.Evidence{{Pos: call.Pos(), Label: "the call has the arguments in the wrong order here", Kind: report.StepConflict}})
}

// commandName matches the name of a program that has no directory. The name of a program for a desktop can
// contain a space, but it starts with a capital letter.
var commandName = regexp.MustCompile(`^[a-z0-9_.+-]+$`)

// checkCommandNames reports the names of programs that contain the arguments:
//
//	exec.Command("git status") // there is no program with the name "git status"
func (c *checker) checkCommandNames() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				callee := calleeOf(&call.Call)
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
					c.reportCommandName(fn, call, text)
				}
			}
		}
	}
}

// hasArguments reports whether the name of a program contains arguments. The name of a directory can contain a
// space.
func hasArguments(name string) bool {
	program, rest, ok := strings.Cut(name, " ")
	return ok && (commandName.MatchString(program) || strings.HasPrefix(rest, "-") || strings.Contains(rest, " -"))
}

func (c *checker) reportCommandName(fn *ssa.Function, call *ssa.Call, name string) {
	c.emit(fn, report.RuleCommandWithArguments, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the name of a program contains its arguments",
		"no program has the name "+strconv.Quote(name)+", because exec.Command does not use a shell and does not divide the text, so the command always fails; give each argument separately",
		[]report.Evidence{{Pos: call.Pos(), Label: "the code makes the command here", Kind: report.StepConflict}})
}
