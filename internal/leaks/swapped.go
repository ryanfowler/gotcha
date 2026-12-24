package leaks

import (
	"go/constant"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds calls whose arguments are in the wrong place.

// comparesErrors matches the functions that look for an error in the chain of a different error.
var comparesErrors = newFuncSet(map[string]string{
	"errors golang.org/x/xerrors golang.org/x/exp/errors github.com/pkg/errors github.com/cockroachdb/errors " +
		"github.com/pingcap/errors github.com/go-errors/errors github.com/go-faster/errors": "Is",
})

// checkSwappedErrors reports the calls of errors.Is that look for the error of a call in the chain of a fixed
// error:
//
//	if errors.Is(sql.ErrNoRows, err) { // false if err wraps sql.ErrNoRows
func (c *checker) checkSwappedErrors() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		// A method Is gets the target as its argument.
		if !comparesErrors.has(name) || outermost(fn).Name() == "Is" {
			return
		}
		if fixed := errorGlobal(call.Call.Args[0]); fixed != nil && isErrorOfCall(call.Call.Args[1]) {
			c.reportSwappedError(fn, call, fixed.Name())
		}
	})
}

// isErrorOfCall reports whether v is the error that a call gives, or a variable with the name of such an error.
func isErrorOfCall(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.Call, *ssa.Extract:
		return true
	}
	return errorGlobal(v) == nil && isErrorName(variableName(v))
}

// errorName matches the usual names of a variable with an error.
var errorName = nameWords{matchCase: true, is: words("e er err error"), ends: words("Err _err")}

// isErrorName reports whether name is that of a variable with an error, such as err, err2 or readErr.
func isErrorName(name string) bool {
	rest, ok := strings.CutPrefix(name, "err")
	return errorName.matches(name) || ok && rest != "" && isWordByte(rest[0]) && !isLower(rest[0])
}

func (c *checker) reportSwappedError(fn *ssa.Function, call *ssa.Call, fixed string) {
	c.emit(fn, report.RuleSwappedErrorTarget, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the arguments of errors.Is are in the wrong order",
		"the call looks for the error in the chain of "+fixed+", so it is false if the error wraps "+fixed+"; the error must be the first argument, and "+fixed+" the second",
		[]report.Evidence{{Pos: call.Pos(), Label: "the call has the arguments in the wrong order here", Kind: report.StepConflict}})
}

// isCommandName reports whether text is the name of a program that has no directory. The name of a program for a
// desktop can contain a space, but it starts with a capital letter.
func isCommandName(text string) bool {
	return text != "" && strings.Trim(text, "abcdefghijklmnopqrstuvwxyz0123456789_.+-") == ""
}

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
	return ok && (isCommandName(program) || strings.HasPrefix(rest, "-") || strings.Contains(rest, " -"))
}

func (c *checker) reportCommandName(fn *ssa.Function, call *ssa.Call, name string) {
	c.emit(fn, report.RuleCommandWithArguments, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the name of a program contains its arguments",
		"no program has the name "+strconv.Quote(name)+", because exec.Command does not use a shell and does not divide the text, so the command always fails; give each argument separately",
		[]report.Evidence{{Pos: call.Pos(), Label: "the code makes the command here", Kind: report.StepConflict}})
}
