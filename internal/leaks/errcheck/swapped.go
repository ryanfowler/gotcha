package errcheck

import (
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
