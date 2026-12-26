package errcheck

import (
	"go/ast"
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckSwappedErrors reports the calls of errors.Is that look for the error of a call in the chain of a fixed
// error:
//
//	if errors.Is(sql.ErrNoRows, err) { // false if err wraps sql.ErrNoRows
func CheckSwappedErrors(c *inspect.Checker) {
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, _ string) {
		// A method Is gets the target as its argument.
		if engine.Frame(fn).Name() == "Is" {
			return
		}
		if fixed := inspect.ErrorGlobal(call.Call.Args[0]); fixed != nil && isErrorOfCall(call.Call.Args[1]) {
			f := reportSwappedError(c, fn, call, fixed.Name())
			if name := inspect.VariableName(call.Call.Args[1]); !isCallResult(call.Call.Args[1]) {
				f.Guess(name)
			}
		}
	}, inspect.ComparesErrors)
}

// isErrorOfCall reports whether v is the error that a call gives, or a variable with the name of such an error.
func isErrorOfCall(v ssa.Value) bool {
	return isCallResult(v) || inspect.ErrorGlobal(v) == nil && isErrorName(inspect.VariableName(v))
}

func isCallResult(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.Call, *ssa.Extract:
		return true
	}
	return false
}

// errorName matches the usual names of a variable with an error.
var errorName = inspect.NameWords{MatchCase: true, Is: inspect.Words("e er err error"), Ends: inspect.Words("Err _err")}

// isErrorName reports whether name is that of a variable with an error, such as err, err2 or readErr.
func isErrorName(name string) bool {
	rest, ok := strings.CutPrefix(name, "err")
	return errorName.Matches(name) || ok && rest != "" && inspect.IsWordByte(rest[0]) && !inspect.IsLower(rest[0])
}

func reportSwappedError(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, fixed string) *claim.Finding {
	return c.EmitWithFixes(fn, report.RuleSwappedErrorTarget, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the arguments of errors.Is are in the wrong order",
		"the call looks for the error in the chain of "+fixed+", so it is false if the error wraps "+fixed+"; the error must be the first argument, and "+fixed+" the second",
		[]report.Evidence{{Pos: call.Pos(), Label: "the call has the arguments in the wrong order here", Kind: report.StepConflict}}, swapFix(c, call))
}

// swapFix exchanges the two arguments of call if they are only variables or fields, so that their order has no effect.
func swapFix(c *inspect.Checker, call *ssa.Call) []analysis.SuggestedFix {
	syntax := c.CallSyntax(call)
	if syntax == nil || len(syntax.Args) != 2 || !isVariable(syntax.Args[0]) || !isVariable(syntax.Args[1]) {
		return nil
	}
	return c.Fix("Exchange the arguments", analysis.TextEdit{
		Pos:     syntax.Lparen,
		End:     syntax.Rparen + 1,
		NewText: []byte("(" + types.ExprString(syntax.Args[1]) + ", " + types.ExprString(syntax.Args[0]) + ")"),
	})
}

// isVariable reports whether e is a name, or names with dots between them.
func isVariable(e ast.Expr) bool {
	for {
		selector, ok := e.(*ast.SelectorExpr)
		if !ok {
			_, ok := e.(*ast.Ident)
			return ok
		}
		e = selector.X
	}
}
