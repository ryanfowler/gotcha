package security

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// tokenFlow follows a signed token to a message.
var tokenFlow = requestFlow{gives: inspect.SignsToken, builds: passwordFlow.builds}

// CheckTokenLogs reports the new login tokens that a server writes to its log:
//
//	text, err := token.SignedString(key)
//	fmt.Println(text)
//	return text, err
//
// A command that makes a token for its user prints the token, but does not give it to other code. The rule is silent for it.
func CheckTokenLogs(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !writesValues.Has(name) || engine.Frame(fn).Name() == "main" || isForTests(c, fn, call.Pos()) {
			return
		}
		args := inspect.ArgsOf(&call.Call)
		for i, arg := range args {
			sign, ok := tokenFlow.source(arg, 0).(*ssa.Call)
			if !ok || printsOnlyType(args, i) || !isUsedByServer(sign) || hasFailed(sign, call) {
				continue
			}
			c.Emit(fn, report.RuleTokenInLog, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"the log contains the login token of a person",
				"the message contains the signed token, so each person who can read the log can use the account; omit the token from the message",
				[]report.Evidence{
					{Pos: sign.Pos(), Label: "the code signs the token here"},
					{Pos: call.Pos(), Label: "the code writes the token to the log here", Kind: report.StepConflict},
				})
			return
		}
	})
}

// hasFailed reports whether at runs only if sign gives an error. The text is then empty.
func hasFailed(sign *ssa.Call, at ssa.Instruction) bool {
	failed := false
	engine.Conditions(at, func(branch *ssa.If, holds bool) {
		compare, ok := branch.Cond.(*ssa.BinOp)
		if !ok || !engine.IsNilConst(compare.Y) {
			return
		}
		err, ok := engine.Origin(compare.X).(*ssa.Extract)
		failed = failed || ok && err.Tuple == ssa.Value(sign) && holds == (compare.Op == token.NEQ)
	})
	return failed
}

// isUsedByServer reports whether code other than a log gets the token that sign makes, for example the caller or a client.
func isUsedByServer(sign *ssa.Call) bool {
	return slices.ContainsFunc(*sign.Referrers(), func(ref ssa.Instruction) bool {
		text, ok := ref.(*ssa.Extract)
		return ok && text.Index == 0 && slices.ContainsFunc(*text.Referrers(), func(use ssa.Instruction) bool {
			switch x := use.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
				return false
			case *ssa.MakeInterface:
				return slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool { return !isWritten(use) })
			}
			return !isWritten(use)
		})
	})
}

// isWritten reports whether instr only gives a value to a function that writes to the output or formats a text.
func isWritten(instr ssa.Instruction) bool {
	if _, ok := instr.(*ssa.DebugRef); ok {
		return true
	}
	call := inspect.VariadicCall(instr)
	if direct, ok := instr.(*ssa.Call); ok {
		call = direct
	}
	return call != nil && (writesValues.HasFunc(inspect.CalleeOf(&call.Call)) || printsValues.HasFunc(inspect.CalleeOf(&call.Call)))
}
