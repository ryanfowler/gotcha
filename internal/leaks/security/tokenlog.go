package security

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// tokenFlow follows a signed token to a message.
	tokenFlow = requestFlow{gives: inspect.SignsToken, builds: passwordFlow.builds}
	// writesFile matches the methods with which a command writes to os.Stdout, or to a file for its user.
	writesFile = engine.NewFuncSet(map[string]string{"(*os.File)": "WriteString Write", "os": "WriteFile"})
)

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
		for _, arg := range writtenValues(call, name) {
			sign, ok := tokenFlow.source(arg, 0).(*ssa.Call)
			if !ok || !isUsedByServer(sign) || hasFailed(sign, call) {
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
		if !ok {
			return
		}
		value, other := compare.X, compare.Y
		if engine.IsNilConst(value) {
			value, other = other, value
		}
		err, ok := engine.Origin(value).(*ssa.Extract)
		ok = ok && engine.IsNilConst(other)
		failed = failed || ok && err.Tuple == ssa.Value(sign) && holds == (compare.Op == token.NEQ)
	})
	return failed
}

// isUsedByServer reports whether code other than a log gets the token that sign makes, for example the caller or a client.
func isUsedByServer(sign *ssa.Call) bool {
	return slices.ContainsFunc(*sign.Referrers(), func(ref ssa.Instruction) bool {
		text, ok := ref.(*ssa.Extract)
		return ok && text.Index == 0 && isGivenAway(text)
	})
}

// isGivenAway reports whether code other than a log gets text, or a longer text that contains it.
func isGivenAway(text ssa.Value) bool {
	return slices.ContainsFunc(*text.Referrers(), func(use ssa.Instruction) bool {
		switch x := use.(type) {
		case *ssa.DebugRef:
			return false
		case *ssa.BinOp:
			return x.Op == token.ADD && isGivenAway(x)
		case *ssa.MakeInterface:
			return isGivenAway(x)
		case *ssa.Convert:
			return isGivenAway(x)
		}
		return !isWritten(use)
	})
}

// isWritten reports whether instr only writes a value to the output, formats it, or examines its length.
func isWritten(instr ssa.Instruction) bool {
	call := inspect.VariadicCall(instr)
	if direct, ok := instr.(*ssa.Call); ok {
		call = direct
	}
	if call == nil {
		return false
	}
	callee := inspect.CalleeOf(&call.Call)
	return inspect.IsBuiltin(&call.Call, "len") || writesValues.HasFunc(callee) || printsValues.HasFunc(callee) || writesFile.HasFunc(callee)
}
