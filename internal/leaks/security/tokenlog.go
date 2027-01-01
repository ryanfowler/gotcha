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
	// formatsText matches the functions of fmt that return a formatted text.
	formatsText = engine.NewFuncSet(map[string]string{"fmt": "Sprint Sprintf Sprintln"})
	// writesFormatted matches the functions of fmt that write to a writer.
	writesFormatted = engine.NewFuncSet(map[string]string{"fmt": "Fprint Fprintf Fprintln"})
)

// CheckTokenLogs reports the new login tokens that a server writes to its log:
//
//	text, err := token.SignedString(key)
//	fmt.Println(text)
//	return text, err
//
// A command that makes a token for its user prints the token, but does not give it to other code. The rule is silent for it.
func CheckTokenLogs(c *inspect.Checker) {
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, name string) {
		if engine.Frame(fn).Name() == "main" || isForTests(c, fn, call.Pos()) {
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
	}, writesValues)
}

// hasFailed reports whether at runs only if sign gives an error. The text is then empty.
func hasFailed(sign *ssa.Call, at ssa.Instruction) bool {
	failed := false
	engine.Conditions(at, func(branch *ssa.If, holds bool) {
		fact, ok := inspect.FactOf(branch.Cond, holds)
		failed = failed || ok && fact.IsNilCheck() && !fact.Holds && inspect.IsErrorOf(fact.X, sign)
	})
	return failed
}

// isUsedByServer reports whether code other than a log gets the token that sign makes, for example the caller or a client.
func isUsedByServer(sign *ssa.Call) bool {
	return slices.ContainsFunc(inspect.ResultsOf(sign, 0), isGivenAway)
}

// isGivenAway reports whether code other than a log gets text, or a longer text that contains it.
func isGivenAway(text ssa.Value) bool { return isGivenAwaySeen(text, make(map[ssa.Value]bool)) }

// isGivenAwaySeen is isGivenAway. seen has the texts that the search already followed.
func isGivenAwaySeen(text ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[text] {
		return false
	}
	seen[text] = true
	return slices.ContainsFunc(*text.Referrers(), func(use ssa.Instruction) bool {
		switch x := use.(type) {
		case *ssa.DebugRef:
			return false
		case *ssa.BinOp:
			return x.Op == token.ADD && isGivenAwaySeen(x, seen)
		case *ssa.MakeInterface:
			return isGivenAwaySeen(x, seen)
		case *ssa.Convert:
			return isGivenAwaySeen(x, seen)
		}
		call := inspect.VariadicCall(use)
		if direct, ok := use.(*ssa.Call); ok {
			call = direct
		}
		if call != nil {
			callee := engine.CalleeOf(&call.Call)
			switch {
			case formatsText.HasFunc(callee):
				return isGivenAwaySeen(call, seen)
			case writesFormatted.HasFunc(callee) && len(call.Call.Args) > 0 && isReplyWriter(call.Call.Args[0]):
				return true
			case inspect.IsBuiltin(&call.Call, "len") || writesValues.HasFunc(callee) || printsValues.HasFunc(callee) || writesFile.HasFunc(callee):
				return false
			}
		}
		return true
	})
}
