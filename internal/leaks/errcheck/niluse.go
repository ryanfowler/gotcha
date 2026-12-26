package errcheck

import (
	"go/constant"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// An error that is nil has no text. The code must not use it to describe a failure:
//
//	resp, err := http.Get(url)
//	if err != nil || resp.StatusCode != http.StatusOK {
//		http.Error(w, err.Error(), http.StatusBadGateway) // panics for a wrong status
//		return
//	}
//	if err := save(resp.Body); err2 != nil {
//		log.Printf("save: %v", err) // writes <nil>, and the real error is lost
//	}
//
// The rule reports a use only if the error is nil on each path, or on the path of one
// condition of the if statement that directly contains the use.

// CheckNilUses reports the uses of a nil error in the description of a failure.
func CheckNilUses(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if call, ok := instr.(ssa.CallInstruction); ok {
					checkNilUse(c, fn, call)
				}
			}
		}
	}
}

// checkNilUse reports call if it uses a nil error.
func checkNilUse(c *inspect.Checker, fn *ssa.Function, call ssa.CallInstruction) {
	common := call.Common()
	if common.IsInvoke() && common.Method.Name() == "Error" && inspect.IsError(common.Value.Type()) {
		if first, other := nilAt(common.Value, call.Block(), true); first != nil {
			reportNilUse(c, fn, call, first, other, "this call of Error panics")
		}
		return
	}
	args := inspect.ArgsOf(common)
	for i, arg := range args {
		if !inspect.IsError(arg.Type()) {
			continue
		}
		first, other := nilAt(arg, call.Block(), false)
		if first == nil {
			continue
		}
		if wrapsArg(common, i) {
			reportNilUse(c, fn, call, first, other, "the text of the new error then contains %!w(<nil>), and not the cause")
			return
		}
		if lost := otherError(first, other, call.Block()); lost != nil && describesError(common) &&
			!slices.ContainsFunc(args, func(arg ssa.Value) bool { return describes(arg, lost) }) {
			f := reportNilUse(c, fn, call, first, other, "the message then contains no cause, and the error that is not nil is not in it")
			if callee := engine.CalleeOf(common); inspect.InKnownModule(c.Pass, callee.Pkg()) && !givesLogValue(callee) && !formats(args[:i]) {
				f.Guess(callee.Name())
			}
			return
		}
	}
}

// describes reports whether arg is the error err, or the result of a call that gets err, such as
// err.Error().
func describes(arg, err ssa.Value) bool {
	if inspect.IsError(arg.Type()) && inspect.SameError(arg, err) {
		return true
	}
	if call, ok := arg.(*ssa.Call); ok {
		return slices.ContainsFunc(append([]ssa.Value{call.Call.Value}, call.Call.Args...), func(v ssa.Value) bool {
			return inspect.IsError(v.Type()) && inspect.SameError(v, err)
		})
	}
	return false
}

// nilAt returns the check that shows that err is nil in block b. If err is nil only on the path
// of one condition, other is the block that ends with this condition.
//
// Such a condition must show a failure that can occur with a nil error, such as a wrong status.
// Other conditions are often only a second check for the same failure: strconv.Atoi and a number
// below zero, or a result that is nil only together with an error. If the use panics, one given
// status and an empty result are sufficient too.
func nilAt(err ssa.Value, b *ssa.BasicBlock, panics bool) (first *ssa.If, other *ssa.BasicBlock) {
	if first := inspect.NilSince(err, b); first != nil {
		if afterTokenCheck(err, b) {
			return nil, nil
		}
		return first, nil
	}
	other, first = nilFrom(err, b)
	if other == nil {
		return nil, nil
	}
	if isFailureBranch(other, blockStart(b), false) {
		return first, other
	}
	if f, ok := inspect.FactAfter(other, blockStart(b)); ok && panics && (f.IsOneStatus() || f.IsEmpty()) {
		return first, other
	}
	return nil, nil
}

// afterTokenCheck reports whether the condition directly before block b shows that a JSON web token
// is not valid, and err can be the error of the call that gives the token. The JWT libraries always
// give an error for such a token, so the code after this check never runs with a nil error.
func afterTokenCheck(err ssa.Value, b *ssa.BasicBlock) bool {
	b = blockStart(b)
	if len(b.Preds) != 1 {
		return false
	}
	f, ok := inspect.FactAfter(b.Preds[0], b)
	if !ok || f.Y != nil || f.Holds {
		return false
	}
	load, ok := f.X.(*ssa.UnOp)
	if !ok {
		return false
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	field, ok := engine.FieldVar(addr)
	if !ok || field.Name() != "Valid" || field.Pkg() == nil || !strings.Contains(field.Pkg().Path(), "jwt") {
		return false
	}
	parsed, ok := addr.X.(*ssa.Extract)
	source, known := err.(*ssa.Extract)
	return !ok || !known || parsed.Tuple == source.Tuple
}

// otherError returns the error that is not nil according to the condition directly before
// block b, or nil if this condition does not examine an error.
func otherError(first *ssa.If, other, b *ssa.BasicBlock) ssa.Value {
	b = blockStart(b)
	if other == nil && len(b.Preds) == 1 {
		other = b.Preds[0]
	}
	if other == nil || other == first.Block() {
		return nil
	}
	if f, ok := inspect.FactAfter(other, b); ok && f.IsOtherError() {
		return f.X
	}
	return nil
}

// wrapsArg reports whether call is fmt.Errorf and the verb of its argument i is %w.
func wrapsArg(call *ssa.CallCommon, i int) bool {
	callee := engine.CalleeOf(call)
	if !engine.FuncIs(callee, "fmt.Errorf") {
		return false
	}
	k, ok := call.Args[0].(*ssa.Const)
	if !ok || k.Value == nil || k.Value.Kind() != constant.String {
		return false
	}
	format := constant.StringVal(k.Value)
	if strings.ContainsAny(format, "*[") { // a verb can use a different argument
		return false
	}
	verbs := inspect.FormatVerbs(format)
	return i > 0 && i <= len(verbs) && verbs[i-1].Letter == 'w'
}

// errorField matches the names of functions that add an error to a log entry.
var errorField = inspect.NameWords{MatchCase: true, Is: inspect.Words("Err Error WithErr WithError NamedErr NamedError")}

// formats reports whether the arguments before an error have a format with verbs, so the function makes a text for a person.
func formats(before []ssa.Value) bool {
	return slices.ContainsFunc(before, func(arg ssa.Value) bool {
		text, ok := inspect.StringConst(arg)
		return ok && len(inspect.FormatVerbs(text)) > 0
	})
}

// givesLogValue reports whether the result of fn is a part of a log entry.
func givesLogValue(fn *types.Func) bool {
	results := fn.Signature().Results()
	return results.Len() == 1 && inspect.TypeIs(results.At(0).Type(), "log/slog.Attr")
}

// describesError reports whether call writes its arguments to a log, or makes an error of them.
func describesError(call *ssa.CallCommon) bool {
	callee := engine.CalleeOf(call)
	return callee != nil && (engine.FuncIs(callee, "fmt.Errorf") || inspect.WritesLog(callee.Name()) || errorField.Matches(callee.Name()))
}

func reportNilUse(c *inspect.Checker, fn *ssa.Function, use ssa.CallInstruction, first *ssa.If, other *ssa.BasicBlock, effect string) *claim.Finding {
	pos := use.Pos()
	when := "this error is always nil here, because the code already examined it at " + c.At(first.Cond.Pos())
	evidence := []report.Evidence{{Pos: first.Cond.Pos(), Label: "the code continues only if this error is nil"}}
	if other != nil {
		condition := conditionPos(other)
		when = "this error is nil if only the condition at " + c.At(condition) + " is true"
		evidence[0].Label = "the code examines the next condition only if this error is nil"
		evidence = append(evidence, report.Evidence{Pos: condition, Label: "this condition leads to the use"})
	}
	f := c.Emit(fn, report.RuleNilUse, pos, engine.Frame(fn).RelString(c.Pass.Pkg),
		"the code uses a nil error to describe a failure",
		when+"; "+effect,
		append(evidence, report.Evidence{Pos: pos, Label: "the code uses the nil error", Kind: report.StepConflict}))
	if f == nil {
		return nil
	}
	// The error is nil after the check. The use then loses the cause, or panics, if a run gets to it.
	check := first.Block()
	fact, _ := inspect.FactAfter(check, check.Succs[0])
	failed := check.Succs[0]
	if fact.Holds {
		failed = check.Succs[1]
	}
	open, found := c.Outcomes().WayPast(first, use, nil, func(from, to *ssa.BasicBlock) bool { return from == check && to == failed })
	if !found {
		return f
	}
	if open == nil {
		f.Confirm()
	} else {
		f.Confirm(outcome.Doubt(c.Pass.Fset, open))
	}
	return f
}
