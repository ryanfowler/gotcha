package errcheck

import (
	"fmt"
	"go/token"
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

// A function that finds a failure must not return the variable of an earlier error. That
// error is nil, and the caller sees a success:
//
//	resp, err := http.Get(url)
//	if err != nil {
//		return nil, err
//	}
//	if resp.StatusCode != http.StatusOK {
//		return nil, err // err is always nil here
//	}
//
// The same is true if one condition examines both, as in
// "if err != nil || resp.StatusCode != http.StatusOK".
//
// Functions such as errors.Wrap of github.com/pkg/errors also give nil for a nil error.
//
// Some functions return nil on purpose, for example if there is no data. The rule thus needs a
// sign of a failure; see failureSign.

// CheckNilErrors reports the returns of an error that is always nil, after a failure.
func CheckNilErrors(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		results := fn.Signature.Results()
		if c.Skip(fn.Pos()) || results.Len() == 0 || !inspect.IsError(results.At(results.Len()-1).Type()) {
			continue
		}
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) || len(b.Instrs) == 0 {
				continue
			}
			ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			if !ok || !returnsOnlyZeros(ret) || engine.ChangesAfterReturn(ret, len(ret.Results)-1) {
				continue
			}
			err := engine.ReturnedValue(ret, len(ret.Results)-1)
			if _, literal := err.(*ssa.Const); literal {
				continue
			}
			err, wrap := unwrapped(err)
			if first := inspect.NilSince(err, b); first != nil && !afterTokenCheck(err, b) {
				if pos, sign := failureSign(ret, err, wrap, first); sign != "" {
					f := reportNilError(c, fn, ret, first, pos, sign)
					// The text shows that the author wants to report a failure. Without it, nil can be the answer for "no data". The text is
					// not sufficient alone: the code can also add it to each result, and a nil error is then a success.
					if f != nil && describesFailure(ret, wrap) && pos != wrap.Pos() {
						confirmReturn(c, f, first, ret)
					}
				}
			} else if from, first := nilFrom(err, b); from != nil && isFailureBranch(from, blockStart(b), returnsFlag(fn)) {
				reportNilBranch(c, fn, ret, first, from)
			}
		}
	}
}

// wrapsError matches the functions that add a text or a stack to an error, and give nil for a
// nil error. A package that is not in this list can give an error also for nil.
var wrapsError = engine.NewFuncSet(map[string]string{
	"github.com/pkg/errors github.com/cockroachdb/errors github.com/pingcap/errors github.com/juju/errors " +
		"github.com/friendsofgo/errors emperror.dev/errors cosmossdk.io/errors": "Wrap Wrapf WithMessage WithMessagef WithStack Annotate Annotatef Trace",
})

// unwrapped returns the error to which calls of functions such as errors.Wrap add a text, and
// the last of these calls. It returns err and nil if err does not come from such a call.
func unwrapped(err ssa.Value) (from ssa.Value, wrap *ssa.Call) {
	for {
		call, ok := err.(*ssa.Call)
		if !ok {
			return err, wrap
		}
		callee := engine.CalleeOf(&call.Call)
		if !wrapsError.HasFunc(callee) {
			return err, wrap
		}
		if wrap == nil {
			wrap = call
		}
		err = call.Call.Args[0]
	}
}

// describesFailure reports whether wrap adds a text to the error of ret, and ret is not the last
// return statement of its function. The last one often adds a text to each error, also to nil.
func describesFailure(ret *ssa.Return, wrap *ssa.Call) bool {
	return wrap != nil && len(wrap.Call.Args) > 1 && slices.ContainsFunc(ret.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		if len(b.Instrs) == 0 {
			return false
		}
		other, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		return ok && other.Pos() > ret.Pos()
	})
}

// returnsOnlyZeros reports whether all the results before the error have their zero value.
func returnsOnlyZeros(ret *ssa.Return) bool {
	for i := range len(ret.Results) - 1 {
		if !isZeroValue(engine.ReturnedValue(ret, i)) {
			return false
		}
	}
	return true
}

// isZeroValue reports whether v is a constant with the zero value of its type, or an empty
// composite literal.
func isZeroValue(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Const:
		return x.Value == nil || slices.Contains([]string{`""`, "0", "false"}, x.Value.ExactString())
	case *ssa.UnOp:
		literal, ok := x.X.(*ssa.Alloc)
		return ok && x.Op == token.MUL && !slices.ContainsFunc(*literal.Referrers(), func(ref ssa.Instruction) bool { return !engine.OnlyLoads(ref) })
	}
	return false
}

// failureSign looks for a sign that ret runs because of a failure, and returns its position and
// a text for it. err is the error that is nil, wrap is the call that adds a text to it, or nil,
// and first is the check that shows that err is nil. failureSign returns "" if there is no sign,
// if the function returns directly because of first, or if ret never runs because it needs an
// error that is not nil; see CheckStaleErrors.
//
// A result false can tell the caller about the failure. Only a different error is then a sign.
func failureSign(ret *ssa.Return, err ssa.Value, wrap *ssa.Call, first *ssa.If) (token.Pos, string) {
	b := ret.Block()
	hasFlag := returnsFlag(b.Parent())
	var logged ssa.CallInstruction
	for ; ; b = b.Preds[0] {
		for _, instr := range b.Instrs {
			if call, ok := instr.(*ssa.Call); ok && logged == nil && logsFailure(&call.Call) {
				logged = call
			}
		}
		if len(b.Preds) == 1 && len(b.Preds[0].Succs) == 1 {
			continue
		}
		break
	}
	failure := token.NoPos
	for _, from := range b.Preds {
		branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
		if !ok || branch == first {
			return token.NoPos, ""
		}
		f, _ := inspect.FactAfter(from, b)
		if f.IsNilCheck() && inspect.SameError(f.X, err) {
			return token.NoPos, ""
		}
		if f.IsOtherError() || !hasFlag && f.IsFailure() {
			failure = conditionPos(from)
		}
	}
	if failure.IsValid() {
		return failure, "the function finds a failure here"
	}
	if hasFlag {
		return token.NoPos, ""
	}
	if len(b.Preds) == 0 {
		return token.NoPos, ""
	}
	if logged != nil {
		return logged.Pos(), "the function logs a failure here"
	}
	if describesFailure(ret, wrap) {
		return wrap.Pos(), "this text describes a failure, but the call gives nil for a nil error"
	}
	return token.NoPos, ""
}

// returnsFlag reports whether a result of fn is a bool.
func returnsFlag(fn *ssa.Function) bool {
	results := fn.Signature.Results()
	for i := range results.Len() {
		if inspect.IsBasic(results.At(i).Type(), types.IsBoolean) {
			return true
		}
	}
	return false
}

// blockStart returns the first block of the statements that always run before b, with no
// branch between them.
func blockStart(b *ssa.BasicBlock) *ssa.BasicBlock {
	for len(b.Preds) == 1 && len(b.Preds[0].Succs) == 1 {
		b = b.Preds[0]
	}
	return b
}

// nilFrom looks for a branch that leads to b with a nil error, although a different branch
// leads there with an error:
//
//	if err != nil || resp.StatusCode != http.StatusOK {
//		return nil, err // nil for a wrong status
//	}
//
// It returns the block that ends with this branch, and the check that shows that err is nil. It
// returns nil if there is no such branch.
func nilFrom(err ssa.Value, b *ssa.BasicBlock) (from *ssa.BasicBlock, first *ssa.If) {
	b = blockStart(b)
	failed := false
	for _, pred := range b.Preds {
		f, ok := inspect.FactAfter(pred, b)
		if !ok {
			if inspect.NilSince(err, pred) != nil {
				return nil, nil // the code also returns the nil error after a step that succeeds
			}
			continue
		}
		if f.IsNilCheck() && !f.Holds && inspect.SameError(f.X, err) {
			failed = true
		} else if check := inspect.NilSince(err, pred); check != nil && from == nil {
			from, first = pred, check
		}
	}
	if !failed {
		return nil, nil
	}
	return from, first
}

// isFailureBranch reports whether the step from one block to the next shows a failure. hasFlag
// tells that the function can report the failure with a bool.
func isFailureBranch(from, to *ssa.BasicBlock, hasFlag bool) bool {
	f, ok := inspect.FactAfter(from, to)
	return ok && (f.IsOtherError() || !hasFlag && f.IsFailure())
}

// isErrorLevel reports whether name is that of a function that writes an error to a log, and then returns, such as
// Errorf or LogErrorContext.
func isErrorLevel(name string) bool {
	name, ok := strings.CutPrefix(name, "Log")
	if !ok {
		name = strings.TrimPrefix(name, "S")
	}
	for _, level := range []string{"Error", "Err", "Critical"} {
		if form, ok := strings.CutPrefix(name, level); ok && slices.Contains(logForms, form) {
			return true
		}
	}
	return false
}

// logForms has the ends of the names of functions that write the same level to a log in different forms.
var logForms = []string{"", "f", "ln", "w", "S", "Context", "Ctx", "Depth"}

// logsFailure reports whether a call writes an error to a log. A log package can give an object
// that does the write, as in log.Error().Msg("failed"). A call that makes an error, a string, or
// a field of a log entry, such as fmt.Errorf or zap.Error, does not write.
func logsFailure(call *ssa.CallCommon) bool {
	callee := engine.CalleeOf(call)
	if callee == nil || !isErrorLevel(callee.Name()) {
		return false
	}
	results := call.Signature().Results()
	if results.Len() != 1 {
		return results.Len() == 0
	}
	switch t := results.At(0).Type(); t.Underlying().(type) {
	case *types.Pointer, *types.Interface:
		return !inspect.IsError(t)
	}
	return false
}

func reportNilError(c *inspect.Checker, fn *ssa.Function, ret *ssa.Return, first *ssa.If, failure token.Pos, sign string) *claim.Finding {
	return c.Emit(fn, report.RuleNilError, ret.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the function returns a nil error after a failure",
		fmt.Sprintf("the error of this return statement is always nil, because the code examined it at %s; the caller sees a success after the failure at %s; return an error that describes the failure",
			c.At(first.Cond.Pos()), c.At(failure)),
		[]report.Evidence{
			{Pos: first.Cond.Pos(), Label: "the code continues only if this error is nil"},
			{Pos: failure, Label: sign},
			{Pos: ret.Pos(), Label: "the function returns the nil error", Kind: report.StepConflict},
		})
}

// confirmReturn settles the finding f about the return statement ret after the check first, which shows that the error is nil.
func confirmReturn(c *inspect.Checker, f *claim.Finding, first *ssa.If, ret *ssa.Return) {
	switch open, found := c.Outcomes().WayTo(first, ret, nil, nil); {
	case !found:
	case open != nil:
		f.Confirm(outcome.Doubt(c.Pass.Fset, open))
	default:
		f.Confirm()
	}
}

// reportNilBranch reports a return statement whose error is nil if the code comes from the
// condition at the end of block from.
func reportNilBranch(c *inspect.Checker, fn *ssa.Function, ret *ssa.Return, first *ssa.If, from *ssa.BasicBlock) {
	failure := conditionPos(from)
	c.Emit(fn, report.RuleNilError, ret.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the function returns a nil error after a failure",
		fmt.Sprintf("the error of this return statement is nil if only the condition at %s is true; the caller then sees a success after the failure; return an error that describes this failure",
			c.At(failure)),
		[]report.Evidence{
			{Pos: first.Cond.Pos(), Label: "the code examines the next condition only if this error is nil"},
			{Pos: failure, Label: "the function finds a failure here"},
			{Pos: ret.Pos(), Label: "the function returns the nil error", Kind: report.StepConflict},
		})
}

// conditionPos returns the position of the condition at the end of block b.
func conditionPos(b *ssa.BasicBlock) token.Pos {
	cond := b.Instrs[len(b.Instrs)-1].(*ssa.If).Cond
	if ok, isExtract := cond.(*ssa.Extract); isExtract { // the result ok of a type assertion
		return ok.Tuple.Pos()
	}
	return cond.Pos()
}
