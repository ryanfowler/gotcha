package leaks

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"regexp"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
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
// Some functions return nil on purpose, for example if there is no data. The rule thus needs a
// sign of a failure; see failureSign.

// checkNilErrors reports the returns of an error that is always nil, after a failure.
func (c *checker) checkNilErrors() {
	for _, fn := range c.prog.Funcs {
		results := fn.Signature.Results()
		if c.skip(fn.Pos()) || results.Len() == 0 || !isError(results.At(results.Len()-1).Type()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) || len(b.Instrs) == 0 {
				continue
			}
			ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			if !ok || !returnsOnlyZeros(ret) || changesAfterReturn(ret) {
				continue
			}
			err := engine.ReturnedValue(ret, len(ret.Results)-1)
			if _, literal := err.(*ssa.Const); literal {
				continue
			}
			if first := nilSince(err, b); first != nil {
				if pos, sign := failureSign(b, err, first); sign != "" {
					c.reportNilError(fn, ret, first, pos, sign)
				}
			}
		}
	}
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
		return ok && x.Op == token.MUL && !slices.ContainsFunc(*literal.Referrers(), func(ref ssa.Instruction) bool { return !onlyLoads(ref) })
	}
	return false
}

// changesAfterReturn reports whether a deferred closure can change the error of ret.
func changesAfterReturn(ret *ssa.Return) bool {
	load, ok := ret.Results[len(ret.Results)-1].(*ssa.UnOp)
	if !ok {
		return false
	}
	variable, ok := load.X.(*ssa.Alloc)
	return ok && slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		closure, ok := ref.(*ssa.MakeClosure)
		return ok && !onlyReads(closure, variable)
	})
}

// failureSign looks for a sign that the code of block b runs because of a failure, and returns
// its position and a text for it. first is the check that shows that the error is nil. It
// returns "" if there is no sign, if the function returns directly because of first, or if b
// never runs because it needs an error that is not nil; see checkStaleErrors.
func failureSign(b *ssa.BasicBlock, err ssa.Value, first *ssa.If) (token.Pos, string) {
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
	for _, from := range b.Preds {
		branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
		if !ok || branch == first {
			return token.NoPos, ""
		}
		f, _ := factAfter(from, b)
		if f.isNilCheck() && sameError(f.x, err) {
			return token.NoPos, ""
		}
		if f.isFailure() {
			return branch.Cond.Pos(), "the function finds a failure here"
		}
	}
	if logged != nil && len(b.Preds) > 0 {
		return logged.Pos(), "the function logs a failure here"
	}
	return token.NoPos, ""
}

// isFailure reports whether f shows a failure: an error that is not nil, a type assertion
// that fails, or a status that is not a success. One given status is no sign, because code
// often returns nil for the status 404.
func (f fact) isFailure() bool {
	if f.isNilCheck() {
		return !f.holds && isError(f.x.Type())
	}
	if extract, ok := f.x.(*ssa.Extract); ok && f.y == nil && !f.holds {
		_, assertion := extract.Tuple.(*ssa.TypeAssert)
		return assertion
	}
	test, ok := f.statusTest()
	if !ok {
		return false
	}
	number, ok := f.y.(*ssa.Const)
	if test.right {
		number, ok = f.x.(*ssa.Const)
	}
	if !ok {
		return false
	}
	limit, _ := constant.Int64Val(number.Value)
	if f.op == token.EQL {
		return !f.holds && (limit/100 == 2 || limit == 2 && test.divisor != "")
	}
	// The status is not smaller than the limit: limit <= status, or limit < status.
	return limit >= 200 && limit <= 500 && test.right == f.holds
}

// errorLevel matches the names of functions that write an error to a log.
var errorLevel = regexp.MustCompile(`^(Log|S)?(Error|Err|Fatal|Critical)(f|ln|w|S|Context|Ctx|Depth)?$`)

// logsFailure reports whether a call writes an error to a log. It must not give the error to
// its caller, as fmt.Errorf does.
func logsFailure(call *ssa.CallCommon) bool {
	callee := calleeOf(call)
	if callee == nil || !errorLevel.MatchString(callee.Name()) {
		return false
	}
	results := call.Signature().Results()
	return results.Len() == 0 || results.Len() == 1 && !isError(results.At(0).Type()) && !isBasic(results.At(0).Type(), types.IsString)
}

func (c *checker) reportNilError(fn *ssa.Function, ret *ssa.Return, first *ssa.If, failure token.Pos, sign string) {
	c.emit(fn, report.RuleNilError, ret.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the function returns a nil error after a failure",
		fmt.Sprintf("the error of this return statement is always nil, because the code examined it at %s; the caller sees a success after the failure at %s; return an error that describes the failure",
			c.at(first.Cond.Pos()), c.at(failure)),
		[]report.Evidence{
			{Pos: first.Cond.Pos(), Label: "the code continues only if this error is nil"},
			{Pos: failure, Label: sign},
			{Pos: ret.Pos(), Label: "the function returns the nil error", Kind: report.StepConflict},
		})
}
