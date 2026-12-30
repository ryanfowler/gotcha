package errcheck

import (
	"fmt"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A copy of an error check examines the old error if the call before it does not assign to
// the variable:
//
//	err := rows.Scan(&data)
//	if err != nil {
//		return err
//	}
//	proto.Unmarshal(data, &o)
//	if err != nil { // always false: the code already examined this error
//		return err
//	}
//
// The rule reports only a check that comes directly after a call whose error the code ignores.

// CheckStaleErrors reports the error checks that examine an error that is always nil, instead
// of the error of the call before them.
func CheckStaleErrors(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			failed, first := staleCheck(b)
			if failed == nil {
				checkOtherError(c, fn, b)
				continue
			}
			if call := callBefore(b, first); call != nil && !c.Outcomes().NeverFails(&call.Call) && losesError(call, failed) {
				reportStaleError(c, fn, b.Instrs[len(b.Instrs)-1].(*ssa.If), first, call)
			}
		}
	}
}

// staleCheck examines the error check at the end of block b. If the error is always nil there,
// staleCheck returns the block that runs only for an error, and the first check of this error.
// The first check is nil if the code never assigns the error.
func staleCheck(b *ssa.BasicBlock) (failed *ssa.BasicBlock, first *ssa.If) {
	for _, succ := range b.Succs {
		f, ok := inspect.FactAfter(b, succ)
		if !ok || !f.IsNilCheck() || f.Holds || !inspect.IsError(f.X.Type()) || len(succ.Preds) != 1 {
			continue
		}
		if engine.IsNilConst(f.X) {
			return succ, nil
		}
		if first := inspect.NilSince(f.X, b); first != nil {
			return succ, first
		}
	}
	return nil, nil
}

// checkOtherError reports a check at the end of block b that examines a different error than the one of the call before it, if only the
// code for the different error reads the new one:
//
//	if patchErr := patch(); err != nil { // must examine patchErr
//		err = errors.Join(err, patchErr)
//	}
//
// The code loses the new error if the old one is nil. The opposite check, as in "closeErr := f.Close(); err == nil", keeps the first of
// two errors. It is correct.
func checkOtherError(c *inspect.Checker, fn *ssa.Function, b *ssa.BasicBlock) {
	failed, passed, old := examined(b)
	if failed == nil || isMadeError(old) || c.Outcomes().NeverNil(old, b.Instrs[len(b.Instrs)-1]) {
		return
	}
	var call *ssa.Call
	for _, instr := range slices.Backward(b.Instrs) {
		if x, ok := instr.(*ssa.Call); ok {
			call = x
			break
		}
	}
	if call == nil || call == old || call.Call.Signature().Results().Len() != 1 || !losesError(call, failed) || !onlyPassedOn(call) || c.Outcomes().NeverFails(&call.Call) {
		return
	}
	open, found := c.Outcomes().WayTo(call, passed.Instrs[0], nil, nil)
	if !found {
		return
	}
	name := "the call"
	if callee := engine.CalleeOf(&call.Call); callee != nil {
		name = callee.Name()
	}
	check := b.Instrs[len(b.Instrs)-1].(*ssa.If)
	f := c.Emit(fn, report.RuleStaleError, check.Cond.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the check examines an old error",
		fmt.Sprintf("this check examines an older error, and not the error of %s at %s; if only %s fails, the code loses its error; examine that error here", name, c.At(call.Pos()), name),
		[]report.Evidence{
			{Pos: call.Pos(), Label: "this call gives a new error"},
			{Pos: check.Cond.Pos(), Label: "this check examines a different error, and only its code reads the new one", Kind: report.StepConflict},
		})
	switch {
	case f == nil || !c.Outcomes().CanFail(&call.Call):
	case open != nil:
		f.Confirm(outcome.Doubt(c.Pass.Fset, open))
	default:
		f.Confirm()
	}
}

// examined returns the error that the condition at the end of b compares with nil, and the blocks that run if it is not nil and if it is
// nil. failed is nil if there is no such condition, or if other code can change the variable of the error.
func examined(b *ssa.BasicBlock) (failed, passed *ssa.BasicBlock, err ssa.Value) {
	for i, succ := range b.Succs {
		f, ok := inspect.FactAfter(b, succ)
		if ok && f.IsNilCheck() && !f.Holds && inspect.IsError(f.X.Type()) && len(succ.Preds) == 1 {
			if _, loads := f.X.(*ssa.UnOp); !loads {
				return succ, b.Succs[1-i], f.X
			}
		}
	}
	return nil, nil, nil
}

// onlyPassedOn reports whether code uses the error of call, but never examines it. With "err0 != nil && err1 != nil", the code accepts
// one of the two errors.
func onlyPassedOn(call *ssa.Call) bool {
	used := false
	for _, ref := range *call.Referrers() {
		switch ref := ref.(type) {
		case *ssa.DebugRef:
			continue
		case *ssa.BinOp, *ssa.TypeAssert:
			return false
		case *ssa.Call:
			if engine.FuncIs(engine.CalleeOf(&ref.Call), "errors.Is", "errors.As", "errors.AsType") {
				return false
			}
		}
		used = true
	}
	return used
}

// callBefore returns the last call that always runs before the end of block b, and after the
// check first. It ignores the calls that write to a log or a trace.
func callBefore(b *ssa.BasicBlock, first *ssa.If) *ssa.Call {
	for first == nil || b != first.Block() {
		for _, instr := range slices.Backward(b.Instrs) {
			if call, ok := instr.(*ssa.Call); ok && !inspect.IsLogCall(call) {
				return call
			}
		}
		if len(b.Preds) != 1 {
			return nil
		}
		b = b.Preds[0]
	}
	return nil
}

// losesError reports whether a call gives an error that no code examines. Code that runs only
// after the stale check failed does not count: it never runs.
func losesError(call *ssa.Call, failed *ssa.BasicBlock) bool {
	results := call.Call.Signature().Results()
	if results.Len() == 0 || !inspect.IsError(results.At(results.Len()-1).Type()) || neverFails(&call.Call) {
		return false
	}
	uses := call.Referrers()
	if results.Len() > 1 {
		err := inspect.Acquired(call).Err
		if err == nil {
			return true
		}
		uses = err.Referrers()
	}
	return !slices.ContainsFunc(*uses, func(ref ssa.Instruction) bool {
		_, debug := ref.(*ssa.DebugRef)
		return !debug && !failed.Dominates(ref.Block())
	})
}

// neverFails reports whether a call gives an error that code seldom examines, because it is
// always nil or has no effect.
func neverFails(call *ssa.CallCommon) bool {
	callee := engine.CalleeOf(call)
	if callee == nil || callee.Pkg() == nil {
		return false
	}
	if pkg := callee.Pkg().Path(); pkg == "fmt" || pkg == "crypto/rand" {
		return true
	}
	name, on := inspect.MethodCall(call)
	return name == "Close" || on != nil && (inspect.IsBuffer(on.Type()) || strings.HasPrefix(inspect.TypeName(on.Type()), "hash.") && strings.HasPrefix(name, "Write"))
}

func reportStaleError(c *inspect.Checker, fn *ssa.Function, check, first *ssa.If, call *ssa.Call) {
	name := "the call"
	if callee := engine.CalleeOf(&call.Call); callee != nil {
		name = callee.Name()
	}
	why := "because no code assigns it"
	evidence := []report.Evidence{{Pos: call.Pos(), Label: "the code ignores the error of this call"}}
	if first != nil {
		why = "because the code already examined it at " + c.At(first.Cond.Pos())
		evidence = append([]report.Evidence{{Pos: first.Cond.Pos(), Label: "this check already examines the error"}}, evidence...)
	}
	f := c.Emit(fn, report.RuleStaleError, check.Cond.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the check examines an old error",
		fmt.Sprintf("this error is always nil here, %s; the code ignores the error of %s at %s, and this check cannot see its failure; assign that error and examine it here", why, name, c.At(call.Pos())),
		append(evidence, report.Evidence{Pos: check.Cond.Pos(), Label: "this check is always false", Kind: report.StepConflict}))
	if f == nil || !c.Outcomes().CouldFail(call) {
		return
	}
	// The failure must be in a run that also gets to the check.
	if assumptions, possible := c.Outcomes().Together(call, check); possible {
		f.Confirm(assumptions...)
	}
}
