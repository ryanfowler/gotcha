package errcheck

import (
	"fmt"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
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
	c.Emit(fn, report.RuleStaleError, check.Cond.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the check examines an old error",
		fmt.Sprintf("this error is always nil here, %s; the code ignores the error of %s at %s; assign that error and examine it here", why, name, c.At(call.Pos())),
		append(evidence, report.Evidence{Pos: check.Cond.Pos(), Label: "this check is always false", Kind: report.StepConflict}))
}
