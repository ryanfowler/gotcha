package httpserver

import (
	"fmt"
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckMiddlewareAborts reports a middleware of gin that answers a request, but does not stop the next handlers:
//
//	func auth(c *gin.Context) {
//		if c.GetHeader("Token") == "" {
//			c.JSON(http.StatusUnauthorized, "no token")
//			return // gin calls the next handler
//		}
//		c.Next()
//	}
//
// A function that calls c.Next is a middleware. Work after c.Next does not need to stop a handler.
func CheckMiddlewareAborts(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		i := slices.IndexFunc(fn.Params, func(p *ssa.Parameter) bool { return inspect.IsGinContext(p.Type()) })
		if i < 0 {
			continue
		}
		var stops, nexts []ssa.Instruction
		inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			// Gin does not wait for a goroutine.
			if call, ok := instr.(ssa.CallInstruction); ok && !inspect.IsGo(instr) {
				if ginMethod(call.Common()) == "Next" {
					nexts = append(nexts, instr)
				} else if !isRecovery(instr) && canAbort(call.Common(), map[*ssa.Function]bool{}) {
					stops = append(stops, instr)
				}
			}
			return false
		})
		if len(nexts) == 0 {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || inspect.UnreachableBlock(b) {
					continue
				}
				r, ok := replyOf(c, &call.Call)
				if !ok || !r.complete || r.to != engine.Origin(fn.Params[i]) || isPreflight(call) {
					continue
				}
				stopped := func(stop ssa.Instruction) bool {
					common := stop.(ssa.CallInstruction).Common()
					if slices.Contains(bindMethods, ginMethod(common)) {
						return stop == ssa.Instruction(failedBind(call, r.to)) // a call that does not fail does not abort
					}
					return stop == instr || inspect.CanFollow(call, stop) || inspect.CanFollow(stop, call) && !readsContext(common)
				}
				if slices.ContainsFunc(stops, stopped) || slices.ContainsFunc(nexts, func(next ssa.Instruction) bool {
					return inspect.CanFollow(next, call) || !r.isRefusal() && inspect.CanFollow(call, next)
				}) {
					continue
				}
				reportMiddleware(c, fn, call)
			}
		}
	}
}

// isPreflight reports whether at runs only for a request with the method OPTIONS. Usually no other handler exists for it.
func isPreflight(at ssa.Instruction) (found bool) {
	engine.Conditions(at, func(branch *ssa.If, holds bool) {
		if compare, ok := branch.Cond.(*ssa.BinOp); ok && holds == (compare.Op == token.EQL) {
			x, _ := inspect.StringConst(compare.X)
			y, _ := inspect.StringConst(compare.Y)
			found = found || x == "OPTIONS" || y == "OPTIONS"
		}
	})
	return found
}

// ginMethod returns the name of the method of the context of gin that call uses, or "".
func ginMethod(call *ssa.CallCommon) string {
	callee := inspect.CalleeOf(call)
	if callee == nil || callee.Signature().Recv() == nil || !inspect.IsGinContext(callee.Signature().Recv().Type()) {
		return ""
	}
	return callee.Name()
}

// canAbort reports whether call possibly stops the next handlers. A function whose code is not known can do this if it
// gets the context. seen has the functions that the search examined before.
func canAbort(call *ssa.CallCommon, seen map[*ssa.Function]bool) bool {
	if name := ginMethod(call); name != "" {
		return strings.HasPrefix(name, "Abort") || slices.Contains(bindMethods, name)
	}
	fn := call.StaticCallee()
	closure, isClosure := engine.Origin(call.Value).(*ssa.MakeClosure)
	if isClosure { // this can also be a method value, such as c.Abort
		fn = closure.Fn.(*ssa.Function)
	} else if !slices.ContainsFunc(call.Args, func(arg ssa.Value) bool { return inspect.IsGinContext(inspect.BeforeInterface(arg).Type()) }) {
		return false
	}
	if fn == nil || len(fn.Blocks) == 0 {
		return true
	}
	if seen[fn] {
		return false
	}
	seen[fn] = true
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		inner, ok := instr.(ssa.CallInstruction)
		return ok && !inspect.IsGo(instr) && canAbort(inner.Common(), seen) && !readsContext(inner.Common())
	})
}

// isRecovery reports whether instr defers a function that calls recover. Its work after a panic does not stop the next
// handlers of a request without a panic.
func isRecovery(instr ssa.Instruction) bool {
	deferred, ok := instr.(*ssa.Defer)
	if !ok || deferred.Call.StaticCallee() == nil {
		return false
	}
	return inspect.AnyInstr(deferred.Call.StaticCallee(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && inspect.IsBuiltin(&call.Call, "recover")
	})
}

// readsContext reports whether call probably reads data of the context, and does not stop the next handlers: it gives a
// value, and the code of the function is not known.
//
//	session := sessions.Default(c)
func readsContext(call *ssa.CallCommon) bool {
	callee := inspect.CalleeOf(call)
	if callee == nil || ginMethod(call) != "" || call.Signature().Results().Len() == 0 {
		return false
	}
	fn := call.StaticCallee()
	return (fn == nil || len(fn.Blocks) == 0) && !strings.Contains(strings.ToLower(callee.Name()), "abort")
}

func reportMiddleware(c *inspect.Checker, fn *ssa.Function, reply *ssa.Call) {
	c.Emit(fn, report.RuleMiddlewareWithoutAbort, reply.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"a middleware answers the request, but the next handlers still run",
		fmt.Sprintf("%s sends the answer, but does not stop gin, which then calls the next handlers for this request; use AbortWithStatusJSON, or call Abort", inspect.CalleeOf(&reply.Call).Name()),
		[]report.Evidence{{Pos: reply.Pos(), Label: "the middleware answers the request here, and does not call Abort", Kind: report.StepConflict}})
}
