package leaks

import (
	"fmt"
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkMiddlewareAborts reports a middleware of gin that answers a request, but does not stop the next handlers:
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
func (c *checker) checkMiddlewareAborts() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		i := slices.IndexFunc(fn.Params, func(p *ssa.Parameter) bool { return isGinContext(p.Type()) })
		if i < 0 {
			continue
		}
		var stops, nexts []ssa.Instruction
		anyInstr(fn, func(instr ssa.Instruction) bool {
			if call, ok := instr.(ssa.CallInstruction); ok {
				if ginMethod(call.Common()) == "Next" {
					nexts = append(nexts, instr)
				} else if canAbort(call.Common(), 0) {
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
				if !ok || unreachableBlock(b) {
					continue
				}
				r, ok := c.replyOf(&call.Call)
				if !ok || !r.complete || r.to != engine.Origin(fn.Params[i]) || isPreflight(call) {
					continue
				}
				stopped := func(stop ssa.Instruction) bool {
					return stop == instr || canFollow(call, stop) || canFollow(stop, call) && !readsContext(stop.(ssa.CallInstruction).Common())
				}
				if slices.ContainsFunc(stops, stopped) || slices.ContainsFunc(nexts, func(next ssa.Instruction) bool {
					return canFollow(next, call) || !r.isRefusal() && canFollow(call, next)
				}) {
					continue
				}
				c.reportMiddleware(fn, call)
			}
		}
	}
}

// isPreflight reports whether at runs only for a request with the method OPTIONS. Usually no other handler exists for it.
func isPreflight(at ssa.Instruction) (found bool) {
	engine.Conditions(at, func(branch *ssa.If, holds bool) {
		if compare, ok := branch.Cond.(*ssa.BinOp); ok && holds == (compare.Op == token.EQL) {
			x, _ := stringConst(compare.X)
			y, _ := stringConst(compare.Y)
			found = found || x == "OPTIONS" || y == "OPTIONS"
		}
	})
	return found
}

// ginMethod returns the name of the method of the context of gin that call uses, or "".
func ginMethod(call *ssa.CallCommon) string {
	callee := calleeOf(call)
	if callee == nil || callee.Signature().Recv() == nil || !isGinContext(callee.Signature().Recv().Type()) {
		return ""
	}
	return callee.Name()
}

// canAbort reports whether call possibly stops the next handlers. A function whose code is not known can do this if it
// gets the context.
func canAbort(call *ssa.CallCommon, depth int) bool {
	if name := ginMethod(call); name != "" {
		return strings.HasPrefix(name, "Abort") || slices.Contains(bindMethods, name)
	}
	_, isClosure := call.Value.(*ssa.MakeClosure)
	if !isClosure && !slices.ContainsFunc(call.Args, func(arg ssa.Value) bool { return isGinContext(beforeInterface(arg).Type()) }) {
		return false
	}
	fn := call.StaticCallee()
	if fn == nil || len(fn.Blocks) == 0 || depth > 4 {
		return true
	}
	return anyInstr(fn, func(instr ssa.Instruction) bool {
		inner, ok := instr.(ssa.CallInstruction)
		return ok && canAbort(inner.Common(), depth+1) && !readsContext(inner.Common())
	})
}

// readsContext reports whether call probably reads data of the context, and does not stop the next handlers: it gives a
// value, and the code of the function is not known.
//
//	session := sessions.Default(c)
func readsContext(call *ssa.CallCommon) bool {
	callee := calleeOf(call)
	if callee == nil || ginMethod(call) != "" || call.Signature().Results().Len() == 0 {
		return false
	}
	fn := call.StaticCallee()
	return (fn == nil || len(fn.Blocks) == 0) && !strings.Contains(strings.ToLower(callee.Name()), "abort")
}

func (c *checker) reportMiddleware(fn *ssa.Function, reply *ssa.Call) {
	c.emit(fn, report.RuleMiddlewareWithoutAbort, reply.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"a middleware answers the request, but the next handlers still run",
		fmt.Sprintf("%s sends the answer, but does not stop gin, which then calls the next handlers for this request; use AbortWithStatusJSON, or call Abort", calleeOf(&reply.Call).Name()),
		[]report.Evidence{{Pos: reply.Pos(), Label: "the middleware answers the request here, and does not call Abort", Kind: report.StepConflict}})
}
