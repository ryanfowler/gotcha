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

// statusOfBind is the status code that the Bind methods of gin send if they fail.
const statusOfBind = 400

// bindMethods are the methods of the context of gin that read the request, and send a reply if they fail. ShouldBind and
// the similar methods do not send a reply.
var bindMethods = []string{"Bind", "BindJSON", "BindXML", "BindQuery", "BindYAML", "BindTOML", "BindPlain", "BindHeader", "BindUri", "MustBindWith"}

// CheckRepliesAfterBind reports a reply with a status code that the client does not get, because a Bind method of gin
// already sent the status 400:
//
//	if err := c.BindJSON(&user); err != nil {
//		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
//		return
//	}
func CheckRepliesAfterBind(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		reported := map[*ssa.Call]bool{}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || inspect.UnreachableBlock(b) {
					continue
				}
				r, ok := replyOf(c, &call.Call)
				if !ok || !inspect.IsGinContext(r.To.Type()) {
					continue
				}
				status, ok := inspect.IntConstVal(r.Status)
				if !ok || status == statusOfBind {
					continue
				}
				if bind := failedBind(call, r.To); bind != nil && !reported[bind] {
					reported[bind] = true
					reportReplyAfterBind(c, fn, bind, call, status)
				}
			}
		}
	}
}

// failedBind returns the last call of a Bind method on context that failed each time at runs, or nil.
func failedBind(at ssa.Instruction, context ssa.Value) (bind *ssa.Call) {
	engine.Conditions(at, func(branch *ssa.If, holds bool) {
		compare, ok := branch.Cond.(*ssa.BinOp)
		if !ok || bind != nil || holds != (compare.Op == token.NEQ) {
			return
		}
		err, other := compare.X, compare.Y
		if engine.IsNilConst(err) {
			err, other = other, err
		}
		call, ok := engine.Origin(err).(*ssa.Call)
		if !ok || !engine.IsNilConst(other) {
			return
		}
		callee := inspect.CalleeOf(&call.Call)
		if callee != nil && callee.Signature().Recv() != nil && inspect.IsGinContext(callee.Signature().Recv().Type()) &&
			slices.Contains(bindMethods, callee.Name()) && inspect.SameOrigin(engine.Origin(call.Call.Args[0]), context) {
			bind = call
		}
	})
	return bind
}

func reportReplyAfterBind(c *inspect.Checker, fn *ssa.Function, bind, reply *ssa.Call, status int64) {
	name := inspect.CalleeOf(&bind.Call).Name()
	should := "Should" + strings.TrimPrefix(name, "Must")
	c.Emit(fn, report.RuleReplyAfterBind, reply.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		fmt.Sprintf("the client gets the status %d and not %d", statusOfBind, status),
		fmt.Sprintf("%s already sent the status %d when it failed, so the client does not get the status %d; use %s, which sends nothing", name, statusOfBind, status, should),
		[]report.Evidence{
			{Pos: bind.Pos(), Label: "this call sends the status 400 if it fails"},
			{Pos: reply.Pos(), Label: "the status of this reply has no effect", Kind: report.StepConflict},
		})
}
