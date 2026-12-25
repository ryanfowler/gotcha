package httpserver

import (
	"fmt"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckRepliesAfterError reports a handler that sends an error, and then continues and
// sends a second response on each path.
func CheckRepliesAfterError(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for i, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				first, ok := replyOf(c, &call.Call)
				if !ok || !first.Complete || !first.IsRefusal() {
					continue
				}
				next, always := repliesAfter(c, b, i+1, first.To, false)
				if !always {
					continue
				}
				// Code that runs only after the error uses the response on purpose, for example
				// to add more text.
				next = slices.DeleteFunc(next, func(r sentReply) bool { return b.Dominates(r.at.Block()) && !inspect.Repeats(b.Instrs[0]) })
				if len(next) > 0 {
					reportSecondReply(c, fn, call, next[0])
				}
			}
		}
	}
}

func reportSecondReply(c *inspect.Checker, fn *ssa.Function, refusal *ssa.Call, again sentReply) {
	name, next := inspect.CalleeOf(&refusal.Call).Name(), inspect.CalleeOf(again.at.Common()).Name()
	c.Emit(fn, report.RuleReplyAfterError, refusal.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the handler continues after it refuses the request",
		fmt.Sprintf("%s does not stop the handler; it continues, and %s at %s uses the same response again; add a return statement", name, next, c.At(again.at.Pos())),
		[]report.Evidence{
			{Pos: refusal.Pos(), Label: "the handler sends an error or a redirect here"},
			{Pos: again.at.Pos(), Label: "the handler continues, and uses the response again here", Kind: report.StepConflict},
		})
}

// sentReply is a reply, and the call that sends it.
type sentReply struct {
	inspect.Reply
	at ssa.CallInstruction
}

// repliesAfter returns the first reply to the given response on each path that starts at
// the instruction i of b. If complete is true, it returns the reply that completes the
// response, with the status code that the path sent before. always is false if the function
// can return without a reply. A path that returns because a later call failed does not
// count.
func repliesAfter(c *inspect.Checker, b *ssa.BasicBlock, i int, to ssa.Value, complete bool) (replies []sentReply, always bool) {
	type state struct {
		b      *ssa.BasicBlock
		status ssa.Value
	}
	seen := make(map[state]bool)
	after := make(map[ssa.Instruction]bool) // the calls on the paths
	always = true
	var visit func(b *ssa.BasicBlock, i int, status ssa.Value)
	visit = func(b *ssa.BasicBlock, i int, status ssa.Value) {
		for _, instr := range b.Instrs[i:] {
			switch x := instr.(type) {
			case *ssa.Return:
				always = false
				return
			case *ssa.Call:
				if inspect.IsNoReturnCall(x) {
					return
				}
				after[x] = true
				r, ok := replyOf(c, &x.Call)
				if !ok || !inspect.SameOrigin(r.To, to) {
					continue
				}
				if status != nil {
					r.Status, r.Refuses = status, false
				}
				if !complete || r.Complete || r.Status == nil || status != nil {
					replies = append(replies, sentReply{r, x})
					return
				}
				status = r.Status
			}
		}
		for _, succ := range b.Succs {
			if failed := failedCall(b, succ); failed != nil && after[failed] {
				continue
			}
			if next := (state{succ, status}); !seen[next] {
				seen[next] = true
				visit(succ, 0, status)
			}
		}
	}
	visit(b, i, nil)
	return replies, always
}

// failedCall returns the call that failed if the function goes from one block to the next.
func failedCall(from, to *ssa.BasicBlock) ssa.Instruction {
	f, ok := inspect.FactAfter(from, to)
	if !ok || !f.IsNilCheck() || f.Holds || !inspect.IsError(f.X.Type()) {
		return nil
	}
	x := engine.Origin(f.X)
	if result, ok := x.(*ssa.Extract); ok {
		x = result.Tuple
	}
	call, ok := x.(*ssa.Call)
	if !ok {
		return nil
	}
	return call
}

// replyOf returns what a call does to the response of a request.
func replyOf(c *inspect.Checker, call *ssa.CallCommon) (inspect.Reply, bool) {
	callee := inspect.CalleeOf(call)
	if callee == nil || callee.Pkg() == nil {
		return inspect.Reply{}, false
	}
	if args := call.Args; callee.Name() == "ServeHTTP" && len(args) >= 2 && isWriter(args[len(args)-2].Type()) &&
		engine.TypeIs(args[len(args)-1].Type(), "*net/http.Request") {
		return inspect.Reply{To: engine.Origin(args[len(args)-2]), Complete: true}, true
	}
	if call.IsInvoke() {
		if isEchoContext(call.Value.Type()) {
			return frameworkReply(callee.Name(), call.Value, call.Args)
		}
		switch {
		case !isWriter(call.Value.Type()):
			return inspect.Reply{}, false
		case callee.Name() == "WriteHeader" && !isInformational(call.Args[0]):
			return inspect.Reply{To: engine.Origin(call.Value), Status: call.Args[0], Certain: true}, true
		case callee.Name() == "Write":
			return inspect.Reply{To: engine.Origin(call.Value), Certain: true}, true
		}
		return inspect.Reply{}, false
	}
	args := call.Args
	switch {
	case engine.FuncIs(callee, "net/http.Error"):
		return inspect.Reply{To: engine.Origin(args[0]), Status: args[2], Refuses: true, Complete: true, Certain: true}, true
	case engine.FuncIs(callee, "net/http.NotFound"):
		return inspect.Reply{To: engine.Origin(args[0]), Refuses: true, Complete: true, Certain: true}, true
	case engine.FuncIs(callee, "net/http.Redirect"):
		return inspect.Reply{To: engine.Origin(args[0]), Status: args[3], Refuses: true, Complete: true, Certain: true}, true
	case engine.FuncIs(callee, "net/http.ServeFile", "net/http.ServeContent", "net/http.ServeFileFS"):
		return inspect.Reply{To: engine.Origin(args[0]), Complete: true, Certain: true}, true
	case engine.FuncIs(callee, "fmt.Fprint", "fmt.Fprintf", "fmt.Fprintln", "io.WriteString"):
		return bodyTo(args[0], true)
	case engine.FuncIs(callee, "io.Copy"):
		return bodyTo(args[0], false) // there can be no data
	case engine.FuncIs(callee, "(*encoding/json.Encoder).Encode"):
		if made, ok := engine.Origin(args[0]).(*ssa.Call); ok && engine.FuncIs(inspect.CalleeOf(&made.Call), "encoding/json.NewEncoder") {
			return bodyTo(made.Call.Args[0], true)
		}
		return inspect.Reply{}, false
	case engine.FuncIs(callee, "(*html/template.Template).Execute", "(*html/template.Template).ExecuteTemplate",
		"(*text/template.Template).Execute", "(*text/template.Template).ExecuteTemplate"):
		return bodyTo(args[1], false) // the template can be empty
	}
	if recv := callee.Signature().Recv(); recv != nil && (inspect.IsGinContext(recv.Type()) || isEchoContext(recv.Type())) {
		return frameworkReply(callee.Name(), args[0], args[1:])
	}
	return helperReply(c, call)
}

// bodyTo returns the reply of a call that writes data to w. certain is false if it possibly
// writes nothing.
func bodyTo(w ssa.Value, certain bool) (inspect.Reply, bool) {
	if x, ok := w.(*ssa.ChangeInterface); ok {
		w = x.X
	}
	return inspect.Reply{To: engine.Origin(w), Certain: certain}, isWriter(w.Type())
}

// frameworkReply returns the reply of a method of the context of gin or of echo.
func frameworkReply(method string, context ssa.Value, args []ssa.Value) (inspect.Reply, bool) {
	switch method {
	case "JSON", "AbortWithStatusJSON", "IndentedJSON", "PureJSON", "AsciiJSON", "SecureJSON", "JSONP", "JSONPretty", "JSONBlob",
		"String", "HTML", "HTMLBlob", "Render", "XML", "YAML", "TOML", "ProtoBuf", "Data", "Blob", "Stream",
		"AbortWithStatus", "AbortWithError", "NoContent", "Redirect":
		if len(args) > 0 && types.Identical(args[0].Type(), types.Typ[types.Int]) {
			// Redirect of gin sends the header later if the request is not a GET request.
			later := method == "Redirect" && inspect.IsGinContext(context.Type())
			return inspect.Reply{To: engine.Origin(context), Status: args[0], Refuses: method == "Redirect", Complete: true, Certain: !later}, true
		}
	}
	return inspect.Reply{}, false
}

// helperReply returns the reply of a function of the program that always sends one.
func helperReply(c *inspect.Checker, call *ssa.CallCommon) (inspect.Reply, bool) {
	fn := call.StaticCallee()
	if fn == nil || len(fn.Blocks) == 0 || len(fn.Params) != len(call.Args) {
		return inspect.Reply{}, false
	}
	r, known := c.Replies[fn]
	if !known {
		if c.Replies == nil {
			c.Replies = make(map[*ssa.Function]inspect.Reply)
		}
		c.Replies[fn] = inspect.Reply{} // for a function that calls itself
		r = findReply(c, fn)
		c.Replies[fn] = r
	}
	if r.To == nil {
		return inspect.Reply{}, false
	}
	r.To = engine.Origin(call.Args[slices.Index(fn.Params, r.To.(*ssa.Parameter))])
	if param, ok := r.Status.(*ssa.Parameter); ok && param.Parent() == fn {
		r.Status = call.Args[slices.Index(fn.Params, param)]
	}
	return r, true
}

// findReply returns the reply that each path of fn sends. The response, and the status, can
// be parameters of fn. It returns an empty reply if there is none.
func findReply(c *inspect.Checker, fn *ssa.Function) inspect.Reply {
	i := slices.IndexFunc(fn.Params, func(p *ssa.Parameter) bool {
		return isWriter(p.Type()) || inspect.IsGinContext(p.Type()) || isEchoContext(p.Type())
	})
	if i < 0 {
		return inspect.Reply{}
	}
	complete := true
	sent, always := repliesAfter(c, fn.Blocks[0], 0, fn.Params[i], true)
	if !always {
		complete = false
		sent, always = repliesAfter(c, fn.Blocks[0], 0, fn.Params[i], false)
	}
	if !always || len(sent) == 0 {
		return inspect.Reply{}
	}
	first := sent[0]
	certain := !slices.ContainsFunc(sent, func(r sentReply) bool { return !r.Certain })
	if !slices.ContainsFunc(sent, func(r sentReply) bool { return r.Status != first.Status || r.Refuses != first.Refuses }) {
		return inspect.Reply{To: fn.Params[i], Status: first.Status, Refuses: first.Refuses, Complete: complete, Certain: certain}
	}
	// The paths can send different codes.
	refuses := !slices.ContainsFunc(sent, func(r sentReply) bool { return !r.IsRefusal() })
	return inspect.Reply{To: fn.Params[i], Refuses: refuses, Complete: complete, Certain: certain}
}

func isWriter(t types.Type) bool { return engine.TypeIs(t, "net/http.ResponseWriter") }

func isEchoContext(t types.Type) bool {
	return engine.TypeIs(t, "github.com/labstack/echo/v4.Context") || engine.TypeIs(t, "github.com/labstack/echo.Context") ||
		engine.TypeIs(t, "*github.com/labstack/echo/v5.Context")
}

// isInformational reports whether a status code is of the class 1xx. The final code comes
// later.
func isInformational(status ssa.Value) bool {
	code, ok := inspect.IntConstVal(status)
	return ok && code >= 100 && code < 200
}
