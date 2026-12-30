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

// http.Error does not stop the handler. Without a return statement, the handler continues
// with the request that it refused:
//
//	if !allowed(r) {
//		http.Error(w, "forbidden", http.StatusForbidden)
//	}
//	next.ServeHTTP(w, r)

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
				if !ok || !first.complete || !first.isRefusal() {
					continue
				}
				next, always := repliesAfter(c, b, i+1, first.to, false)
				if !always {
					continue
				}
				// Code that runs only after the error uses the response on purpose, for example
				// to add more text.
				next = slices.DeleteFunc(next, func(r sentReply) bool { return b.Dominates(r.at.Block()) && !c.Prog.InLoop(b.Instrs[0]) })
				if len(next) > 0 {
					reportSecondReply(c, fn, call, next[0])
				}
			}
		}
	}
}

func reportSecondReply(c *inspect.Checker, fn *ssa.Function, refusal *ssa.Call, again sentReply) {
	name, next := engine.CalleeOf(&refusal.Call).Name(), engine.CalleeOf(again.at.Common()).Name()
	f := c.Emit(fn, report.RuleReplyAfterError, refusal.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the handler continues after it refuses the request",
		fmt.Sprintf("%s does not stop the handler; it continues, and %s at %s uses the same response again; add a return statement", name, next, c.At(again.at.Pos())),
		[]report.Evidence{
			{Pos: refusal.Pos(), Label: "the handler sends an error or a redirect here"},
			{Pos: again.at.Pos(), Label: "the handler continues, and uses the response again here", Kind: report.StepConflict},
		})
	if f == nil || !again.complete {
		return // a call that only adds text can write the same last line after each reply
	}
	if doubt, found := c.Outcomes().DoubtAt(refusal); !found {
		return
	} else if doubt != "" {
		f.Confirm(doubt)
		return
	}
	if assumptions, possible := c.Outcomes().Together(refusal, again.at); possible {
		f.Confirm(assumptions...)
	}
}

// reply is what a call does to the response of a request.
type reply struct {
	// to is the http.ResponseWriter, or the context of gin or of echo.
	to ssa.Value
	// status is the status code that the call sends. It is nil if the call sends only a
	// part of the body.
	status ssa.Value
	// refuses is true if the call sends an error or a redirect, whatever status is.
	refuses bool
	// complete is true if the response needs no more data after the call.
	complete bool
	// certain is true if the call always sends the header. A call of ServeHTTP, for
	// example, can leave the response to its caller.
	certain bool
}

// isRefusal reports whether the reply tells the client that the request failed, or that it
// must go to a different address.
func (r reply) isRefusal() bool {
	if r.refuses {
		return true
	}
	code, ok := inspect.IntConst(r.status)
	return ok && code >= 400
}

// sentReply is a reply, and the call that sends it.
type sentReply struct {
	reply
	at ssa.CallInstruction
}

// repliesAfter returns the first reply to the given response on each path that starts at
// the instruction i of b. If complete is true, it returns the reply that completes the
// response, with the status code that the path sent before. always is false if the function
// can return without a reply. A path that returns because a later call failed does not
// count, unless it returns a nil error: the caller then continues, although there is no reply.
func repliesAfter(c *inspect.Checker, b *ssa.BasicBlock, i int, to ssa.Value, complete bool) (replies []sentReply, always bool) {
	type state struct {
		b      *ssa.BasicBlock
		status ssa.Value
		failed bool // a later call failed
	}
	seen := make(map[state]bool)
	after := make(map[ssa.Instruction]bool) // the calls on the paths
	always = true
	var visit func(at state, i int)
	visit = func(at state, i int) {
		b, status := at.b, at.status
		for _, instr := range b.Instrs[i:] {
			switch x := instr.(type) {
			case *ssa.Return:
				if !at.failed || returnsNoError(x) {
					always = false
				}
				return
			case *ssa.Call:
				if !at.failed {
					after[x] = true
				}
				r, ok := replyOf(c, &x.Call)
				if !ok || !inspect.SameOrigin(r.to, to) {
					continue
				}
				if at.failed {
					return
				}
				if status != nil {
					r.status, r.refuses = status, false
				}
				if !complete || r.complete || r.status == nil || status != nil {
					replies = append(replies, sentReply{r, x})
					return
				}
				status = r.status
			}
		}
		for _, succ := range b.Succs {
			failed := failedCall(b, succ)
			if next := (state{succ, status, at.failed || failed != nil && after[failed]}); !seen[next] {
				seen[next] = true
				visit(next, 0)
			}
		}
	}
	visit(state{b: b}, i)
	return replies, always
}

// returnsNoError reports whether the last result of ret is an error that is nil.
func returnsNoError(ret *ssa.Return) bool {
	last := len(ret.Results) - 1
	return last >= 0 && inspect.IsError(ret.Results[last].Type()) && engine.IsNilConst(engine.ReturnedValue(ret, last))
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
func replyOf(c *inspect.Checker, call *ssa.CallCommon) (reply, bool) {
	callee := engine.CalleeOf(call)
	if callee == nil || callee.Pkg() == nil {
		return reply{}, false
	}
	if args := call.Args; callee.Name() == "ServeHTTP" && len(args) >= 2 && isWriter(args[len(args)-2].Type()) &&
		engine.TypeIs(args[len(args)-1].Type(), "*net/http.Request") {
		return reply{to: engine.Origin(args[len(args)-2]), complete: true}, true
	}
	if call.IsInvoke() {
		if isEchoContext(call.Value.Type()) {
			return frameworkReply(callee.Name(), call.Value, call.Args)
		}
		switch {
		case !isWriter(call.Value.Type()):
			return reply{}, false
		case callee.Name() == "WriteHeader" && !isInformational(call.Args[0]):
			return reply{to: engine.Origin(call.Value), status: call.Args[0], certain: true}, true
		case callee.Name() == "Write":
			return reply{to: engine.Origin(call.Value), certain: true}, true
		}
		return reply{}, false
	}
	args := call.Args
	switch {
	case engine.FuncIs(callee, "net/http.Error"):
		return reply{to: engine.Origin(args[0]), status: args[2], refuses: true, complete: true, certain: true}, true
	case engine.FuncIs(callee, "net/http.NotFound"):
		return reply{to: engine.Origin(args[0]), refuses: true, complete: true, certain: true}, true
	case engine.FuncIs(callee, "net/http.Redirect"):
		return reply{to: engine.Origin(args[0]), status: args[3], refuses: true, complete: true, certain: true}, true
	case engine.FuncIs(callee, "net/http.ServeFile", "net/http.ServeContent", "net/http.ServeFileFS"):
		return reply{to: engine.Origin(args[0]), complete: true, certain: true}, true
	case engine.FuncIs(callee, "fmt.Fprint", "fmt.Fprintf", "fmt.Fprintln", "io.WriteString"):
		return bodyTo(args[0], true)
	case engine.FuncIs(callee, "io.Copy"):
		return bodyTo(args[0], false) // there can be no data
	case engine.FuncIs(callee, "(*encoding/json.Encoder).Encode"):
		if made, ok := engine.Origin(args[0]).(*ssa.Call); ok && engine.FuncIs(engine.CalleeOf(&made.Call), "encoding/json.NewEncoder") {
			return bodyTo(made.Call.Args[0], true)
		}
		return reply{}, false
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
func bodyTo(w ssa.Value, certain bool) (reply, bool) {
	if x, ok := w.(*ssa.ChangeInterface); ok {
		w = x.X
	}
	return reply{to: engine.Origin(w), certain: certain}, isWriter(w.Type())
}

// frameworkReply returns the reply of a method of the context of gin or of echo.
func frameworkReply(method string, context ssa.Value, args []ssa.Value) (reply, bool) {
	switch method {
	case "JSON", "AbortWithStatusJSON", "IndentedJSON", "PureJSON", "AsciiJSON", "SecureJSON", "JSONP", "JSONPretty", "JSONBlob",
		"String", "HTML", "HTMLBlob", "Render", "XML", "YAML", "TOML", "ProtoBuf", "Data", "Blob", "Stream",
		"AbortWithStatus", "AbortWithError", "NoContent", "Redirect":
		if len(args) > 0 && types.Identical(args[0].Type(), types.Typ[types.Int]) {
			// Redirect of gin sends the header later if the request is not a GET request.
			later := method == "Redirect" && inspect.IsGinContext(context.Type())
			return reply{to: engine.Origin(context), status: args[0], refuses: method == "Redirect", complete: true, certain: !later}, true
		}
	}
	return reply{}, false
}

// helperReplies has the reply of each function that helperReply examined.
type helperReplies map[*ssa.Function]reply

// helperReply returns the reply of a function of the program that always sends one.
func helperReply(c *inspect.Checker, call *ssa.CallCommon) (reply, bool) {
	fn := call.StaticCallee()
	if fn == nil || len(fn.Blocks) == 0 || len(fn.Params) != len(call.Args) {
		return reply{}, false
	}
	replies := inspect.Memo(c, func() helperReplies { return make(helperReplies) })
	r, known := replies[fn]
	if !known {
		replies[fn] = reply{} // for a function that calls itself
		r = findReply(c, fn)
		replies[fn] = r
	}
	if r.to == nil {
		return reply{}, false
	}
	r.to = engine.Origin(call.Args[slices.Index(fn.Params, r.to.(*ssa.Parameter))])
	if param, ok := r.status.(*ssa.Parameter); ok && param.Parent() == fn {
		r.status = call.Args[slices.Index(fn.Params, param)]
	}
	return r, true
}

// findReply returns the reply that each path of fn sends. The response, and the status, can
// be parameters of fn. It returns an empty reply if there is none.
func findReply(c *inspect.Checker, fn *ssa.Function) reply {
	i := slices.IndexFunc(fn.Params, func(p *ssa.Parameter) bool {
		return isWriter(p.Type()) || inspect.IsGinContext(p.Type()) || isEchoContext(p.Type())
	})
	if i < 0 {
		return reply{}
	}
	complete := true
	sent, always := repliesAfter(c, fn.Blocks[0], 0, fn.Params[i], true)
	if !always {
		complete = false
		sent, always = repliesAfter(c, fn.Blocks[0], 0, fn.Params[i], false)
	}
	if !always || len(sent) == 0 {
		return reply{}
	}
	first := sent[0]
	certain := !slices.ContainsFunc(sent, func(r sentReply) bool { return !r.certain })
	if !slices.ContainsFunc(sent, func(r sentReply) bool { return r.status != first.status || r.refuses != first.refuses }) {
		return reply{to: fn.Params[i], status: first.status, refuses: first.refuses, complete: complete, certain: certain}
	}
	// The paths can send different codes.
	refuses := !slices.ContainsFunc(sent, func(r sentReply) bool { return !r.isRefusal() })
	return reply{to: fn.Params[i], refuses: refuses, complete: complete, certain: certain}
}

func isWriter(t types.Type) bool { return engine.TypeIs(t, "net/http.ResponseWriter") }

func isEchoContext(t types.Type) bool {
	return engine.TypeIs(t, "github.com/labstack/echo/v4.Context") || engine.TypeIs(t, "github.com/labstack/echo.Context") ||
		engine.TypeIs(t, "*github.com/labstack/echo/v5.Context")
}

// isInformational reports whether a status code is of the class 1xx. The final code comes
// later.
func isInformational(status ssa.Value) bool {
	code, ok := inspect.IntConst(status)
	return ok && code >= 100 && code < 200
}
