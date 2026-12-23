package leaks

import (
	"fmt"
	"go/constant"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// http.Error does not stop the handler. Without a return statement, the handler continues
// with the request that it refused:
//
//	if !allowed(r) {
//		http.Error(w, "forbidden", http.StatusForbidden)
//	}
//	next.ServeHTTP(w, r)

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
}

// maxReplyDepth is the number of calls that replyOf follows.
const maxReplyDepth = 3

// checkRepliesAfterError reports a handler that sends an error, and then continues and
// sends a second response on each path.
func (c *checker) checkRepliesAfterError() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
				continue
			}
			for i, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				first, ok := replyOf(&call.Call, 0)
				if !ok || !first.complete || !first.isRefusal() {
					continue
				}
				next, always := repliesAfter(b, i+1, first.to, false, 0)
				if !always || len(next) == 0 {
					continue
				}
				// The code can add more text to the error on purpose.
				if again := next[0]; again.status != nil || again.at.Block() != b {
					c.reportSecondReply(fn, call, again)
				}
			}
		}
	}
}

func (c *checker) reportSecondReply(fn *ssa.Function, refusal *ssa.Call, again sentReply) {
	name, next := calleeOf(&refusal.Call).Name(), calleeOf(again.at.Common()).Name()
	c.emit(fn, report.RuleReplyAfterError, refusal.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the handler continues after it sends an error",
		fmt.Sprintf("%s does not stop the handler; it continues, and %s at %s uses the same response again; add a return statement", name, next, c.at(again.at.Pos())),
		[]report.Evidence{
			{Pos: refusal.Pos(), Label: "the handler sends an error or a redirect here"},
			{Pos: again.at.Pos(), Label: "the handler continues, and uses the response again here", Kind: report.StepConflict},
		})
}

// isRefusal reports whether the reply tells the client that the request failed, or that it
// must go to a different address.
func (r reply) isRefusal() bool {
	if r.refuses {
		return true
	}
	k, ok := r.status.(*ssa.Const)
	if !ok || k.Value == nil || k.Value.Kind() != constant.Int {
		return false
	}
	return k.Int64() >= 400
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
// count.
func repliesAfter(b *ssa.BasicBlock, i int, to ssa.Value, complete bool, depth int) (replies []sentReply, always bool) {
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
				if isNoReturnCall(x) {
					return
				}
				after[x] = true
				r, ok := replyOf(&x.Call, depth)
				if !ok || !sameOrigin(r.to, to) {
					continue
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
	f, ok := factAfter(from, to)
	if !ok || !f.isNilCheck() || f.holds || !isError(f.x.Type()) {
		return nil
	}
	x := origin(f.x)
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
func replyOf(call *ssa.CallCommon, depth int) (reply, bool) {
	callee := calleeOf(call)
	if callee == nil || callee.Pkg() == nil {
		return reply{}, false
	}
	if call.IsInvoke() {
		if isEchoContext(call.Value.Type()) {
			return frameworkReply(callee.Name(), call.Value, call.Args)
		}
		switch {
		case callee.Name() == "ServeHTTP" && len(call.Args) == 2 && isWriter(call.Args[0].Type()):
			return reply{to: origin(call.Args[0]), complete: true}, true
		case !isWriter(call.Value.Type()):
			return reply{}, false
		case callee.Name() == "WriteHeader" && !isInformational(call.Args[0]):
			return reply{to: origin(call.Value), status: call.Args[0]}, true
		case callee.Name() == "Write":
			return reply{to: origin(call.Value)}, true
		}
		return reply{}, false
	}
	args := call.Args
	switch callee.FullName() {
	case "net/http.Error":
		return reply{to: origin(args[0]), status: args[2], refuses: true, complete: true}, true
	case "net/http.NotFound":
		return reply{to: origin(args[0]), refuses: true, complete: true}, true
	case "net/http.Redirect":
		return reply{to: origin(args[0]), status: args[3], refuses: true, complete: true}, true
	case "net/http.ServeFile", "net/http.ServeContent", "net/http.ServeFileFS":
		return reply{to: origin(args[0]), complete: true}, true
	case "fmt.Fprint", "fmt.Fprintf", "fmt.Fprintln", "io.WriteString", "io.Copy":
		return bodyTo(args[0])
	case "(*encoding/json.Encoder).Encode":
		if made, ok := origin(args[0]).(*ssa.Call); ok && calleeOf(&made.Call) != nil && calleeOf(&made.Call).FullName() == "encoding/json.NewEncoder" {
			return bodyTo(made.Call.Args[0])
		}
		return reply{}, false
	case "(*html/template.Template).Execute", "(*html/template.Template).ExecuteTemplate",
		"(*text/template.Template).Execute", "(*text/template.Template).ExecuteTemplate":
		return bodyTo(args[1])
	}
	if recv := callee.Signature().Recv(); recv != nil && (isGinContext(recv.Type()) || isEchoContext(recv.Type())) {
		return frameworkReply(callee.Name(), args[0], args[1:])
	}
	return helperReply(call, depth)
}

// bodyTo returns the reply of a call that writes data to w.
func bodyTo(w ssa.Value) (reply, bool) {
	if x, ok := w.(*ssa.ChangeInterface); ok {
		w = x.X
	}
	return reply{to: origin(w)}, isWriter(w.Type())
}

// frameworkReply returns the reply of a method of the context of gin or of echo.
func frameworkReply(method string, context ssa.Value, args []ssa.Value) (reply, bool) {
	switch method {
	case "JSON", "AbortWithStatusJSON", "IndentedJSON", "PureJSON", "AsciiJSON", "SecureJSON", "JSONP", "JSONPretty", "JSONBlob",
		"String", "HTML", "HTMLBlob", "Render", "XML", "YAML", "TOML", "ProtoBuf", "Data", "Blob", "Stream",
		"AbortWithStatus", "AbortWithError", "NoContent", "Redirect":
		if len(args) > 0 && types.Identical(args[0].Type(), types.Typ[types.Int]) {
			return reply{to: origin(context), status: args[0], refuses: method == "Redirect", complete: true}, true
		}
	}
	return reply{}, false
}

// helperReply returns the reply of a function of the program that always sends one.
func helperReply(call *ssa.CallCommon, depth int) (reply, bool) {
	fn := call.StaticCallee()
	if fn == nil || len(fn.Blocks) == 0 || depth == maxReplyDepth || len(fn.Params) != len(call.Args) {
		return reply{}, false
	}
	i := slices.IndexFunc(fn.Params, func(p *ssa.Parameter) bool {
		return isWriter(p.Type()) || isGinContext(p.Type()) || isEchoContext(p.Type())
	})
	if i < 0 {
		return reply{}, false
	}
	complete := true
	sent, always := repliesAfter(fn.Blocks[0], 0, fn.Params[i], true, depth+1)
	if !always {
		complete = false
		sent, always = repliesAfter(fn.Blocks[0], 0, fn.Params[i], false, depth+1)
	}
	if !always || len(sent) == 0 {
		return reply{}, false
	}
	out := reply{to: origin(call.Args[i]), complete: complete, refuses: true}
	for _, r := range sent {
		if param, ok := r.status.(*ssa.Parameter); ok {
			r.status = call.Args[slices.Index(fn.Params, param)]
		}
		out.refuses = out.refuses && r.isRefusal()
		if r.status != nil {
			out.status = r.status
		}
	}
	if len(sent) > 1 {
		// The paths can send different codes, and refuses has the answer for all of them.
		out.status = nil
	}
	return out, true
}

func isWriter(t types.Type) bool { return types.TypeString(t, nil) == "net/http.ResponseWriter" }

func isGinContext(t types.Type) bool {
	return types.TypeString(t, nil) == "*github.com/gin-gonic/gin.Context"
}

func isEchoContext(t types.Type) bool {
	switch types.TypeString(t, nil) {
	case "github.com/labstack/echo/v4.Context", "github.com/labstack/echo.Context", "*github.com/labstack/echo/v5.Context":
		return true
	}
	return false
}

// isInformational reports whether a status code is of the class 1xx. The final code comes
// later.
func isInformational(status ssa.Value) bool {
	k, ok := status.(*ssa.Const)
	return ok && k.Value != nil && k.Int64() < 200
}
