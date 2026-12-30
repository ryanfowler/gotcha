package resource

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// An http.Transport keeps the connection of a request open for the next request. A new transport
// has no limit for this time, so a function that makes a transport for its own requests leaves a
// connection and two goroutines after each call:
//
//	client := &http.Client{Transport: &http.Transport{TLSClientConfig: config}}
//	resp, err := client.Get(url)

// transportLimits are the fields of an http.Transport that limit the idle connections.
var transportLimits = []string{"IdleConnTimeout", "DisableKeepAlives"}

// CheckTransports reports the functions that make a transport, and use it only for the requests
// of a client that does not leave the function, if the program calls them many times.
func CheckTransports(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				made, ok := instr.(*ssa.Alloc)
				if !ok || c.Skip(made.Pos()) || !inspect.TypeIs(made.Type(), "net/http.Transport") {
					continue
				}
				request := requestOf(made)
				if request == nil || closesUnread(request) || closesAfter(request) {
					continue
				}
				reportTransport(c, fn, made, request, repetition(c, made, request))
			}
		}
	}
}

// requestOf returns a request that uses the new transport, if the transport and its client do not
// leave the function, and nothing closes or limits the idle connections. Else it returns nil.
func requestOf(transport *ssa.Alloc) *ssa.Call {
	var client *ssa.Alloc
	uses := inspect.UsesOfObject(transport)
	for _, use := range uses {
		switch x := use.(type) {
		case *ssa.FieldAddr:
			if field, ok := engine.FieldVar(x); !ok || slices.Contains(transportLimits, field.Name()) || givesOpenConn(x) {
				return nil
			}
		case *ssa.MakeInterface:
			for _, ref := range inspect.UsesOfObject(x) {
				store, ok := ref.(*ssa.Store)
				if !ok {
					return nil
				}
				addr, ok := store.Addr.(*ssa.FieldAddr)
				if !ok || !inspect.TypeIs(addr.X.Type(), "net/http.Client") {
					return nil
				}
				holder, ok := engine.Origin(addr.X).(*ssa.Alloc)
				if !ok || client != nil && client != holder {
					return nil
				}
				client = holder
			}
		default:
			return nil
		}
	}
	if client == nil {
		return nil
	}
	var request *ssa.Call
	for _, use := range inspect.UsesOfObject(client) {
		switch x := use.(type) {
		case *ssa.FieldAddr:
		case *ssa.Store:
			if x.Addr != client {
				return nil
			}
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			if callee == nil || !slices.Contains([]string{"Do", "Get", "Head", "Post", "PostForm"}, callee.Name()) ||
				callee.Signature().Recv() == nil || !inspect.TypeIs(callee.Signature().Recv().Type(), "net/http.Client") {
				return nil
			}
			if request == nil {
				request = x
			}
		default:
			return nil
		}
	}
	return request
}

// givesOpenConn reports whether the code stores a function in a field that gives a connection to
// the transport without a call that makes one. Other code then closes the connection.
func givesOpenConn(field *ssa.FieldAddr) bool {
	for _, ref := range *field.Referrers() {
		store, ok := ref.(*ssa.Store)
		if !ok {
			continue
		}
		fn := inspect.LiteralOf(store.Val)
		if fn == nil || fn.Signature.Results().Len() != 2 || !inspect.TypeIs(fn.Signature.Results().At(0).Type(), "net.Conn") || len(fn.Blocks) == 0 {
			continue
		}
		return !slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
			return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
				call, ok := instr.(*ssa.Call)
				if !ok {
					return false
				}
				callee := engine.CalleeOf(&call.Call)
				return callee == nil || strings.Contains(callee.Name(), "Dial")
			})
		})
	}
	return false
}

// repetition returns the instruction or the function that shows that the program makes the transport and sends the
// request many times: a loop that contains them or a call that leads to them, or a handler of requests. The result is
// nil if the package does not show this.
func repetition(c *inspect.Checker, made, request ssa.Instruction) poser {
	u := c.FindCallers()
	seen := make(map[*ssa.Function]bool)
	work := []ssa.Instruction{made}
	for len(work) > 0 && len(seen) < engine.MaxSteps {
		instr := work[0]
		work = work[1:]
		if engine.RunsMany(instr) && (instr != made || engine.Reaches(request, made, inspect.Never, nil)) {
			return instr
		}
		fn := instr.Parent()
		if inspect.IsHandler(fn) {
			return fn
		}
		if seen[fn] {
			continue
		}
		seen[fn] = true
		for _, use := range u[fn] {
			if call, ok := use.(ssa.CallInstruction); ok && call.Common().Value == fn {
				work = append(work, use)
			} else if _, ok := use.(*ssa.MakeClosure); ok {
				work = append(work, use)
			}
		}
	}
	return nil
}

// closesAfter reports whether the code sets the field Close of the request, so the transport closes the connection after
// the response.
func closesAfter(request *ssa.Call) bool {
	if len(request.Call.Args) < 2 || !inspect.TypeIs(request.Call.Args[1].Type(), "net/http.Request") {
		return false
	}
	return slices.ContainsFunc(inspect.UsesOfObject(engine.Origin(request.Call.Args[1])), func(use ssa.Instruction) bool {
		field, ok := use.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		v, ok := engine.FieldVar(field)
		return ok && v.Name() == "Close"
	})
}

// closesUnread reports whether the function of request closes the body of the response, but does
// not read it. The transport then closes the connection, because the next response on it cannot
// start before the end of this body.
func closesUnread(request *ssa.Call) bool {
	closed := false
	for _, ref := range *request.Referrers() {
		result, ok := ref.(*ssa.Extract)
		if !ok || result.Index != 0 {
			continue
		}
		for _, use := range inspect.UsesOfObject(result) {
			field, ok := use.(*ssa.FieldAddr)
			if !ok {
				if _, ok := use.(*ssa.BinOp); ok || readsHeader(use) {
					continue
				}
				return false // other code can read the body
			}
			if v, ok := engine.FieldVar(field); !ok || v.Name() != "Body" {
				continue
			}
			for _, load := range *field.Referrers() {
				body, ok := load.(*ssa.UnOp)
				if !ok {
					return false
				}
				for _, use := range inspect.UsesOfObject(body) {
					if call, ok := use.(ssa.CallInstruction); ok && call.Common().IsInvoke() && call.Common().Method.Name() == "Close" {
						closed = true
					} else if _, ok := use.(*ssa.BinOp); !ok {
						return false
					}
				}
			}
		}
	}
	return closed
}

// readsHeader reports whether the use of a response is a call of a method that reads only its header.
func readsHeader(use ssa.Instruction) bool {
	call, ok := use.(*ssa.Call)
	if !ok || call.Call.StaticCallee() == nil {
		return false
	}
	switch call.Call.StaticCallee().String() {
	case "(*net/http.Response).Cookies", "(*net/http.Response).Location", "(*net/http.Response).ProtoAtLeast":
		return true
	}
	return false
}

// poser is a part of the program with a position in the source.
type poser interface{ Pos() token.Pos }

// reportTransport reports the transport made. If often is nil, the whole program must show that it runs fn many times.
func reportTransport(c *inspect.Checker, fn *ssa.Function, made *ssa.Alloc, request *ssa.Call, often poser) {
	evidence := []report.Evidence{
		{Pos: made.Pos(), Label: "a new transport has no limit for its idle connections", Kind: report.StepConflict},
		{Pos: request.Pos(), Label: "the connection of this request stays open for the next request"},
	}
	if often != nil {
		evidence = append(evidence, report.Evidence{Pos: often.Pos(), Label: "the program does this again for each iteration or request"})
	}
	finding := c.Emit(fn, report.RuleTransportPerCall, made.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"each call of the function can leave an open connection",
		"each call makes a new http.Transport, and its idle connection stays open after the request at "+c.At(request.Pos())+
			" with two goroutines; make the client one time and use it again, or set IdleConnTimeout, or defer CloseIdleConnections",
		evidence)
	if finding == nil {
		return
	}
	if often == nil {
		finding.Repeats = claim.FuncID(fn)
	}
	// The connection stays open after each complete response, also after one without a body.
	if c.Follows(made, request, inspect.Never, nil) {
		finding.Confirm()
	}
}
