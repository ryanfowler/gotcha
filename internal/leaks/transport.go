package leaks

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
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

// checkTransports reports the functions that make a transport, and use it only for the requests
// of a client that does not leave the function, if the program calls them many times.
func (c *checker) checkTransports() {
	for _, fn := range c.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				made, ok := instr.(*ssa.Alloc)
				if !ok || c.skip(made.Pos()) || !typeIs(made.Type(), "net/http.Transport") {
					continue
				}
				request := requestOf(made)
				if request == nil || closesUnread(request) || closesAfter(request) {
					continue
				}
				c.reportTransport(fn, made, request, c.repetition(made, request))
			}
		}
	}
}

// requestOf returns a request that uses the new transport, if the transport and its client do not
// leave the function, and nothing closes or limits the idle connections. Else it returns nil.
func requestOf(transport *ssa.Alloc) *ssa.Call {
	var client *ssa.Alloc
	uses := usesOfObject(transport)
	for _, use := range uses {
		switch x := use.(type) {
		case *ssa.FieldAddr:
			if field, ok := engine.FieldVar(x); !ok || slices.Contains(transportLimits, field.Name()) || givesOpenConn(x) {
				return nil
			}
		case *ssa.MakeInterface:
			for _, ref := range usesOfObject(x) {
				store, ok := ref.(*ssa.Store)
				if !ok {
					return nil
				}
				addr, ok := store.Addr.(*ssa.FieldAddr)
				if !ok || !typeIs(addr.X.Type(), "net/http.Client") {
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
	for _, use := range usesOfObject(client) {
		switch x := use.(type) {
		case *ssa.FieldAddr:
		case *ssa.Store:
			if x.Addr != client {
				return nil
			}
		case *ssa.Call:
			callee := calleeOf(&x.Call)
			if callee == nil || !slices.Contains([]string{"Do", "Get", "Head", "Post", "PostForm"}, callee.Name()) ||
				callee.Signature().Recv() == nil || !typeIs(callee.Signature().Recv().Type(), "net/http.Client") {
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
		var fn *ssa.Function
		switch x := engine.Origin(store.Val).(type) {
		case *ssa.MakeClosure:
			fn = x.Fn.(*ssa.Function)
		case *ssa.Function:
			fn = x
		}
		if fn == nil || fn.Signature.Results().Len() != 2 || !typeIs(fn.Signature.Results().At(0).Type(), "net.Conn") || len(fn.Blocks) == 0 {
			continue
		}
		return !slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
			return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
				call, ok := instr.(*ssa.Call)
				if !ok {
					return false
				}
				callee := calleeOf(&call.Call)
				return callee == nil || strings.Contains(callee.Name(), "Dial")
			})
		})
	}
	return false
}

// usesOfObject returns the instructions that use the value v, also through a local variable that
// has only this value.
func usesOfObject(v ssa.Value) []ssa.Instruction {
	return usesOfObjectSeen(v, nil)
}

func usesOfObjectSeen(v ssa.Value, seen map[ssa.Value]bool) (uses []ssa.Instruction) {
	if v.Referrers() == nil || seen[v] {
		return nil // a constant, for example nil, or already visited
	}
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
			continue
		case *ssa.Store:
			variable, ok := x.Addr.(*ssa.Alloc)
			if !ok || x.Val != v {
				break
			}
			if value, ok := engine.SoleValue(variable); !ok || value != v {
				break
			}
			if seen == nil {
				seen = make(map[ssa.Value]bool)
			}
			seen[v] = true
			for _, load := range *variable.Referrers() {
				switch load := load.(type) {
				case *ssa.UnOp:
					uses = append(uses, usesOfObjectSeen(load, seen)...)
				case *ssa.DebugRef:
				case *ssa.Store:
				default:
					uses = append(uses, load) // for example, a closure
				}
			}
			continue
		}
		uses = append(uses, ref)
	}
	return uses
}

// repetition returns the instruction or the function that shows that the program makes the transport and sends the
// request many times: a loop that contains them or a call that leads to them, or a handler of requests. The result is
// nil if the package does not show this.
func (c *checker) repetition(made, request ssa.Instruction) poser {
	u := c.findCallers()
	seen := make(map[*ssa.Function]bool)
	work := []ssa.Instruction{made}
	for len(work) > 0 && len(seen) < engine.MaxSteps {
		instr := work[0]
		work = work[1:]
		if engine.RunsMany(instr) && (instr != made || engine.Reaches(request, made, never, nil)) {
			return instr
		}
		fn := instr.Parent()
		if isHandler(fn) {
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
	if len(request.Call.Args) < 2 || !typeIs(request.Call.Args[1].Type(), "net/http.Request") {
		return false
	}
	return slices.ContainsFunc(usesOfObject(engine.Origin(request.Call.Args[1])), func(use ssa.Instruction) bool {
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
		for _, use := range usesOfObject(result) {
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
				for _, use := range usesOfObject(body) {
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
func (c *checker) reportTransport(fn *ssa.Function, made *ssa.Alloc, request *ssa.Call, often poser) {
	evidence := []report.Evidence{
		{Pos: made.Pos(), Label: "a new transport has no limit for its idle connections", Kind: report.StepConflict},
		{Pos: request.Pos(), Label: "the connection of this request stays open for the next request"},
	}
	if often != nil {
		evidence = append(evidence, report.Evidence{Pos: often.Pos(), Label: "the program does this again for each iteration or request"})
	}
	finding := c.emit(fn, report.RuleTransportPerCall, made.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"each call of the function can leave an open connection",
		"each call makes a new http.Transport, and its idle connection stays open after the request at "+c.at(request.Pos())+
			" with two goroutines; make the client one time and use it again, or set IdleConnTimeout, or defer CloseIdleConnections",
		evidence)
	if finding != nil && often == nil {
		finding.Repeats = claim.FuncID(fn)
	}
}
