package leaks

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/reach"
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
// of a client that does not leave the function.
func (c *checker) checkTransports() {
	for _, fn := range c.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				made, ok := instr.(*ssa.Alloc)
				if !ok || c.skip(made.Pos()) || typeName(made.Type()) != "net/http.Transport" {
					continue
				}
				request := requestOf(made)
				if request == nil {
					continue
				}
				if once, outer := c.runsOnce(made); !once {
					c.reportTransport(fn, made, request, outer)
				}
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
				if !ok || typeName(addr.X.Type()) != "net/http.Client" {
					return nil
				}
				holder, ok := origin(addr.X).(*ssa.Alloc)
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
				callee.Signature().Recv() == nil || typeName(callee.Signature().Recv().Type()) != "net/http.Client" {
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
		switch x := origin(store.Val).(type) {
		case *ssa.MakeClosure:
			fn = x.Fn.(*ssa.Function)
		case *ssa.Function:
			fn = x
		}
		if fn == nil || fn.Signature.Results().Len() != 2 || typeName(fn.Signature.Results().At(0).Type()) != "net.Conn" || len(fn.Blocks) == 0 {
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
func usesOfObject(v ssa.Value) (uses []ssa.Instruction) {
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
			for _, load := range *variable.Referrers() {
				switch load := load.(type) {
				case *ssa.UnOp:
					uses = append(uses, usesOfObject(load)...)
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

// runsOnce reports whether the program runs instr at most one time: only the main function or an
// init function leads to it, and not in a loop. If the answer depends on the callers in other
// packages, outer is the function that they can call: one run of outer runs instr at most one
// time.
func (c *checker) runsOnce(instr ssa.Instruction) (once bool, outer *ssa.Function) {
	u := c.findCallers()
	for range engine.MaxSteps {
		if repeats(instr) {
			return false, nil
		}
		fn := instr.Parent()
		if isMain(fn) || fn.Synthetic != "" || strings.HasPrefix(fn.Name(), "init#") {
			return true, nil
		}
		call := u.soleUse(fn)
		if call == nil {
			if fn.Parent() == nil && len(u[fn]) == 0 {
				return false, fn
			}
			return false, nil
		}
		instr = call
	}
	return false, nil
}

func (c *checker) reportTransport(fn *ssa.Function, made *ssa.Alloc, request *ssa.Call, outer *ssa.Function) {
	finding := c.emit(fn, report.RuleTransportPerCall, made.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"each call of the function can leave an open connection",
		"each call makes a new http.Transport, and its idle connection stays open after the request at "+c.at(request.Pos())+
			" with two goroutines; make the client one time and use it again, or set IdleConnTimeout, or defer CloseIdleConnections",
		[]report.Evidence{
			{Pos: made.Pos(), Label: "a new transport has no limit for its idle connections", Kind: report.StepConflict},
			{Pos: request.Pos(), Label: "the connection of this request stays open for the next request"},
		})
	if finding != nil && outer != nil {
		finding.Repeats = reach.FuncID(outer)
	}
}
