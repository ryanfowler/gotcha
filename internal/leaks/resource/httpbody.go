package resource

import (
	"fmt"
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckHTTPBodyLeaks reports calls to net/http functions/methods that return
// (*http.Response, error) where resp.Body is not closed on a normal return path
// after the request succeeds (err == nil) and neither resp nor resp.Body
// escapes the function.
func CheckHTTPBodyLeaks(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if len(fn.Blocks) == 0 || c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if ok && c.GivesResponse(call) {
					checkHTTPRespCall(c, fn, call)
				}
			}
		}
	}
}

// emptyEdges returns the edges after which the field ContentLength of resp is 0. The body is then http.NoBody. The length -1 is not known.
func emptyEdges(resp ssa.Value) (edges []inspect.Edge) {
	isZero := func(v ssa.Value) bool {
		n, known := inspect.IntConst(v)
		return known && n == 0
	}
	for _, v := range inspect.LoadsOf(resp) {
		for _, ref := range *v.Referrers() {
			addr, ok := ref.(*ssa.FieldAddr)
			if !ok {
				continue
			}
			if field, ok := engine.FieldVar(addr); ok && field.Name() == "ContentLength" {
				for _, use := range *addr.Referrers() {
					if load, ok := use.(*ssa.UnOp); ok {
						edges = append(edges, inspect.EqualEdges(load, true, isZero)...)
					}
				}
			}
		}
	}
	return edges
}

func checkHTTPRespCall(c *inspect.Checker, fn *ssa.Function, call *ssa.Call) {
	got := inspect.Acquired(call)
	var bodyVals []ssa.Value
	if got.Value != nil {
		bodyVals, got.Unused = inspect.InspectHTTPResp(fn, got.Value, &got)
	}
	isNoBody := func(val ssa.Value) bool {
		load, ok := inspect.MadeFrom(val).(*ssa.UnOp)
		if !ok || load.Op != token.MUL {
			return false
		}
		g, ok := load.X.(*ssa.Global)
		return ok && g.Pkg != nil && g.Pkg.Pkg != nil &&
			g.Pkg.Pkg.Path() == "net/http" && g.Name() == "NoBody"
	}
	for _, bv := range bodyVals {
		// No connection waits for a nil body or for http.NoBody.
		got.Nothing = append(got.Nothing, inspect.NilCheckEdges(bv, true)...)
		got.Nothing = append(got.Nothing, inspect.EqualEdges(bv, true, isNoBody)...)
	}
	if got.Value != nil {
		got.Nothing = append(got.Nothing, emptyEdges(got.Value)...)
	}
	got.Nothing = append(got.Nothing, c.NotFoundEdges(call)...)
	got.NoBody = !c.GetsObject(&call.Call)
	got.Endless = endlessEdges(c, fn)
	known := c.InspectConnection(&got)
	got.Outcomes = c.Outcomes()
	ret, witness, unread := got.LeakingBody(fn, bodyVals)
	if ret == nil {
		return
	}
	retPos := witness.Pos
	evidence := []report.Evidence{
		{Pos: call.Pos(), Label: "HTTP response obtained here", Kind: report.StepConflict},
	}
	if at := c.HelperPos(call); at.IsValid() {
		evidence = append([]report.Evidence{{Pos: at, Label: call.Call.StaticCallee().Name() + " sends the request here"}}, evidence...)
	}
	if retPos.IsValid() && retPos != call.Pos() {
		evidence = append(evidence, report.Evidence{
			Pos:   retPos,
			Label: "function can return here without closing resp.Body",
			Kind:  report.StepConflict,
		})
	}
	fix := "call defer resp.Body.Close() after checking err == nil"
	if got.HasTransfers() || got.HasUnknowns() {
		fix = "close resp.Body before returning on this path"
	}
	msg := fmt.Sprintf("HTTP response body from %s is not closed before returning", c.At(call.Pos()))
	if retPos.IsValid() {
		msg += " at " + c.At(retPos)
	}
	if witness.Status != "" {
		msg += " if the server sends " + witness.Status
	}
	msg += "; " + fix
	f := c.Emit(fn, report.RuleHTTPBodyLeak, call.Pos(), "http-body-leak",
		"HTTP response body is not closed",
		msg,
		evidence)
	if f != nil && known {
		if c.InTest(call.Pos()) && !readsBody(bodyVals) {
			unread = append(unread, "The server sends a body: a response without one keeps no connection.")
		}
		f.Confirm(slices.Concat(got.Assumes, unread, c.Doubts(witness))...)
	}
}

// readsBody reports whether the code possibly reads a body of the response. It then expects that there is one. This is important in a test: the
// server is usually a part of the same program, often sends only a status, and gotcha does not examine what it sends.
func readsBody(bodies []ssa.Value) bool {
	return slices.ContainsFunc(bodies, func(body ssa.Value) bool {
		return body.Referrers() != nil && slices.ContainsFunc(*body.Referrers(), func(ref ssa.Instruction) bool {
			call, ok := ref.(ssa.CallInstruction)
			if !ok {
				return false
			}
			callee := engine.CalleeOf(call.Common())
			return callee == nil || callee.Name() != "Close"
		})
	})
}
