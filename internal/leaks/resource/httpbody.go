package resource

import (
	"fmt"
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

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

func checkHTTPRespCall(c *inspect.Checker, fn *ssa.Function, call *ssa.Call) {
	got := inspect.Acquired(call)
	if got.Value == nil {
		return
	}
	bodyVals, respUnused := inspect.InspectHTTPResp(fn, got.Value, &got)
	got.Unused = respUnused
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
	got.Nothing = append(got.Nothing, c.NotFoundEdges(call)...)
	if !c.GetsObject(&call.Call) {
		got.Nothing = append(got.Nothing, inspect.NoBodyEdges(got.Value)...)
	}
	got.Endless = endlessEdges(c, fn)
	if inspect.EndsAtReturn(call) && !got.Accumulates() {
		return
	}
	got.Outcomes = c.Outcomes()
	ret, witness := got.LeakingReturn(fn)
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
	msg := fmt.Sprintf("HTTP response body from %s is not closed before returning at %s; %s",
		c.At(call.Pos()), c.At(retPos), fix)
	if !retPos.IsValid() {
		msg = fmt.Sprintf("HTTP response body from %s is not closed before returning; %s",
			c.At(call.Pos()), fix)
	}
	f := c.Emit(fn, report.RuleHTTPBodyLeak, call.Pos(), "http-body-leak",
		"HTTP response body is not closed",
		msg,
		evidence)
	if doubts, known := c.ConnectionDoubts(call); f != nil && known {
		f.Confirm(append(slices.Clone(doubts), slices.Concat(inspect.ReadDoubts(bodyVals, ret), c.Doubts(witness))...)...)
	}
}
