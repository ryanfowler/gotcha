package resource

import (
	"fmt"
	"go/token"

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
	for _, bv := range bodyVals {
		// No connection waits for a nil body or for http.NoBody.
		got.Nothing = append(got.Nothing, inspect.NilCheckEdges(bv, true)...)
		got.Nothing = append(got.Nothing, httpNoBodyCheckEdges(bv)...)
	}
	got.Nothing = append(got.Nothing, c.NotFoundEdges(call)...)
	got.Endless = endlessEdges(c, fn)
	ret, retPos := got.LeakingReturn(fn)
	if ret == nil {
		return
	}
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
	c.Emit(fn, report.RuleHTTPBodyLeak, call.Pos(), "http-body-leak",
		"HTTP response body is not closed",
		msg,
		evidence)
}

// httpNoBodyCheckEdges returns CFG edges where v is compared equal to
// net/http.NoBody (`if resp.Body == http.NoBody` / `if resp.Body != http.NoBody`).
func httpNoBodyCheckEdges(v ssa.Value) [][2]*ssa.BasicBlock {
	refs := v.Referrers()
	if refs == nil {
		return nil
	}
	isNoBody := func(val ssa.Value) bool {
		if ci, ok := val.(*ssa.ChangeInterface); ok {
			val = ci.X
		}
		if mi, ok := val.(*ssa.MakeInterface); ok {
			val = mi.X
		}
		if load, ok := val.(*ssa.UnOp); ok && load.Op == token.MUL {
			if g, ok := load.X.(*ssa.Global); ok && g.Pkg != nil && g.Pkg.Pkg != nil &&
				g.Pkg.Pkg.Path() == "net/http" && g.Name() == "NoBody" {
				return true
			}
		}
		return false
	}
	var edges [][2]*ssa.BasicBlock
	for _, r := range *refs {
		cmp, ok := r.(*ssa.BinOp)
		if !ok || (cmp.Op != token.EQL && cmp.Op != token.NEQ) || cmp.Referrers() == nil {
			continue
		}
		var other ssa.Value
		if cmp.X == v {
			other = cmp.Y
		} else if cmp.Y == v {
			other = cmp.X
		} else {
			continue
		}
		if !isNoBody(other) {
			continue
		}
		for _, cr := range *cmp.Referrers() {
			ifInstr, ok := cr.(*ssa.If)
			if !ok || ifInstr.Cond != cmp || len(ifInstr.Block().Succs) != 2 {
				continue
			}
			if cmp.Op == token.EQL {
				edges = append(edges, [2]*ssa.BasicBlock{ifInstr.Block(), ifInstr.Block().Succs[0]})
			} else {
				edges = append(edges, [2]*ssa.BasicBlock{ifInstr.Block(), ifInstr.Block().Succs[1]})
			}
		}
	}
	return edges
}
