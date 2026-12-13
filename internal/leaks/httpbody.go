package leaks

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkHTTPBodyLeaks reports calls to net/http functions/methods that return
// (*http.Response, error) where resp.Body is not closed on a normal return path
// after the request succeeds (err == nil) and neither resp nor resp.Body
// escapes the function.
func (c *checker) checkHTTPBodyLeaks() {
	for _, fn := range c.prog.Funcs {
		if len(fn.Blocks) == 0 || c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || !isHTTPResponseCall(&call.Call) {
					continue
				}
				c.checkHTTPRespCall(fn, call)
			}
		}
	}
}

func isHTTPResponseCall(common *ssa.CallCommon) bool {
	if common.IsInvoke() {
		return false
	}
	callee := common.StaticCallee()
	if callee == nil {
		return false
	}
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Pkg() == nil || obj.Pkg().Path() != "net/http" {
		return false
	}
	recv := ""
	if sig := obj.Signature(); sig.Recv() != nil {
		t := sig.Recv().Type()
		if ptr, ok := t.(*types.Pointer); ok {
			t = ptr.Elem()
		}
		if named, ok := t.(*types.Named); ok {
			recv = named.Obj().Name()
		}
	}
	switch recv {
	case "":
		switch obj.Name() {
		case "Get", "Post", "PostForm":
			return true
		}
	case "Client":
		switch obj.Name() {
		case "Get", "Post", "PostForm":
			return true
		case "Do":
			return len(common.Args) >= 2 && !isHeadRequest(common.Args[1])
		}
	case "Transport":
		return obj.Name() == "RoundTrip" && len(common.Args) >= 2 && !isHeadRequest(common.Args[1])
	}
	return false
}

// isHeadRequest reports whether req was constructed locally with HTTP method
// "HEAD" (whose response body is http.NoBody), following Request.WithContext
// and Request.Clone.
func isHeadRequest(req ssa.Value) bool {
	seen := make(map[ssa.Value]bool)
	for req != nil && !seen[req] {
		seen[req] = true
		if ext, ok := req.(*ssa.Extract); ok && ext.Index == 0 {
			req = ext.Tuple
			continue
		}
		call, ok := req.(*ssa.Call)
		if !ok || call.Call.IsInvoke() {
			return false
		}
		callee := call.Call.StaticCallee()
		if callee == nil {
			return false
		}
		obj, ok := callee.Object().(*types.Func)
		if !ok || obj.Pkg() == nil || obj.Pkg().Path() != "net/http" {
			return false
		}
		if sig := obj.Signature(); sig.Recv() != nil {
			if (obj.Name() == "WithContext" || obj.Name() == "Clone") && len(call.Call.Args) >= 1 {
				req = call.Call.Args[0]
				continue
			}
			return false
		}
		methodIdx := -1
		switch obj.Name() {
		case "NewRequest":
			methodIdx = 0
		case "NewRequestWithContext":
			methodIdx = 1
		}
		if methodIdx < 0 || methodIdx >= len(call.Call.Args) {
			return false
		}
		mc, ok := call.Call.Args[methodIdx].(*ssa.Const)
		return ok && mc.Value != nil && mc.Value.Kind() == constant.String && constant.StringVal(mc.Value) == "HEAD"
	}
	return false
}

func (c *checker) checkHTTPRespCall(fn *ssa.Function, call *ssa.Call) {
	refs := call.Referrers()
	if refs == nil {
		return
	}
	var respExt, errExt *ssa.Extract
	for _, r := range *refs {
		ext, ok := r.(*ssa.Extract)
		if !ok {
			continue
		}
		if ext.Index == 0 {
			respExt = ext
		} else if ext.Index == 1 {
			errExt = ext
		}
	}
	if respExt == nil {
		return
	}

	closeInstrs, deferCloses, bodyVals, respUnused, escaped := inspectHTTPResp(fn, respExt)
	if escaped {
		return
	}

	// Build blocked edges for error paths (err != nil), nil-resp paths
	// (resp == nil), and nil/http.NoBody body paths.
	type edge struct{ from, to *ssa.BasicBlock }
	blockedEdges := make(map[edge]bool)
	if errExt != nil {
		for _, e := range nilCheckEdges(errExt, false) { // block err != nil branch
			blockedEdges[edge{e[0], e[1]}] = true
		}
	}
	for _, e := range nilCheckEdges(respExt, true) { // block resp == nil branch
		blockedEdges[edge{e[0], e[1]}] = true
	}
	for _, bv := range bodyVals {
		for _, e := range nilCheckEdges(bv, true) { // block resp.Body == nil branch
			blockedEdges[edge{e[0], e[1]}] = true
		}
		for _, e := range httpNoBodyCheckEdges(bv) { // block resp.Body == http.NoBody branch
			blockedEdges[edge{e[0], e[1]}] = true
		}
	}

	stopInstrs := make(map[ssa.Instruction]bool, len(closeInstrs)+len(deferCloses))
	for _, ci := range closeInstrs {
		stopInstrs[ci] = true
	}
	for _, dc := range deferCloses {
		stopInstrs[dc] = true
	}

	stop := func(instr ssa.Instruction) bool {
		if stopInstrs[instr] {
			return true
		}
		if c, ok := instr.(*ssa.Call); ok && isNoReturnCall(c) {
			return true
		}
		return false
	}
	blocked := func(from, to *ssa.BasicBlock) bool {
		return blockedEdges[edge{from, to}]
	}

	// Determine starting points that positively prove the HTTP request succeeded:
	// either err is discarded / resp is completely discarded (`_, err := c.Do(req)`),
	// or the path crosses an explicit `err == nil` or `resp != nil` edge.
	var starts []ssa.Instruction
	if errExt == nil || respUnused {
		starts = []ssa.Instruction{call}
	} else {
		seenStart := make(map[*ssa.BasicBlock]bool)
		addEdge := func(e [2]*ssa.BasicBlock) {
			if seenStart[e[1]] || len(e[1].Instrs) == 0 || unreachableBlock(e[1]) {
				return
			}
			// Verify call can reach this success branch without already closing.
			if engine.Reaches(call, e[1].Instrs[0], stop, blocked) {
				seenStart[e[1]] = true
				starts = append(starts, e[1].Instrs[0])
			}
		}
		for _, e := range nilCheckEdges(errExt, true) { // err == nil branch
			addEdge(e)
		}
		for _, e := range nilCheckEdges(respExt, false) { // resp != nil branch
			addEdge(e)
		}
	}
	if len(starts) == 0 {
		return
	}

	for _, b := range fn.Blocks {
		if unreachableBlock(b) {
			continue
		}
		for _, instr := range b.Instrs {
			ret, ok := instr.(*ssa.Return)
			if !ok {
				continue
			}
			leaked := false
			for _, st := range starts {
				if engine.Reaches(st, ret, stop, blocked) {
					leaked = true
					break
				}
			}
			if !leaked {
				continue
			}
			retPos := ret.Pos()
			if !retPos.IsValid() {
				retPos = b.Instrs[len(b.Instrs)-1].Pos()
			}
			evidence := []report.Evidence{
				{Pos: call.Pos(), Label: "HTTP response obtained here", Kind: report.StepConflict},
			}
			if retPos.IsValid() && retPos != call.Pos() {
				evidence = append(evidence, report.Evidence{
					Pos:   retPos,
					Label: "function can return here without closing resp.Body",
					Kind:  report.StepConflict,
				})
			}
			msg := fmt.Sprintf("HTTP response body from %s is not closed before returning at %s; call defer resp.Body.Close() after checking err == nil",
				c.at(call.Pos()), c.at(retPos))
			if !retPos.IsValid() {
				msg = fmt.Sprintf("HTTP response body from %s is not closed before returning; call defer resp.Body.Close() after checking err == nil",
					c.at(call.Pos()))
			}
			c.emit(fn, report.RuleHTTPBodyLeak, call.Pos(), "http-body-leak",
				"HTTP response body is not closed",
				msg,
				evidence)
			return
		}
	}
}

// inspectHTTPResp traces resp and resp.Body within fn, returning direct Close
// instructions, defer Close registrations, and whether resp or resp.Body
// escapes to unknown code.
func inspectHTTPResp(fn *ssa.Function, resp ssa.Value) (closes []ssa.Instruction, deferCloses []ssa.Instruction, bodyVals []ssa.Value, respUnused bool, escaped bool) {
	seen := make(map[ssa.Value]bool)
	respUnused = true
	if refs := resp.Referrers(); refs != nil {
		for _, r := range *refs {
			if _, isDbg := r.(*ssa.DebugRef); !isDbg {
				respUnused = false
				break
			}
		}
	}
	var visitResp func(v ssa.Value)
	var visitBody func(v ssa.Value)

	visitBody = func(v ssa.Value) {
		if seen[v] || escaped {
			return
		}
		seen[v] = true
		bodyVals = append(bodyVals, v)
		refs := v.Referrers()
		if refs == nil {
			return
		}
		for _, r := range *refs {
			if escaped {
				return
			}
			switch x := r.(type) {
			case *ssa.DebugRef:
			case *ssa.BinOp:
				// Nil checks like resp.Body != nil are safe.
				if x.Op != token.EQL && x.Op != token.NEQ {
					escaped = true
				}
			case *ssa.ChangeInterface:
				if x.X == v {
					visitBody(x)
				} else {
					escaped = true
				}
			case *ssa.Call:
				if x.Call.IsInvoke() && x.Call.Value == v {
					switch x.Call.Method.Name() {
					case "Close":
						closes = append(closes, x)
						continue
					case "Read":
						continue
					}
				}
				if isSafeNonClosingBodyReader(&x.Call, v) {
					continue
				}
				escaped = true
			case *ssa.Defer:
				if x.Call.IsInvoke() && x.Call.Value == v && x.Call.Method.Name() == "Close" {
					deferCloses = append(deferCloses, x)
					continue
				}
				escaped = true
			case *ssa.Store:
				if x.Val == v && x.Parent() == fn {
					if alloc, ok := x.Addr.(*ssa.Alloc); ok && soleAllocStore(fn, alloc) == x {
						visitBodyCell(fn, alloc, &closes, &deferCloses, &escaped, visitBody)
						continue
					}
				}
				escaped = true
			default:
				escaped = true
			}
		}
	}

	visitResp = func(v ssa.Value) {
		if seen[v] || escaped {
			return
		}
		seen[v] = true
		refs := v.Referrers()
		if refs == nil {
			return
		}
		for _, r := range *refs {
			if escaped {
				return
			}
			switch x := r.(type) {
			case *ssa.DebugRef:
			case *ssa.BinOp:
				if x.Op != token.EQL && x.Op != token.NEQ {
					escaped = true
				}
			case *ssa.FieldAddr:
				if x.X != v {
					escaped = true
					continue
				}
				if isHTTPResponseBodyField(x) {
					if x.Referrers() == nil {
						continue
					}
					for _, br := range *x.Referrers() {
						switch bx := br.(type) {
						case *ssa.DebugRef:
						case *ssa.UnOp:
							if bx.Op == token.MUL && bx.X == x {
								visitBody(bx)
							} else {
								escaped = true
							}
						default:
							escaped = true
						}
					}
				}
				// Accessing other fields of http.Response (StatusCode, Header, etc.)
				// does not close or escape Body.
			case *ssa.Call:
				if !x.Call.IsInvoke() && len(x.Call.Args) > 0 && x.Call.Args[0] == v {
					if isSafeHTTPResponseMethod(&x.Call) {
						continue
					}
				}
				escaped = true
			case *ssa.Store:
				if x.Val == v && x.Parent() == fn {
					if alloc, ok := x.Addr.(*ssa.Alloc); ok && soleAllocStore(fn, alloc) == x {
						visitRespCell(fn, alloc, &deferCloses, &escaped, visitResp)
						continue
					}
				}
				escaped = true
			default:
				escaped = true
			}
		}
	}

	visitResp(resp)
	return closes, deferCloses, bodyVals, respUnused, escaped
}

func visitRespCell(fn *ssa.Function, alloc *ssa.Alloc, deferCloses *[]ssa.Instruction, escaped *bool, visitResp func(ssa.Value)) {
	refs := alloc.Referrers()
	if refs == nil {
		return
	}
	for _, r := range *refs {
		if *escaped {
			return
		}
		switch x := r.(type) {
		case *ssa.DebugRef:
		case *ssa.Store:
			if x.Addr != alloc {
				*escaped = true
			}
		case *ssa.UnOp:
			if x.Op == token.MUL && x.X == alloc && x.Parent() == fn {
				visitResp(x)
				continue
			}
			*escaped = true
		case *ssa.MakeClosure:
			if d := soleDeferOfClosure(x); d != nil && deferClosureClosesRespBody(x, alloc) {
				*deferCloses = append(*deferCloses, d)
				continue
			}
			*escaped = true
		default:
			*escaped = true
		}
	}
}

func visitBodyCell(fn *ssa.Function, alloc *ssa.Alloc, closes, deferCloses *[]ssa.Instruction, escaped *bool, visitBody func(ssa.Value)) {
	refs := alloc.Referrers()
	if refs == nil {
		return
	}
	for _, r := range *refs {
		if *escaped {
			return
		}
		switch x := r.(type) {
		case *ssa.DebugRef:
		case *ssa.Store:
			if x.Addr != alloc {
				*escaped = true
			}
		case *ssa.UnOp:
			if x.Op == token.MUL && x.X == alloc && x.Parent() == fn {
				visitBody(x)
				continue
			}
			*escaped = true
		case *ssa.MakeClosure:
			if d := soleDeferOfClosure(x); d != nil && deferClosureClosesBody(x, alloc) {
				*deferCloses = append(*deferCloses, d)
				continue
			}
			*escaped = true
		default:
			*escaped = true
		}
	}
}

func soleDeferOfClosure(mc *ssa.MakeClosure) *ssa.Defer {
	refs := mc.Referrers()
	if refs == nil {
		return nil
	}
	var d *ssa.Defer
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.DebugRef:
		case *ssa.Defer:
			if x.Call.Value != mc || d != nil {
				return nil
			}
			d = x
		default:
			return nil
		}
	}
	return d
}

// deferClosureClosesRespBody reports whether closure mc (used as a defer)
// invokes Close() on resp.Body for the captured resp alloc.
func deferClosureClosesRespBody(mc *ssa.MakeClosure, alloc *ssa.Alloc) bool {
	clFn, ok := mc.Fn.(*ssa.Function)
	if !ok {
		return false
	}
	fvIdx := -1
	for i, b := range mc.Bindings {
		if b == alloc {
			fvIdx = i
			break
		}
	}
	if fvIdx < 0 || fvIdx >= len(clFn.FreeVars) {
		return false
	}
	fv := clFn.FreeVars[fvIdx]
	for _, b := range clFn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || !call.Call.IsInvoke() || call.Call.Method.Name() != "Close" {
				continue
			}
			// Check if receiver is loaded from resp.Body where resp is *fv.
			bodyLoad, ok := call.Call.Value.(*ssa.UnOp)
			if !ok || bodyLoad.Op != token.MUL {
				continue
			}
			fa, ok := bodyLoad.X.(*ssa.FieldAddr)
			if !ok || !isHTTPResponseBodyField(fa) {
				continue
			}
			respLoad, ok := fa.X.(*ssa.UnOp)
			if ok && respLoad.Op == token.MUL && respLoad.X == fv {
				return true
			}
		}
	}
	return false
}

// deferClosureClosesBody reports whether closure mc invokes Close() on the
// captured resp.Body alloc.
func deferClosureClosesBody(mc *ssa.MakeClosure, alloc *ssa.Alloc) bool {
	clFn, ok := mc.Fn.(*ssa.Function)
	if !ok {
		return false
	}
	fvIdx := -1
	for i, b := range mc.Bindings {
		if b == alloc {
			fvIdx = i
			break
		}
	}
	if fvIdx < 0 || fvIdx >= len(clFn.FreeVars) {
		return false
	}
	fv := clFn.FreeVars[fvIdx]
	for _, b := range clFn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || !call.Call.IsInvoke() || call.Call.Method.Name() != "Close" {
				continue
			}
			bodyLoad, ok := call.Call.Value.(*ssa.UnOp)
			if ok && bodyLoad.Op == token.MUL && bodyLoad.X == fv {
				return true
			}
		}
	}
	return false
}

func isHTTPResponseBodyField(fa *ssa.FieldAddr) bool {
	ptr, ok := fa.X.Type().Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	named, ok := ptr.Elem().(*types.Named)
	if !ok || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != "net/http" || named.Obj().Name() != "Response" {
		return false
	}
	st, ok := named.Underlying().(*types.Struct)
	return ok && fa.Field < st.NumFields() && st.Field(fa.Field).Name() == "Body"
}

func isSafeHTTPResponseMethod(common *ssa.CallCommon) bool {
	callee := common.StaticCallee()
	if callee == nil {
		return false
	}
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Pkg() == nil || obj.Pkg().Path() != "net/http" {
		return false
	}
	switch obj.Name() {
	case "Cookies", "Location", "ProtoAtLeast":
		return true
	}
	return false
}

// isSafeNonClosingBodyReader reports whether common is a known stdlib function
// that reads from body (arg) without closing it.
func isSafeNonClosingBodyReader(common *ssa.CallCommon, body ssa.Value) bool {
	if common.IsInvoke() {
		return false
	}
	callee := common.StaticCallee()
	if callee == nil {
		return false
	}
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Pkg() == nil {
		return false
	}
	switch obj.Pkg().Path() {
	case "io":
		switch obj.Name() {
		case "ReadAll", "Copy", "CopyN", "CopyBuffer", "ReadFull", "ReadAtLeast", "LimitReader":
			return true
		}
	case "io/ioutil":
		return obj.Name() == "ReadAll"
	case "encoding/json", "encoding/xml", "encoding/csv":
		return obj.Name() == "NewDecoder" || obj.Name() == "NewReader"
	case "bufio":
		return obj.Name() == "NewReader" || obj.Name() == "NewReaderSize" || obj.Name() == "NewScanner"
	}
	return false
}

// nilCheckEdges returns the CFG edges where v is known to be nil (wantNil=true)
// or non-nil (wantNil=false) from `if v == nil` / `if v != nil` checks.
// Also follows v stored into a local Alloc (such as a named return `err`) to
// loads dominated by that store with no intervening store to the alloc.
func nilCheckEdges(v ssa.Value, wantNil bool) [][2]*ssa.BasicBlock {
	vals := []ssa.Value{v}
	if refs := v.Referrers(); refs != nil {
		for _, r := range *refs {
			st, ok := r.(*ssa.Store)
			if !ok || st.Val != v {
				continue
			}
			alloc, ok := st.Addr.(*ssa.Alloc)
			if !ok || alloc.Referrers() == nil {
				continue
			}
			for _, ar := range *alloc.Referrers() {
				load, ok := ar.(*ssa.UnOp)
				if !ok || load.Op != token.MUL || load.X != alloc || load.Parent() != st.Parent() {
					continue
				}
				if engine.Dominates(st, load) && !hasOtherStoreBetween(alloc, st, load) {
					vals = append(vals, load)
				}
			}
		}
	}
	var edges [][2]*ssa.BasicBlock
	for _, val := range vals {
		refs := val.Referrers()
		if refs == nil {
			continue
		}
		for _, r := range *refs {
			cmp, ok := r.(*ssa.BinOp)
			if !ok || (cmp.Op != token.EQL && cmp.Op != token.NEQ) || cmp.Referrers() == nil {
				continue
			}
			var other ssa.Value
			if cmp.X == val {
				other = cmp.Y
			} else if cmp.Y == val {
				other = cmp.X
			} else {
				continue
			}
			kc, ok := other.(*ssa.Const)
			if !ok || !kc.IsNil() {
				continue
			}
			for _, cr := range *cmp.Referrers() {
				ifInstr, ok := cr.(*ssa.If)
				if !ok || ifInstr.Cond != cmp || len(ifInstr.Block().Succs) != 2 {
					continue
				}
				// Succs[0] is true branch, Succs[1] is false branch.
				if (cmp.Op == token.EQL) == wantNil {
					edges = append(edges, [2]*ssa.BasicBlock{ifInstr.Block(), ifInstr.Block().Succs[0]})
				} else {
					edges = append(edges, [2]*ssa.BasicBlock{ifInstr.Block(), ifInstr.Block().Succs[1]})
				}
			}
		}
	}
	return edges
}

func hasOtherStoreBetween(alloc *ssa.Alloc, st *ssa.Store, load *ssa.UnOp) bool {
	if alloc.Referrers() == nil {
		return false
	}
	for _, r := range *alloc.Referrers() {
		other, ok := r.(*ssa.Store)
		if !ok || other == st || other.Addr != alloc {
			continue
		}
		if engine.MayPrecede(st, other, nil) && engine.MayPrecede(other, load, nil) {
			return true
		}
	}
	return false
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
