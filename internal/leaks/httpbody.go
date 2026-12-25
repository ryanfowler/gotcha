package leaks

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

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
				if ok && c.givesResponse(call) {
					c.checkHTTPRespCall(fn, call)
				}
			}
		}
	}
}

// givesResponse reports whether call sends an HTTP request and gives the response to its
// caller. The call can be of a helper of the package.
func (c *checker) givesResponse(call *ssa.Call) bool {
	if isHTTPResponseCall(&call.Call) {
		if call.Call.IsInvoke() {
			return !c.answersItself(call.Call.Value)
		}
		return len(call.Call.Args) == 0 || !c.answersItself(call.Call.Args[0])
	}
	if c.getsObject(&call.Call) {
		return true
	}
	fn := call.Call.StaticCallee()
	if fn == nil || slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
		return isHeadMethod(arg) || isRequest(arg.Type()) && isHeadRequest(arg)
	}) {
		return false
	}
	h := c.helperOf(fn)
	return h != nil && h.resource == nil
}

// getsObject reports whether call gets an object from S3. The body of the output is the
// body of the HTTP response. The code often calls an interface, which a test can implement.
func (c *checker) getsObject(call *ssa.CallCommon) bool {
	callee, results := calleeOf(call), call.Signature().Results()
	return callee != nil && (call.IsInvoke() || callee.Pkg() != c.pass.Pkg) && strings.HasPrefix(callee.Name(), "GetObject") &&
		results.Len() == 2 && isObjectOutput(results.At(0).Type()) && isError(results.At(1).Type())
}

// isObjectOutput reports whether t points to the output of the operation GetObject of S3.
func isObjectOutput(t types.Type) bool {
	return pointsTo(t, "github.com/aws/aws-sdk-go/service/s3.GetObjectOutput", "github.com/aws/aws-sdk-go-v2/service/s3.GetObjectOutput")
}

// pointee returns the name of the type that t points to, or "".
func pointee(t types.Type) string {
	ptr, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return ""
	}
	return types.TypeString(types.Unalias(ptr.Elem()), nil)
}

// pointsTo reports whether pointee gives one of names for t. It does not build that text.
func pointsTo(t types.Type, names ...string) bool {
	ptr, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	elem := types.Unalias(ptr.Elem())
	return slices.ContainsFunc(names, func(name string) bool { return engine.TypeIs(elem, name) })
}

func isHTTPResponseCall(common *ssa.CallCommon) bool {
	if common.IsInvoke() {
		if common.Method == nil || common.Method.Name() != "RoundTrip" || len(common.Args) < 1 {
			return false
		}
		named, ok := types.Unalias(common.Value.Type()).(*types.Named)
		if !ok || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != "net/http" || named.Obj().Name() != "RoundTripper" {
			return false
		}
		return !isHeadRequest(common.Args[0])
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

// isHeadRequest reports whether req can be a request with the method "HEAD":
// its response has no body. The search goes through the functions that take a
// request and return it, such as Request.WithContext, or a helper that checks
// the error of http.NewRequest.
func isHeadRequest(req ssa.Value) bool {
	seen := make(map[ssa.Value]bool)
	var head func(v ssa.Value) bool
	head = func(v ssa.Value) bool {
		if v == nil || seen[v] {
			return false
		}
		seen[v] = true
		if storesHeadMethod(v) {
			return true
		}
		switch x := v.(type) {
		case *ssa.Extract:
			return head(x.Tuple)
		case *ssa.Phi:
			return slices.ContainsFunc(x.Edges, head)
		case *ssa.UnOp:
			if val, ok := engine.SoleValue(x.X); ok && x.Op == token.MUL {
				return head(val)
			}
		case *ssa.Call:
			if callee := x.Call.StaticCallee(); callee != nil {
				if obj, ok := callee.Object().(*types.Func); ok && obj.Pkg() != nil && obj.Pkg().Path() == "net/http" {
					switch obj.Name() {
					case "NewRequest":
						return isHeadMethod(x.Call.Args[0])
					case "NewRequestWithContext":
						return isHeadMethod(x.Call.Args[1])
					}
				}
			}
			// A helper can also get the method as its first string:
			// s3.NewRequest("HEAD", key).
			if i := slices.IndexFunc(x.Call.Args, func(arg ssa.Value) bool { return isString(arg.Type()) }); i >= 0 && isHeadMethod(x.Call.Args[i]) {
				return true
			}
			return slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool { return isRequest(arg.Type()) && head(arg) })
		}
		return false
	}
	return head(req)
}

func isString(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsString != 0
}

// storesHeadMethod reports whether the function assigns "HEAD" to the field
// Method of the request v.
func storesHeadMethod(v ssa.Value) bool {
	if v.Referrers() == nil || !isRequest(v.Type()) {
		return false
	}
	for _, ref := range *v.Referrers() {
		fa, ok := ref.(*ssa.FieldAddr)
		if !ok || fa.Type().Underlying().(*types.Pointer).Elem() != types.Typ[types.String] {
			continue
		}
		if key, ok := engine.ResolveFieldKey(fa); !ok || key.FieldName != "Method" {
			continue
		}
		for _, use := range *fa.Referrers() {
			if st, ok := use.(*ssa.Store); ok && st.Addr == fa && isHeadMethod(st.Val) {
				return true
			}
		}
	}
	return false
}

func isHeadMethod(v ssa.Value) bool {
	k, ok := v.(*ssa.Const)
	return ok && k.Value != nil && k.Value.Kind() == constant.String && constant.StringVal(k.Value) == "HEAD"
}

// isRequest reports whether t is *http.Request.
func isRequest(t types.Type) bool {
	return engine.TypeIs(t, "*net/http.Request")
}

// answersItself reports whether the code of the package supplies the
// connection of a Transport, and thus also the response:
//
//	t := &http.Transport{Dial: func(net, addr string) (net.Conn, error) {
//		return &fakeConn{}, nil
//	}}
//
// Such a response does not hold a connection to a server.
func (c *checker) answersItself(transport ssa.Value) bool {
	return c.answersItselfDepth(transport, 0)
}

func (c *checker) answersItselfDepth(transport ssa.Value, depth int) bool {
	if transport == nil || depth > 3 {
		return false
	}
	for range 6 {
		switch x := transport.(type) {
		case *ssa.MakeInterface:
			if c.isOwnType(x.X.Type()) {
				return true
			}
			transport = x.X
			continue
		case *ssa.ChangeInterface:
			transport = x.X
			continue
		case *ssa.ChangeType:
			transport = x.X
			continue
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if val, ok := engine.SoleValue(x.X); ok {
					transport = val
					continue
				}
			}
		case *ssa.Call:
			callee := x.Call.StaticCallee()
			if callee == nil || callee.Pkg != c.prog.SSA.Pkg || len(callee.Blocks) == 0 {
				return slices.ContainsFunc(x.Call.Args, wrapsLiteral)
			}
			found := false
			for _, b := range callee.Blocks {
				if len(b.Instrs) == 0 || b == callee.Recover {
					continue
				}
				ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
				if !ok || len(ret.Results) == 0 {
					continue
				}
				v := engine.ReturnedValue(ret, 0)
				if k, ok := v.(*ssa.Const); ok && k.IsNil() {
					continue
				}
				found = true
				if !c.answersItselfDepth(v, depth+1) {
					return false
				}
			}
			return found
		}
		break
	}
	if c.isOwnType(transport.Type()) {
		return true
	}
	alloc, ok := transport.(*ssa.Alloc)
	if !ok {
		return false
	}
	for _, name := range []string{"Dial", "DialContext"} {
		_, dial, ok := engine.SoleFieldStoreValue(alloc, name)
		if !ok {
			continue
		}
		if mc, ok := dial.(*ssa.MakeClosure); ok {
			dial = mc.Fn
		}
		fn, ok := dial.(*ssa.Function)
		if !ok {
			continue
		}
		for _, b := range fn.Blocks {
			ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			if !ok || len(ret.Results) == 0 {
				continue
			}
			if conn, ok := ret.Results[0].(*ssa.MakeInterface); ok && c.isOwnType(conn.X.Type()) {
				return true
			}
		}
	}
	return false
}

// wrapsLiteral reports whether v is a transport that runs a function literal, and the
// literal keeps the response for the function that contains it:
//
//	debug := wrap(roundTripper(func(*http.Request) (*http.Response, error) {
//		resp, err = rt.RoundTrip(req)
//		return clean(resp), err
//	}))
func wrapsLiteral(v ssa.Value) bool {
	for {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		case *ssa.MakeClosure:
			return slices.ContainsFunc(x.Fn.(*ssa.Function).Blocks, func(b *ssa.BasicBlock) bool {
				return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
					store, ok := instr.(*ssa.Store)
					if !ok || !pointsTo(store.Val.Type(), "net/http.Response") {
						return false
					}
					_, captured := store.Addr.(*ssa.FreeVar)
					return captured
				})
			})
		default:
			return false
		}
	}
}

// isOwnType reports whether the package declares t, or the type that t
// points to.
func (c *checker) isOwnType(t types.Type) bool {
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	return ok && named.Obj().Pkg() == c.pass.Pkg
}

func (c *checker) checkHTTPRespCall(fn *ssa.Function, call *ssa.Call) {
	got := acquired(call)
	if got.value == nil {
		return
	}
	bodyVals, respUnused := inspectHTTPResp(fn, got.value, &got)
	got.unused = respUnused
	for _, bv := range bodyVals {
		// No connection waits for a nil body or for http.NoBody.
		got.nothing = append(got.nothing, nilCheckEdges(bv, true)...)
		got.nothing = append(got.nothing, httpNoBodyCheckEdges(bv)...)
	}
	got.nothing = append(got.nothing, c.notFoundEdges(call)...)
	got.endless = c.endlessEdges(fn)
	ret, retPos := got.leakingReturn(fn)
	if ret == nil {
		return
	}
	evidence := []report.Evidence{
		{Pos: call.Pos(), Label: "HTTP response obtained here", Kind: report.StepConflict},
	}
	if at := c.helperPos(call); at.IsValid() {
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
	if got.hasTransfers() || got.hasUnknowns() {
		fix = "close resp.Body before returning on this path"
	}
	msg := fmt.Sprintf("HTTP response body from %s is not closed before returning at %s; %s",
		c.at(call.Pos()), c.at(retPos), fix)
	if !retPos.IsValid() {
		msg = fmt.Sprintf("HTTP response body from %s is not closed before returning; %s",
			c.at(call.Pos()), fix)
	}
	c.emit(fn, report.RuleHTTPBodyLeak, call.Pos(), "http-body-leak",
		"HTTP response body is not closed",
		msg,
		evidence)
}

// inspectHTTPResp traces resp and resp.Body within fn, recording releases,
// transfers, and unknown escaping uses on acq.
func inspectHTTPResp(fn *ssa.Function, resp ssa.Value, acq *acquisition) (bodyVals []ssa.Value, respUnused bool) {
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
	var activePhi *phiScope
	phiScopes := make(map[*ssa.Phi]*phiScope)
	var visitResp func(v ssa.Value)
	var visitBody func(v ssa.Value)

	visitBody = func(v ssa.Value) {
		if seen[v] {
			return
		}
		seen[v] = true
		bodyVals = append(bodyVals, v)
		refs := v.Referrers()
		if refs == nil {
			return
		}
		for _, r := range *refs {
			switch x := r.(type) {
			case *ssa.DebugRef:
			case *ssa.BinOp:
				// Nil checks like resp.Body != nil are safe.
				if x.Op != token.EQL && x.Op != token.NEQ {
					acq.addUnknown(x, activePhi)
				}
			case *ssa.ChangeInterface:
				if x.X == v {
					visitBody(x)
				} else {
					acq.addUnknown(x, activePhi)
				}
			case *ssa.TypeAssert:
				// go/ssa emits a discarded typeassert v.(I) as a nil check before
				// creating a bound interface method closure (e.g. resp.Body.Close).
				if !x.CommaOk && x.X == v && types.IsInterface(x.AssertedType) && types.AssignableTo(v.Type(), x.AssertedType) && (x.Referrers() == nil || len(*x.Referrers()) == 0) {
					continue
				}
				acq.addUnknown(x, activePhi)
			case *ssa.Return:
				if slices.Contains(x.Results, v) {
					acq.addTransfer(x, activePhi)
				} else {
					acq.addUnknown(x, activePhi)
				}
			case *ssa.Phi:
				scope, existed := phiScopes[x]
				if !existed {
					scope = &phiScope{phi: x, nilEdges: nilCheckEdges(x, true)}
					phiScopes[x] = scope
				}
				scope.add(v, activePhi)
				if existed {
					continue
				}
				before := activePhi
				activePhi = scope
				visitBody(x)
				activePhi = before
			case *ssa.Call:
				if x.Call.IsInvoke() && x.Call.Value == v {
					switch x.Call.Method.Name() {
					case "Close":
						acq.addRelease(x, activePhi)
						continue
					case "Read":
						continue
					}
				}
				if isSafeNonClosingBodyReader(&x.Call, v) {
					continue
				}
				acq.addUnknown(x, activePhi)
			case *ssa.Defer:
				if x.Call.IsInvoke() && x.Call.Value == v && x.Call.Method.Name() == "Close" {
					acq.addRelease(x, activePhi)
					continue
				}
				acq.addUnknown(x, activePhi)
			case *ssa.Store:
				if x.Val == v && x.Parent() == fn {
					if alloc, ok := x.Addr.(*ssa.Alloc); ok && soleAllocStore(fn, alloc) == x {
						visitBodyCell(fn, alloc, x, acq, activePhi, visitBody)
						continue
					}
				}
				acq.addUnknown(x, activePhi)
			case *ssa.MakeClosure:
				if isBoundMethod(x, v, []string{"Close"}) {
					if calls, ok := boundReleaseCalls(x); ok {
						for _, ci := range calls {
							acq.addRelease(ci, activePhi)
						}
						continue
					}
				}
				acq.addUnknown(x, activePhi)
			default:
				acq.addUnknown(r, activePhi)
			}
		}
	}

	visitResp = func(v ssa.Value) {
		if seen[v] {
			return
		}
		seen[v] = true
		refs := v.Referrers()
		if refs == nil {
			return
		}
		for _, r := range *refs {
			switch x := r.(type) {
			case *ssa.DebugRef:
			case *ssa.BinOp:
				if x.Op != token.EQL && x.Op != token.NEQ {
					acq.addUnknown(x, activePhi)
				}
			case *ssa.Return:
				if slices.Contains(x.Results, v) {
					acq.addTransfer(x, activePhi)
				} else {
					acq.addUnknown(x, activePhi)
				}
			case *ssa.Phi:
				scope, existed := phiScopes[x]
				if !existed {
					scope = &phiScope{phi: x, nilEdges: nilCheckEdges(x, true)}
					phiScopes[x] = scope
				}
				scope.add(v, activePhi)
				if existed {
					continue
				}
				before := activePhi
				activePhi = scope
				visitResp(x)
				activePhi = before
			case *ssa.FieldAddr:
				if x.X != v {
					acq.addUnknown(x, activePhi)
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
								acq.addUnknown(bx, activePhi)
							}
						default:
							acq.addUnknown(br, activePhi)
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
				acq.addUnknown(x, activePhi)
			case *ssa.Store:
				if x.Val == v && x.Parent() == fn {
					if alloc, ok := x.Addr.(*ssa.Alloc); ok && soleAllocStore(fn, alloc) == x {
						visitRespCell(fn, alloc, x, acq, activePhi, visitResp)
						continue
					}
				}
				acq.addUnknown(x, activePhi)
			default:
				acq.addUnknown(r, activePhi)
			}
		}
	}

	visitResp(resp)
	return bodyVals, respUnused
}

func visitRespCell(fn *ssa.Function, alloc *ssa.Alloc, store *ssa.Store, acq *acquisition, scope *phiScope, visitResp func(ssa.Value)) {
	refs := alloc.Referrers()
	if refs == nil {
		return
	}
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.DebugRef:
		case *ssa.Store:
			if x.Addr != alloc {
				acq.addUnknown(x, scope)
			}
		case *ssa.UnOp:
			if x.Op == token.MUL && x.X == alloc && x.Parent() == fn {
				visitResp(x)
				continue
			}
			acq.addUnknown(x, scope)
		case *ssa.MakeClosure:
			if d := soleDeferOfClosure(x); d != nil && deferClosureClosesRespBody(x, alloc) {
				acq.addRelease(d, scope)
				continue
			}
			if acq.call != nil && engine.MayPrecede(x, acq.call, nil) {
				acq.addUnknown(store, scope)
			} else {
				acq.addUnknown(x, scope)
			}
		default:
			if acq.call != nil && engine.MayPrecede(r, acq.call, nil) {
				acq.addUnknown(store, scope)
			} else {
				acq.addUnknown(r, scope)
			}
		}
	}
}

func visitBodyCell(fn *ssa.Function, alloc *ssa.Alloc, store *ssa.Store, acq *acquisition, scope *phiScope, visitBody func(ssa.Value)) {
	refs := alloc.Referrers()
	if refs == nil {
		return
	}
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.DebugRef:
		case *ssa.Store:
			if x.Addr != alloc {
				acq.addUnknown(x, scope)
			}
		case *ssa.UnOp:
			if x.Op == token.MUL && x.X == alloc && x.Parent() == fn {
				visitBody(x)
				continue
			}
			acq.addUnknown(x, scope)
		case *ssa.MakeClosure:
			if d := soleDeferOfClosure(x); d != nil && deferClosureClosesBody(x, alloc) {
				acq.addRelease(d, scope)
				continue
			}
			if acq.call != nil && engine.MayPrecede(x, acq.call, nil) {
				acq.addUnknown(store, scope)
			} else {
				acq.addUnknown(x, scope)
			}
		default:
			if acq.call != nil && engine.MayPrecede(r, acq.call, nil) {
				acq.addUnknown(store, scope)
			} else {
				acq.addUnknown(r, scope)
			}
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
	if !isObjectOutput(ptr) && !pointsTo(ptr, "net/http.Response") {
		return false
	}
	st, ok := ptr.Elem().Underlying().(*types.Struct)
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
	var edges [][2]*ssa.BasicBlock
	for _, val := range loadsOf(v) {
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

// loadsOf returns v, and the loads of a variable that then still holds v.
func loadsOf(v ssa.Value) []ssa.Value {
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
	return vals
}

func hasOtherStoreBetween(alloc *ssa.Alloc, st *ssa.Store, load *ssa.UnOp) bool {
	return allocMutatedBetween(alloc, st, load)
}

// allocMutatedBetween reports whether alloc can be modified between from and to via direct
// stores, calls receiving its address, goroutines, or non-deferred closures that write to
// the captured variable.
func allocMutatedBetween(alloc *ssa.Alloc, from, to ssa.Instruction) bool {
	if alloc.Referrers() == nil {
		return false
	}
	between := func(instr ssa.Instruction) bool {
		return engine.MayPrecede(from, instr, nil) && engine.MayPrecede(instr, to, from)
	}
	seen := make(map[ssa.Value]bool)
	var check func(v ssa.Value) bool
	check = func(v ssa.Value) bool {
		if seen[v] || v.Referrers() == nil {
			return false
		}
		seen[v] = true
		for _, r := range *v.Referrers() {
			switch x := r.(type) {
			case *ssa.DebugRef:
			case *ssa.UnOp:
				if x.Op == token.MUL && x.X == v {
					continue
				}
			case *ssa.Store:
				if x.Addr == alloc {
					if x != from && between(x) {
						return true
					}
					continue
				}
				if x.Val == v {
					if elem, ok := x.Addr.(*ssa.IndexAddr); ok {
						if arr, ok := elem.X.(*ssa.Alloc); ok && arr.Comment == "varargs" {
							if check(arr) {
								return true
							}
							continue
						}
					}
					if between(x) || engine.MayPrecede(x, to, nil) && hasCallBetween(from, to) {
						return true
					}
				}
			case *ssa.Call:
				if between(x) {
					return true
				}
			case *ssa.Defer:
				// Runs only when the function returns.
			case *ssa.Go:
				if engine.MayPrecede(x, to, nil) {
					return true
				}
			case *ssa.MakeInterface, *ssa.ChangeType, *ssa.Slice:
				if check(x.(ssa.Value)) {
					return true
				}
			case *ssa.MakeClosure:
				if closureMutatesBetween(x, v, from, to, between) {
					return true
				}
			default:
				if between(r) {
					return true
				}
			}
		}
		return false
	}
	return check(alloc)
}

func closureMutatesBetween(mc *ssa.MakeClosure, captured ssa.Value, from, to ssa.Instruction, between func(ssa.Instruction) bool) bool {
	if soleDeferOfClosure(mc) != nil {
		return false
	}
	clFn, ok := mc.Fn.(*ssa.Function)
	if !ok {
		return false
	}
	writes := false
	for i, b := range mc.Bindings {
		if b == captured && i < len(clFn.FreeVars) && freeVarCanWrite(clFn.FreeVars[i], nil) {
			writes = true
			break
		}
	}
	if !writes || !engine.MayPrecede(mc, to, nil) {
		return false
	}
	refs := mc.Referrers()
	if refs == nil {
		return false
	}
	directOnly := true
	for _, ref := range *refs {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.Call:
			if between(x) {
				return true
			}
			if x.Call.Value != mc {
				directOnly = false
			}
		case *ssa.Defer:
			if x.Call.Value != mc {
				directOnly = false
			}
		case *ssa.Go:
			if engine.MayPrecede(x, to, nil) {
				return true
			}
		default:
			directOnly = false
		}
	}
	return !directOnly && hasCallBetween(from, to)
}

func freeVarCanWrite(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] || v.Referrers() == nil {
		return false
	}
	if seen == nil {
		seen = make(map[ssa.Value]bool)
	}
	seen[v] = true
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if x.Op != token.MUL || x.X != v {
				return true
			}
		case *ssa.MakeClosure:
			if clFn, ok := x.Fn.(*ssa.Function); ok {
				for i, b := range x.Bindings {
					if b == v && i < len(clFn.FreeVars) && freeVarCanWrite(clFn.FreeVars[i], seen) {
						return true
					}
				}
			}
		default:
			return true
		}
	}
	return false
}

func hasCallBetween(from, to ssa.Instruction) bool {
	for _, b := range to.Parent().Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			if _, builtin := call.Call.Value.(*ssa.Builtin); builtin {
				continue
			}
			if engine.MayPrecede(from, call, nil) && engine.MayPrecede(call, to, from) {
				return true
			}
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
