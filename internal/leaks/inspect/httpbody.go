package inspect

import (
	"go/token"
	"go/types"
	"net/http"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// GivesResponse reports whether call sends an HTTP request and gives the response to its
// caller. The call can be of a helper of the package.
func (c *Checker) GivesResponse(call *ssa.Call) bool {
	if IsHTTPResponseCall(&call.Call) {
		if call.Call.IsInvoke() {
			return !c.answersItself(call.Call.Value)
		}
		return len(call.Call.Args) == 0 || !c.answersItself(call.Call.Args[0])
	}
	if c.GetsObject(&call.Call) {
		return true
	}
	fn := call.Call.StaticCallee()
	if fn == nil || slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
		return isHeadMethod(arg) || IsRequest(arg.Type()) && IsHeadRequest(arg)
	}) {
		return false
	}
	h := c.HelperOf(fn)
	return h != nil && h.resource == nil
}

// GetsObject reports whether call gets an object from S3. The body of the output is the
// body of the HTTP response. The code often calls an interface, which a test can implement.
func (c *Checker) GetsObject(call *ssa.CallCommon) bool {
	callee, results := engine.CalleeOf(call), call.Signature().Results()
	return callee != nil && (call.IsInvoke() || callee.Pkg() != c.Pass.Pkg) && strings.HasPrefix(callee.Name(), "GetObject") &&
		results.Len() == 2 && isObjectOutput(results.At(0).Type()) && IsError(results.At(1).Type())
}

// isObjectOutput reports whether t points to the output of the operation GetObject of S3.
func isObjectOutput(t types.Type) bool {
	return engine.PointsTo(t, "github.com/aws/aws-sdk-go/service/s3.GetObjectOutput", "github.com/aws/aws-sdk-go-v2/service/s3.GetObjectOutput")
}

// Pointee returns the name of the type that t points to, or "".
func Pointee(t types.Type) string {
	ptr, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return ""
	}
	return types.TypeString(types.Unalias(ptr.Elem()), nil)
}

// IsHTTPResponseCall reports whether common is a call of net/http that sends a request and gives a response with a body.
func IsHTTPResponseCall(common *ssa.CallCommon) bool {
	if common.IsInvoke() {
		if common.Method == nil || common.Method.Name() != "RoundTrip" || len(common.Args) < 1 {
			return false
		}
		if !engine.IsNamed(common.Value.Type(), "net/http", "RoundTripper") {
			return false
		}
		return !IsHeadRequest(common.Args[0])
	}
	callee := common.StaticCallee()
	if callee == nil {
		return false
	}
	obj, _ := callee.Object().(*types.Func)
	if engine.FuncIs(obj, "net/http.Get", "net/http.Post", "net/http.PostForm",
		"(*net/http.Client).Get", "(*net/http.Client).Post", "(*net/http.Client).PostForm") {
		return true
	}
	return engine.FuncIs(obj, "(*net/http.Client).Do", "(*net/http.Transport).RoundTrip") &&
		len(common.Args) >= 2 && !IsHeadRequest(common.Args[1])
}

// IsHeadRequest reports whether req can be a request with the method "HEAD":
// its response has no body. The search goes through the functions that take a
// request and return it, such as Request.WithContext, or a helper that checks
// the error of http.NewRequest.
func IsHeadRequest(req ssa.Value) bool {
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
			if i := slices.IndexFunc(x.Call.Args, func(arg ssa.Value) bool { return IsString(arg.Type()) }); i >= 0 && isHeadMethod(x.Call.Args[i]) {
				return true
			}
			return slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool { return IsRequest(arg.Type()) && head(arg) })
		}
		return false
	}
	return head(req)
}

// storesHeadMethod reports whether the function assigns "HEAD" to the field
// Method of the request v.
func storesHeadMethod(v ssa.Value) bool {
	if v.Referrers() == nil || !IsRequest(v.Type()) {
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
	text, ok := StringConst(v)
	return ok && text == "HEAD"
}

// IsRequest reports whether t is *http.Request.
func IsRequest(t types.Type) bool {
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
func (c *Checker) answersItself(transport ssa.Value) bool {
	return c.answersItselfDepth(transport, 0)
}

func (c *Checker) answersItselfDepth(transport ssa.Value, depth int) bool {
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
			if callee == nil || callee.Pkg != c.Prog.SSA.Pkg || len(callee.Blocks) == 0 {
				return slices.ContainsFunc(x.Call.Args, wrapsLiteral)
			}
			found := false
			for _, v := range engine.NonNilResults(callee, 0) {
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
					if !ok || !engine.PointsTo(store.Val.Type(), "net/http.Response") {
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
func (c *Checker) isOwnType(t types.Type) bool {
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	return ok && named.Obj().Pkg() == c.Pass.Pkg
}

// InspectHTTPResp traces resp and resp.Body within fn, recording releases,
// transfers, and unknown escaping uses on acq.
func InspectHTTPResp(fn *ssa.Function, resp ssa.Value, acq *Acquisition) (bodyVals []ssa.Value, respUnused bool) {
	return inspectResponse(resp, acq, responseSearch{callers: []*ssa.Function{fn}})
}

// responseSearch tells where inspectResponse looks.
type responseSearch struct {
	callers []*ssa.Function // the function to examine is the last one; the others are the functions that call it
	inSlice bool            // the value is an element of a slice
	isBody  bool            // the value is the body, and not the response
}

// helperCall records in acq what x, a call or a defer statement that gets v, does with v: a response, or its body if isBody is true. It follows only a function of
// the same package. A function that possibly reads a part of the body is unknown, because it can read the body to its end.
func (s responseSearch) helperCall(x ssa.CallInstruction, v ssa.Value, isBody bool, acq *Acquisition, scope *phiScope) {
	callee := x.Common().StaticCallee()
	if callee == nil || len(callee.Blocks) == 0 || callee.Pkg != s.callers[0].Pkg || len(s.callers) > maxHelperDepth || slices.Contains(s.callers, callee) {
		acq.AddUnknown(x, scope)
		return
	}
	effect := helperBorrow
	for i, arg := range x.Common().Args {
		if arg != v {
			continue
		}
		param := Acquisition{Value: callee.Params[i]}
		bodies, _ := inspectResponse(param.Value, &param, responseSearch{callers: append(slices.Clip(s.callers), callee), isBody: isBody})
		reads := false
		for _, body := range bodies {
			param.Nothing = append(param.Nothing, NilCheckEdges(body, true)...)
			reads = reads || slices.ContainsFunc(*body.Referrers(), func(ref ssa.Instruction) bool {
				_, ok := ref.(ssa.CallInstruction)
				return ok
			})
		}
		switch param.effectIn(callee, x, reads) {
		case helperUnknown:
			acq.AddUnknown(x, scope)
			return
		case helperRelease:
			effect = helperRelease
		}
	}
	switch {
	case effect == helperRelease:
		acq.AddRelease(x, scope)
	case isBody || canTellNoBody(callee):
		acq.AddUnknown(x, scope)
	}
}

// canTellNoBody reports whether fn, a function that gets a response, can tell its caller, with a result or through a pointer, that there is no
// body to close:
//
//	func isEmpty(resp *http.Response) bool { return resp.StatusCode == http.StatusNoContent }
//
// It is false only if fn does not compare the response with nil, and uses only its headers and its status, but not to find a status without a body.
func canTellNoBody(fn *ssa.Function) bool {
	isResponse := func(t types.Type) bool { return engine.PointsTo(t, "net/http.Response") || isObjectOutput(t) }
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.BinOp:
			return isResponse(x.X.Type())
		case *ssa.FieldAddr:
			if !isResponse(x.X.Type()) {
				return false
			}
			field, ok := engine.FieldVar(x)
			if !ok {
				return true
			}
			switch field.Name() {
			case "Header", "Status":
				return false
			case "StatusCode":
				return slices.ContainsFunc(*x.Referrers(), canFindEmptyStatus)
			}
			return true
		}
		return false
	})
}

// canFindEmptyStatus reports whether use, which loads the status of a response, gives it to code that can look for a status without a body: 204
// or 304. Two comparisons with the numbers next to it also find it, as in code > 203 && code < 205. A message, a comparison with a different
// constant, and the class of the status, as in resp.StatusCode/100 != 2, do not. But other arithmetic does. The client gives only one status below 200 to the code: 101,
// whose body is the connection.
func canFindEmptyStatus(use ssa.Instruction) bool {
	load, ok := use.(*ssa.UnOp)
	return !ok || slices.ContainsFunc(*load.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.MakeInterface:
			return false
		case *ssa.BinOp:
			n, known := IntConst(x.Y)
			isNear := func(status int64) bool { return status-1 <= n && n <= status+1 }
			if x.Op == token.QUO {
				return n != 100
			}
			isComparison := IsBasic(x.Type(), types.IsBoolean)
			return !known || !isComparison || isNear(http.StatusNoContent) || isNear(http.StatusNotModified)
		case *ssa.Call:
			return !engine.SSAFuncIs(x.Call.StaticCallee(), "net/http.StatusText")
		}
		return true
	})
}

// responseStaysInSlice reports whether store only puts a response into a slice of fn, and no code uses the body of an element.
func responseStaysInSlice(fn *ssa.Function, store *ssa.Store) bool {
	elements, private := elementsOfSlice(store)
	return private && !slices.ContainsFunc(elements, func(element ssa.Value) bool {
		acq := Acquisition{}
		bodies, _ := inspectResponse(element, &acq, responseSearch{callers: []*ssa.Function{fn}, inSlice: true})
		return len(bodies)+len(acq.Releases)+len(acq.Transfers)+len(acq.Unknowns) > 0
	})
}

// inspectResponse is InspectHTTPResp for the function and the kind of value that search tells.
func inspectResponse(resp ssa.Value, acq *Acquisition, search responseSearch) (bodyVals []ssa.Value, respUnused bool) {
	fn := search.callers[len(search.callers)-1]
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
	visitPhi := func(x *ssa.Phi, v ssa.Value, visit func(ssa.Value)) {
		scope, existed := phiScopes[x]
		if !existed {
			scope = &phiScope{phi: x, nilEdges: NilCheckEdges(x, true)}
			phiScopes[x] = scope
		}
		scope.add(v, activePhi)
		if existed {
			return
		}
		before := activePhi
		activePhi = scope
		visit(x)
		activePhi = before
	}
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
					acq.AddUnknown(x, activePhi)
				}
			case *ssa.ChangeInterface:
				if x.X == v {
					visitBody(x)
				} else {
					acq.AddUnknown(x, activePhi)
				}
			case *ssa.TypeAssert:
				// go/ssa emits a discarded typeassert v.(I) as a nil check before
				// creating a bound interface method closure (e.g. resp.Body.Close).
				if !x.CommaOk && x.X == v && types.IsInterface(x.AssertedType) && types.AssignableTo(v.Type(), x.AssertedType) && (x.Referrers() == nil || len(*x.Referrers()) == 0) {
					continue
				}
				acq.AddUnknown(x, activePhi)
			case *ssa.Return:
				if slices.Contains(x.Results, v) {
					acq.addTransfer(x, activePhi)
				} else {
					acq.AddUnknown(x, activePhi)
				}
			case *ssa.Phi:
				visitPhi(x, v, visitBody)
			case *ssa.Call:
				if x.Call.IsInvoke() && x.Call.Value == v {
					switch x.Call.Method.Name() {
					case "Close":
						acq.AddRelease(x, activePhi)
						continue
					case "Read":
						continue
					}
				}
				if IsSafeNonClosingBodyReader(&x.Call) {
					if always, err := endsBody(x); always {
						acq.AddRelease(x, activePhi)
					} else if err != nil && activePhi == nil {
						acq.Nothing = append(acq.Nothing, NilCheckEdges(err, true)...)
					}
					continue
				}
				search.helperCall(x, v, true, acq, activePhi)
			case *ssa.Defer:
				if x.Call.IsInvoke() && x.Call.Value == v && x.Call.Method.Name() == "Close" {
					acq.AddRelease(x, activePhi)
					continue
				}
				search.helperCall(x, v, true, acq, activePhi)
			case *ssa.Store:
				if x.Val == v && x.Parent() == fn {
					if alloc, ok := x.Addr.(*ssa.Alloc); ok && SoleAllocStore(fn, alloc) == x {
						visitCell(fn, alloc, x, acq, activePhi, visitBody)
						continue
					}
				}
				acq.AddUnknown(x, activePhi)
			case *ssa.MakeClosure:
				if isBoundMethod(x, v, []string{"Close"}) {
					if calls, ok := boundReleaseCalls(x); ok {
						for _, ci := range calls {
							acq.AddRelease(ci, activePhi)
						}
						continue
					}
				}
				acq.AddUnknown(x, activePhi)
			default:
				acq.AddUnknown(r, activePhi)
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
					acq.AddUnknown(x, activePhi)
				}
			case *ssa.Return:
				if slices.Contains(x.Results, v) {
					acq.addTransfer(x, activePhi)
				} else {
					acq.AddUnknown(x, activePhi)
				}
			case *ssa.Phi:
				visitPhi(x, v, visitResp)
			case *ssa.FieldAddr:
				if x.X != v {
					acq.AddUnknown(x, activePhi)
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
								acq.AddUnknown(bx, activePhi)
							}
						default:
							acq.AddUnknown(br, activePhi)
						}
					}
				}
				// Accessing other fields of http.Response (StatusCode, Header, etc.)
				// does not close or escape Body.
			case *ssa.Call:
				if !x.Call.IsInvoke() && len(x.Call.Args) > 0 && x.Call.Args[0] == v {
					if IsSafeHTTPResponseMethod(&x.Call) {
						continue
					}
				}
				search.helperCall(x, v, false, acq, activePhi)
			case *ssa.Defer:
				search.helperCall(x, v, false, acq, activePhi)
			case *ssa.Store:
				if x.Val == v && !search.inSlice && responseStaysInSlice(fn, x) {
					continue
				}
				if x.Val == v && x.Parent() == fn {
					if alloc, ok := x.Addr.(*ssa.Alloc); ok && SoleAllocStore(fn, alloc) == x {
						visitCell(fn, alloc, x, acq, activePhi, visitResp)
						continue
					}
				}
				acq.AddUnknown(x, activePhi)
			default:
				acq.AddUnknown(r, activePhi)
			}
		}
	}

	if search.isBody {
		visitBody(resp)
	} else {
		visitResp(resp)
	}
	return bodyVals, respUnused
}

func visitCell(fn *ssa.Function, alloc *ssa.Alloc, store *ssa.Store, acq *Acquisition, scope *phiScope, visit func(ssa.Value)) {
	refs := alloc.Referrers()
	if refs == nil {
		return
	}
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.DebugRef:
		case *ssa.Store:
			if x.Addr != alloc {
				acq.AddUnknown(x, scope)
			}
		case *ssa.UnOp:
			if x.Op == token.MUL && x.X == alloc && x.Parent() == fn {
				visit(x)
				continue
			}
			acq.AddUnknown(x, scope)
		case *ssa.MakeClosure:
			if d, ok := SoleCallOf(x).(*ssa.Defer); ok && deferClosureCloses(x, alloc) {
				acq.AddRelease(d, scope)
				continue
			}
			if acq.Call != nil && engine.MayPrecede(x, acq.Call, nil) {
				acq.AddUnknown(store, scope)
			} else {
				acq.AddUnknown(x, scope)
			}
		default:
			if acq.Call != nil && engine.MayPrecede(r, acq.Call, nil) {
				acq.AddUnknown(store, scope)
			} else {
				acq.AddUnknown(r, scope)
			}
		}
	}
}

// SoleCallOf returns the single call, defer, or go statement that invokes
// closure, or nil if closure has any other non-debug referrer.
func SoleCallOf(closure *ssa.MakeClosure) ssa.CallInstruction {
	refs := closure.Referrers()
	if refs == nil {
		return nil
	}
	var call ssa.CallInstruction
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.DebugRef:
		case ssa.CallInstruction:
			if x.Common().Value != closure || call != nil {
				return nil
			}
			call = x
		default:
			return nil
		}
	}
	return call
}

// deferClosureCloses reports whether closure mc (used as a defer) invokes Close()
// on the captured resp.Body alloc, or on resp.Body for the captured resp alloc.
func deferClosureCloses(mc *ssa.MakeClosure, alloc *ssa.Alloc) bool {
	clFn, ok := mc.Fn.(*ssa.Function)
	if !ok {
		return false
	}
	fvIdx := slices.Index(mc.Bindings, ssa.Value(alloc))
	if fvIdx < 0 || fvIdx >= len(clFn.FreeVars) {
		return false
	}
	fv := clFn.FreeVars[fvIdx]
	return engine.AnyInstr(clFn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || !call.Call.IsInvoke() || call.Call.Method.Name() != "Close" {
			return false
		}
		load, ok := call.Call.Value.(*ssa.UnOp)
		if !ok || load.Op != token.MUL {
			return false
		}
		if fa, ok := load.X.(*ssa.FieldAddr); ok && isHTTPResponseBodyField(fa) {
			load, ok = fa.X.(*ssa.UnOp)
			if !ok || load.Op != token.MUL {
				return false
			}
		}
		return load.X == fv
	})
}

// IsResponseBody reports whether address is the one of the field Body of an HTTP response, or of an object that the code gets from S3.
func IsResponseBody(address ssa.Value) bool {
	field, ok := address.(*ssa.FieldAddr)
	return ok && isHTTPResponseBodyField(field)
}

func isHTTPResponseBodyField(fa *ssa.FieldAddr) bool {
	field, ok := engine.FieldVar(fa)
	return ok && field.Name() == "Body" && (isObjectOutput(fa.X.Type()) || engine.PointsTo(fa.X.Type(), "net/http.Response"))
}

func IsSafeHTTPResponseMethod(common *ssa.CallCommon) bool {
	callee := common.StaticCallee()
	if callee == nil {
		return false
	}
	obj, _ := callee.Object().(*types.Func)
	return engine.FuncIs(obj, "(*net/http.Response).Cookies", "(*net/http.Response).Location", "(*net/http.Response).ProtoAtLeast")
}

var safeNonClosingBodyReaders = engine.NewFuncSet(map[string]string{
	"io":        "ReadAll Copy CopyN CopyBuffer ReadFull ReadAtLeast LimitReader",
	"io/ioutil": "ReadAll",
	"encoding/json encoding/xml encoding/csv": "NewDecoder NewReader",
	"bufio": "NewReader NewReaderSize NewScanner",
})

// IsSafeNonClosingBodyReader reports whether common is a known stdlib function
// that reads from body without closing it.
func IsSafeNonClosingBodyReader(common *ssa.CallCommon) bool {
	return !common.IsInvoke() && safeNonClosingBodyReaders.HasSSAFunc(common.StaticCallee())
}

// endsBody examines a call that reads the body of a response. always is true if the call reads the body to its end, or gets an error from it:
// in the two cases, net/http releases the connection. An io.Copy to a writer that can fail reads the complete body only if its result err is
// nil: also a method ReadFrom of the writer must read to the end, or give an error. For each other call, err is nil.
//
// After an error in the compressed data that the transport decodes, the connection stays open. The rule does not report this.
func endsBody(call *ssa.Call) (always bool, err ssa.Value) {
	callee := call.Call.StaticCallee()
	if readsAll.HasSSAFunc(callee) {
		return true, nil
	}
	if !engine.SSAFuncIs(callee, "io.Copy", "io.CopyBuffer") {
		return false, nil
	}
	writer := MadeFrom(call.Call.Args[0])
	if load, ok := writer.(*ssa.UnOp); ok {
		if global, ok := load.X.(*ssa.Global); ok && global.Pkg != nil && global.Pkg.Pkg.Path() == "io" && global.Name() == "Discard" {
			return true, nil
		}
	}
	if engine.PointsTo(writer.Type(), "bytes.Buffer", "strings.Builder") {
		return true, nil
	}
	if failed := Acquired(call).Err; failed != nil {
		return false, failed
	}
	return false, nil
}

// EqualEdges returns the CFG edges where v is compared equal (equal=true) or
// not equal (equal=false) to a value that match accepts.
func EqualEdges(v ssa.Value, equal bool, match func(ssa.Value) bool) []Edge {
	refs := v.Referrers()
	if refs == nil {
		return nil
	}
	var edges []Edge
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
		if !match(other) {
			continue
		}
		for _, cr := range *cmp.Referrers() {
			ifInstr, ok := cr.(*ssa.If)
			if !ok || ifInstr.Cond != cmp || len(ifInstr.Block().Succs) != 2 {
				continue
			}
			// Succs[0] is true branch, Succs[1] is false branch.
			if (cmp.Op == token.EQL) == equal {
				edges = append(edges, Edge{ifInstr.Block(), ifInstr.Block().Succs[0]})
			} else {
				edges = append(edges, Edge{ifInstr.Block(), ifInstr.Block().Succs[1]})
			}
		}
	}
	return edges
}

// NilCheckEdges returns the CFG edges where v is known to be nil (wantNil=true)
// or non-nil (wantNil=false) from `if v == nil` / `if v != nil` checks.
// Also follows v stored into a local Alloc (such as a named return `err`) to
// loads dominated by that store with no intervening store to the alloc, and to
// a function literal that examines it; see closureNilEdges.
func NilCheckEdges(v ssa.Value, wantNil bool) []Edge {
	var edges []Edge
	for _, val := range LoadsOf(v) {
		edges = append(edges, EqualEdges(val, wantNil, engine.IsNilConst)...)
	}
	return append(edges, closureNilEdges(v, wantNil)...)
}

// LoadsOf returns v, and the loads of a variable that then still holds v.
func LoadsOf(v ssa.Value) []ssa.Value {
	vals := []ssa.Value{v}
	if refs := v.Referrers(); refs != nil {
		for _, r := range *refs {
			st, ok := r.(*ssa.Store)
			if !ok || st.Val != v {
				continue
			}
			variable := st.Addr
			switch variable.(type) {
			case *ssa.Alloc, *ssa.FreeVar:
			default:
				continue
			}
			for _, ar := range *variable.Referrers() {
				load, ok := ar.(*ssa.UnOp)
				if !ok || load.Op != token.MUL || load.X != variable || load.Parent() != st.Parent() {
					continue
				}
				if fv, ok := variable.(*ssa.FreeVar); ok && writtenElsewhere(fv, nil) && hasCallBetween(st, load) {
					continue // the call can run the other function that sets the variable
				}
				if engine.Dominates(st, load) && !hasOtherStoreBetween(variable, st, load) {
					vals = append(vals, load)
				}
			}
		}
	}
	return vals
}

// writtenElsewhere reports whether a different function literal can set the variable that fv captures. except is the
// literal of an inner variable, or nil.
func writtenElsewhere(fv *ssa.FreeVar, except *ssa.Function) bool {
	fn := fv.Parent()
	return slices.ContainsFunc(*fn.Referrers(), func(ref ssa.Instruction) bool {
		mc, ok := ref.(*ssa.MakeClosure)
		if !ok || mc.Fn != fn {
			return false
		}
		cell := mc.Bindings[slices.Index(fn.FreeVars, fv)]
		if outer, ok := cell.(*ssa.FreeVar); ok && writtenElsewhere(outer, fn) {
			return true
		}
		return slices.ContainsFunc(*cell.Referrers(), func(ref ssa.Instruction) bool {
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.UnOp:
				return false
			case *ssa.Store:
				return x.Val == cell
			case *ssa.MakeClosure:
				lit := x.Fn.(*ssa.Function)
				i := slices.Index(x.Bindings, cell)
				return lit != fn && lit != except && i >= 0 && freeVarCanWrite(lit.FreeVars[i], nil)
			}
			return true
		})
	})
}

func hasOtherStoreBetween(variable ssa.Value, st *ssa.Store, load *ssa.UnOp) bool {
	return AllocMutatedBetween(variable, st, load)
}

// AllocMutatedBetween reports whether the variable with the address alloc can be modified between from and to via direct
// stores, calls receiving its address, goroutines, or non-deferred closures that write to
// the captured variable.
func AllocMutatedBetween(alloc ssa.Value, from, to ssa.Instruction) bool {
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
	if _, ok := SoleCallOf(mc).(*ssa.Defer); ok {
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
