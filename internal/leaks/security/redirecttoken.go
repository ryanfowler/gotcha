package security

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// namesRemovedHeader matches the headers with a secret that the HTTP client removes for a different host.
	namesRemovedHeader = inspect.NameWords{Is: inspect.Words("Authorization Cookie")}
	addsCookie         = engine.NewFuncSet(map[string]string{"(*net/http.Request)": "AddCookie"})
	copiesHeader       = engine.NewFuncSet(map[string]string{"(net/http.Header)": "Clone"})
	deletesHeader      = engine.NewFuncSet(map[string]string{"(net/http.Header)": "Del"})
	getsHeader         = engine.NewFuncSet(map[string]string{"(net/http.Header)": "Get Values"})
	// keepsRequest matches the methods of a request that cannot examine its host.
	keepsRequest = engine.NewFuncSet(map[string]string{"(*net/http.Request)": "SetBasicAuth AddCookie Context UserAgent Cookies Cookie"})
)

// CheckRedirectTokens reports a function for the field CheckRedirect of http.Client that adds a token to the request of
// each redirect:
//
//	CheckRedirect: func(req *http.Request, via []*http.Request) error {
//		req.Header.Set("Authorization", via[0].Header.Get("Authorization"))
//		return nil
//	}
//
// The client itself keeps the header for the same host, and removes it for a different host.
func CheckRedirectTokens(c *inspect.Checker) {
	var policies []redirectPolicy
	sendsSecret := false
	c.EachInstr(func(fn *ssa.Function, instr ssa.Instruction) {
		if instr == fn.Blocks[0].Instrs[0] {
			if policy, ok := redirectPolicyOf(fn); ok && !isForTests(c, fn, fn.Pos()) {
				policies = append(policies, policy)
				return
			}
		}
		if call, ok := instr.(*ssa.Call); ok && !sendsSecret && !isRedirectPolicy(fn) {
			sendsSecret = addsSecret(call)
		}
	})
	for _, policy := range policies {
		added, all := policy.findToken()
		if added == nil || all && !sendsSecret || !policy.follows(added) || policy.selectsHost() || isOptional(added) || isOnlyCalled(c, policy.fn) || policy.usesSocketFile() || redirectsUpload(c) {
			continue
		}
		msg := "this function adds the token to the request of each redirect, also for a different host, but the HTTP client removes it there; remove this code, or compare the host of req.URL first"
		if all {
			msg = "this function copies all headers to the request of each redirect, also the token for a different host, but the HTTP client removes it there; remove this code, because the client copies the other headers"
		}
		c.Emit(policy.fn, report.RuleTokenFollowsRedirect, added.Pos(), engine.Frame(policy.fn).RelString(c.Pass.Pkg),
			"a redirect sends the token to a different host", msg,
			[]report.Evidence{{Pos: added.Pos(), Label: "the function adds the token here"}})
	}
}

// addsSecret reports whether call adds a secret, which the client removes for a different host, to a request.
func addsSecret(call *ssa.Call) bool {
	callee := engine.CalleeOf(&call.Call)
	if setsRequestHeader.HasFunc(callee) {
		_, constant := inspect.StringConst(call.Call.Args[2])
		return !constant && namesRemovedHeader.Matches(inspect.ConstantKey(call))
	}
	return setsPassword.HasFunc(callee) || addsCookie.HasFunc(callee)
}

// A redirectPolicy is a function for the field CheckRedirect of http.Client.
type redirectPolicy struct {
	fn   *ssa.Function
	next *ssa.Parameter // the request of the redirect
	via  *ssa.Parameter // the earlier requests
}

// isOnlyCalled reports whether the program calls fn, but never uses it as a value, for example for the field CheckRedirect.
func isOnlyCalled(c *inspect.Checker, fn *ssa.Function) bool {
	uses := c.FindCallers()[fn]
	return len(uses) > 0 && !slices.ContainsFunc(uses, func(use ssa.Instruction) bool {
		call, ok := use.(ssa.CallInstruction)
		return !ok || call.Common().StaticCallee() != fn
	})
}

func isRedirectPolicy(fn *ssa.Function) bool {
	_, ok := redirectPolicyOf(fn)
	return ok
}

func redirectPolicyOf(fn *ssa.Function) (redirectPolicy, bool) {
	params, results := fn.Signature.Params(), fn.Signature.Results()
	if params.Len() != 2 || results.Len() != 1 || !inspect.IsError(results.At(0).Type()) || len(fn.Params) < 2 {
		return redirectPolicy{}, false
	}
	requests, ok := params.At(1).Type().Underlying().(*types.Slice)
	if !ok || !engine.TypeIs(params.At(0).Type(), "*net/http.Request") || !engine.TypeIs(requests.Elem(), "*net/http.Request") {
		return redirectPolicy{}, false
	}
	return redirectPolicy{fn: fn, next: fn.Params[len(fn.Params)-2], via: fn.Params[len(fn.Params)-1]}, true
}

// findToken returns the instruction that adds a token to the next request, or nil if there is none. all reports whether
// it copies all headers of an earlier request.
func (p redirectPolicy) findToken() (added ssa.Instruction, all bool) {
	for _, b := range p.fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Call:
				callee := engine.CalleeOf(&x.Call)
				switch {
				case deletesHeader.HasFunc(callee) && namesRemovedHeader.Matches(inspect.ConstantKey(x)):
					return nil, false
				case setsPassword.HasFunc(callee) && engine.Origin(x.Call.Args[0]) == p.next:
					added, all = x, false
				case setsRequestHeader.HasFunc(callee) && p.isNextHeader(x.Call.Args[0]):
					if p.isToken(x.Call.Args[1], x.Call.Args[2]) {
						added, all = x, false
					} else if added == nil && p.isEachKey(x.Call.Args[1]) {
						added, all = x, true
					}
				}
			case *ssa.MapUpdate:
				if p.isNextHeader(x.Map) {
					if p.isToken(x.Key, x.Value) {
						added, all = x, false
					} else if added == nil && p.isEachKey(x.Key) {
						added, all = x, true
					}
				}
			case *ssa.Store:
				field, object := readField(x.Addr)
				if added == nil && field != nil && field.Name() == "Header" && engine.Origin(object) == p.next && p.isEarlierHeader(x.Val) {
					added, all = x, true
				}
			}
		}
	}
	return added, all
}

// isToken reports whether value, for the header key, is a secret that is not constant.
func (p redirectPolicy) isToken(key, value ssa.Value) bool {
	name, _ := inspect.StringConst(key)
	_, constant := inspect.StringConst(value)
	if strings.EqualFold(name, "Cookie") { // a cookie is often only a setting, such as a language
		call := resultOf(value)
		return call != nil && getsHeader.HasFunc(engine.CalleeOf(&call.Call))
	}
	return namesRemovedHeader.Matches(name) && !constant
}

// headerOwner returns the request whose field Header is v, or nil.
func headerOwner(v ssa.Value) ssa.Value {
	if load, ok := engine.Origin(v).(*ssa.UnOp); ok && load.Op == token.MUL {
		if field, object := readField(load.X); field != nil && field.Name() == "Header" && engine.TypeIs(object.Type(), "*net/http.Request") {
			return engine.Origin(object)
		}
	}
	return nil
}

func (p redirectPolicy) isNextHeader(v ssa.Value) bool { return headerOwner(v) == p.next }

// isEarlierHeader reports whether v is the header of an earlier request, or a copy of it.
func (p redirectPolicy) isEarlierHeader(v ssa.Value) bool {
	if call := resultOf(v); call != nil && copiesHeader.HasFunc(engine.CalleeOf(&call.Call)) {
		v = call.Call.Args[0]
	}
	load, ok := headerOwner(v).(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	element, ok := load.X.(*ssa.IndexAddr)
	return ok && engine.Origin(element.X) == p.via
}

// isEachKey reports whether key is each key of the header of an earlier request, and the function does not select some of
// the keys.
func (p redirectPolicy) isEachKey(key ssa.Value) bool {
	entry, ok := engine.Origin(key).(*ssa.Extract)
	if !ok {
		return false
	}
	next, ok := entry.Tuple.(*ssa.Next)
	if !ok {
		return false
	}
	iterator, ok := next.Iter.(*ssa.Range)
	return ok && p.isEarlierHeader(iterator.X) && !slices.ContainsFunc(*entry.Referrers(), selectsKey)
}

// selectsKey reports whether use, which uses the key of a header, can skip the key of a secret.
func selectsKey(use ssa.Instruction) bool {
	switch x := use.(type) {
	case *ssa.BinOp:
		for _, side := range []ssa.Value{x.X, x.Y} {
			if name, ok := inspect.StringConst(side); ok {
				return !strings.EqualFold(name, "Referer") && !strings.EqualFold(name, "Host")
			}
		}
		return true
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		return !setsRequestHeader.HasFunc(callee) && !getsHeader.HasFunc(callee)
	case *ssa.Lookup, *ssa.MapUpdate, *ssa.DebugRef:
		return false
	}
	return true
}

// follows reports whether the client can follow the redirect after added: the function then returns nil.
func (p redirectPolicy) follows(added ssa.Instruction) bool {
	return slices.ContainsFunc(p.fn.Blocks, func(b *ssa.BasicBlock) bool {
		end, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		return ok && canBeNil(end.Results[0], 0) &&
			engine.Reaches(added, end, func(ssa.Instruction) bool { return false }, nil)
	})
}

// canBeNil reports whether the result err of a function is possibly nil.
func canBeNil(err ssa.Value, depth int) bool {
	if depth == inspect.MaxTextSteps {
		return false
	}
	switch x := err.(type) {
	case *ssa.Const:
		return true
	case *ssa.Phi:
		return slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return canBeNil(edge, depth+1) })
	case *ssa.Call, *ssa.Extract:
		return true
	}
	return false
}

// selectsHost reports whether the function possibly examines the address of the redirect. It then uses the address, or gives
// one of the requests to different code.
func (p redirectPolicy) selectsHost() bool {
	for _, b := range p.fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.FieldAddr:
				field, _ := engine.FieldVar(x)
				if engine.Origin(x.X) == p.next && (field.Name() == "URL" && !readsOnlyScheme(x) || field.Name() == "Host" || field.Name() == "Response") {
					return true
				}
			case *ssa.MakeClosure, *ssa.MakeInterface, *ssa.Store, *ssa.Return, *ssa.Send:
				if p.usesRequest(instr) {
					return true
				}
			case ssa.CallInstruction:
				if !keepsRequest.HasFunc(engine.CalleeOf(x.Common())) && !inspect.IsBuiltin(x.Common(), "len") && p.usesRequest(instr) {
					return true
				}
			}
		}
	}
	return false
}

// usesRequest reports whether an operand of instr is the next request or the list of the earlier requests.
func (p redirectPolicy) usesRequest(instr ssa.Instruction) bool {
	return slices.ContainsFunc(instr.Operands(nil), func(operand *ssa.Value) bool {
		if *operand == nil {
			return false
		}
		v := engine.Origin(*operand)
		return v == p.next || v == p.via
	})
}

// readsOnlyScheme reports whether the code reads only the field Scheme of address, a field URL.
func readsOnlyScheme(address *ssa.FieldAddr) bool {
	return !slices.ContainsFunc(*address.Referrers(), func(ref ssa.Instruction) bool {
		load, ok := ref.(*ssa.UnOp)
		return !ok || slices.ContainsFunc(*load.Referrers(), func(use ssa.Instruction) bool {
			field, ok := use.(*ssa.FieldAddr)
			if !ok {
				return true
			}
			name, _ := engine.FieldVar(field)
			return name.Name() != "Scheme"
		})
	})
}

// isOptional reports whether a setting of the program, a variable or a field with a bool, permits instr.
func isOptional(instr ssa.Instruction) bool {
	for b := instr.Block(); b.Idom() != nil; b = b.Idom() {
		branch, ok := b.Idom().Instrs[len(b.Idom().Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		cond := branch.Cond
		if not, ok := cond.(*ssa.UnOp); ok && not.Op == token.NOT {
			cond = not.X
		}
		switch x := engine.Origin(cond).(type) {
		case *ssa.UnOp:
			if x.Op == token.MUL {
				return true
			}
		case *ssa.Parameter, *ssa.FreeVar:
			return true
		}
	}
	return false
}

// redirectsUpload reports whether the package uses the stream load of Doris or StarRocks. The server there sends each upload
// to a different server of the cluster, which needs the password.
func redirectsUpload(c *inspect.Checker) bool {
	return slices.ContainsFunc(c.FuncsAndInit(), func(fn *ssa.Function) bool {
		return usesText(fn, func(text string) bool { return strings.Contains(text, "_stream_load") })
	})
}

// usesSocketFile reports whether the function that makes the client connects to a Unix socket. A redirect cannot change the
// server then.
func (p redirectPolicy) usesSocketFile() bool {
	maker := p.fn.Parent()
	if maker == nil {
		return false
	}
	isUnix := func(text string) bool { return text == "unix" }
	return usesText(maker, isUnix) || slices.ContainsFunc(maker.AnonFuncs, func(fn *ssa.Function) bool { return usesText(fn, isUnix) })
}

// usesText reports whether matches is true for a constant text in fn.
func usesText(fn *ssa.Function, matches func(string) bool) bool {
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			return slices.ContainsFunc(instr.Operands(nil), func(operand *ssa.Value) bool {
				text, ok := inspect.StringConst(*operand)
				return ok && matches(text)
			})
		})
	})
}
