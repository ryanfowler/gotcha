package races

import (
	"fmt"
	"go/token"
	"go/types"
	"maps"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds a pooled buffer that goes back to its pool after a failed
// HTTP request:
//
//	buf := pool.Get().(*bytes.Buffer)
//	defer pool.Put(buf)
//	req, _ := http.NewRequest("POST", url, buf)
//	resp, err := client.Do(req)
//	if err != nil {
//		return err // the transport can still read buf
//	}
//
// The documentation of http.RoundTripper allows a transport to read and close
// the request body in another goroutine after RoundTrip returns. In net/http,
// this occurs if the request fails while the connection writes the body.

// failedSend is a call that sends an HTTP request with a pooled buffer as its
// body.
type failedSend struct {
	call *ssa.Call
	// check is the branch that examines the error of the call, or nil.
	check *ssa.If
	// failed is the first instruction that runs only after the call returned
	// an error. It is the call itself if the function does not check the error.
	failed ssa.Instruction
}

// checkFailedRequests reports each pooled buffer that fn returns to its pool
// on a path on which a request with this buffer failed.
func (c *checker) checkFailedRequests(fn *ssa.Function, puts []poolPutSite) {
	for _, p := range puts {
		if p.fieldDetached {
			continue
		}
		for _, send := range c.failedSends(fn, bodyAliases(fn, p.val, p.ends(fn)...), 0) {
			if !putsAfter(fn, p, send) {
				continue
			}
			name := poolObjName(p.val)
			c.emit(fn, report.RulePoolAfterFailure, p.pos, name,
				fmt.Sprintf("%s goes back to the pool after an HTTP request that uses it failed", name),
				fmt.Sprintf("%s goes back to the pool after the request at line %d failed; the HTTP transport can still read the request body in another goroutine",
					name, c.pass.Fset.Position(send.call.Pos()).Line),
				[]report.Evidence{
					{Pos: send.call.Pos(), Label: name + " is the body of a request that can fail here", Kind: report.StepConflict},
					{Pos: p.pos, Label: name + " goes back to the pool here", Kind: report.StepConflict},
				})
			break
		}
	}
}

// putsAfter reports whether p can run after the failure of send, for the same
// buffer.
func putsAfter(fn *ssa.Function, p poolPutSite, send failedSend) bool {
	again := func(instr ssa.Instruction) bool {
		v, ok := p.val.(ssa.Instruction)
		return ok && instr == v
	}
	if onlyIfNoError(p.instr, send.call) {
		return false
	}
	if engine.Reaches(send.failed, p.instr, again, nil) || send.failed == p.instr {
		return true
	}
	// The function can also return the buffer before it examines the error.
	beforeCheck := func(instr ssa.Instruction) bool { return instr == send.check || again(instr) }
	if send.check != nil && engine.Reaches(send.call, p.instr, beforeCheck, nil) {
		return true
	}
	if _, deferred := p.instr.(*ssa.Defer); !deferred || !engine.Dominates(p.instr, send.call) {
		return false
	}
	for _, ret := range returnsOf(fn) {
		if ret == send.failed || engine.Reaches(send.failed, ret, again, nil) {
			return true
		}
	}
	return false
}

// onlyIfNoError reports whether at runs only if an error that the code examines
// after the request is nil. The code then already treats a failure in a
// different way.
func onlyIfNoError(at ssa.Instruction, request *ssa.Call) bool {
	found := false
	engine.Conditions(at, func(branch *ssa.If, holds bool) {
		if v, nilIf, ok := errorCheck(branch); ok && v != nil && nilIf == holds && !engine.Dominates(branch, request) {
			found = true
		}
	})
	return found
}

// errorCheck returns the error that branch compares with nil, and the result
// of the condition for a nil error.
func errorCheck(branch *ssa.If) (err ssa.Value, nilIf, ok bool) {
	cmp, ok := branch.Cond.(*ssa.BinOp)
	if !ok || cmp.Op != token.EQL && cmp.Op != token.NEQ {
		return nil, false, false
	}
	err = cmp.X
	if engine.IsNilConst(err) {
		err = cmp.Y
	} else if !engine.IsNilConst(cmp.Y) {
		return nil, false, false
	}
	return err, cmp.Op == token.EQL, isErrorType(err.Type())
}

func isErrorType(t types.Type) bool {
	return types.Identical(t, types.Universe.Lookup("error").Type())
}

func returnsOf(fn *ssa.Function) (out []*ssa.Return) {
	for _, b := range fn.Blocks {
		if b == fn.Recover || len(b.Instrs) == 0 {
			continue
		}
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok {
			out = append(out, ret)
		}
	}
	return out
}

// maxSendDepth is the maximum number of helpers between the function with the
// buffer and the call of net/http.
const maxSendDepth = 3

// failedSends returns the calls of fn that send a request with a body in
// aliases.
func (c *checker) failedSends(fn *ssa.Function, aliases map[ssa.Value]bool, depth int) (out []failedSend) {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || !c.sends(call, aliases, depth) {
				continue
			}
			send := failedSend{call: call, failed: call}
			if err := errorResult(call); err != nil {
				if check, failed := failureBranch(err); check != nil {
					send.check, send.failed = check, failed
				}
			}
			out = append(out, send)
		}
	}
	return out
}

// sends reports whether call sends a request with a body in aliases. A helper
// function must also return an error if the request fails.
func (c *checker) sends(call *ssa.Call, aliases map[ssa.Value]bool, depth int) bool {
	common := &call.Call
	if body, ok := sentValue(common); ok {
		return aliases[body]
	}
	callee := common.StaticCallee()
	if callee == nil || callee.Pkg != call.Parent().Pkg || depth >= maxSendDepth || len(common.Args) != len(callee.Params) {
		return false
	}
	for i, arg := range common.Args {
		if !aliases[arg] {
			continue
		}
		for _, inner := range c.failedSends(callee, bodyAliases(callee, callee.Params[i]), depth+1) {
			if returnsError(callee, inner) {
				return true
			}
		}
	}
	return false
}

// sentValue returns the request, or the request body, that a call of net/http
// sends.
func sentValue(common *ssa.CallCommon) (ssa.Value, bool) {
	method, args := common.Method, common.Args
	if !common.IsInvoke() {
		callee := common.StaticCallee()
		if callee == nil {
			return nil, false
		}
		method, _ = callee.Object().(*types.Func)
		if callee.Signature.Recv() != nil && len(args) > 0 {
			args = args[1:]
		}
	}
	if method == nil || method.Pkg() == nil || method.Pkg().Path() != "net/http" {
		return nil, false
	}
	switch {
	case (method.Name() == "Do" || method.Name() == "RoundTrip") && len(args) == 1:
		return args[0], true
	case method.Name() == "Post" && len(args) == 3:
		return args[2], true
	}
	return nil, false
}

// errorResult returns the error that call returns as its last result, or nil.
func errorResult(call *ssa.Call) ssa.Value {
	results := call.Call.Signature().Results()
	last := results.Len() - 1
	if last < 0 || !isErrorType(results.At(last).Type()) {
		return nil
	}
	if last == 0 {
		return call
	}
	for _, use := range *call.Referrers() {
		if ext, ok := use.(*ssa.Extract); ok && ext.Index == last {
			return ext
		}
	}
	return nil
}

// failureBranch returns the branch that compares err with nil, and the first
// instruction that runs if err is not nil. It returns nil if no branch
// compares err.
func failureBranch(err ssa.Value) (check *ssa.If, failed ssa.Instruction) {
	for _, use := range *err.Referrers() {
		cmp, ok := use.(*ssa.BinOp)
		if !ok {
			continue
		}
		for _, use := range *cmp.Referrers() {
			branch, ok := use.(*ssa.If)
			if !ok {
				continue
			}
			if _, nilIf, ok := errorCheck(branch); ok {
				succ := branch.Block().Succs[0]
				if nilIf {
					succ = branch.Block().Succs[1]
				}
				return branch, succ.Instrs[0]
			}
		}
	}
	return nil, nil
}

// returnsError reports whether fn can return an error after send failed.
func returnsError(fn *ssa.Function, send failedSend) bool {
	n := fn.Signature.Results().Len()
	if n == 0 || !isErrorType(fn.Signature.Results().At(n-1).Type()) {
		return false
	}
	for _, ret := range returnsOf(fn) {
		if (ret == send.failed || engine.Reaches(send.failed, ret, func(instr ssa.Instruction) bool { return instr == send.call }, nil)) &&
			!engine.IsNilConst(engine.ReturnedValue(ret, n-1)) {
			return true
		}
	}
	return false
}

// bodyAliases is like collectPoolAliases. It also follows a byte slice in a
// field of the pooled object, if fn changes the field only to reuse the memory,
// as in
//
//	bb.B = encode(bb.B[:0], data)
func bodyAliases(fn *ssa.Function, root ssa.Value, ends ...ssa.Instruction) map[ssa.Value]bool {
	aliases := collectPoolAliases(fn, root, ends...)
	for v := range maps.Clone(aliases) {
		fa, ok := v.(*ssa.FieldAddr)
		if !ok || !isByteSlice(fa.Type().Underlying().(*types.Pointer).Elem()) || !reusesField(fn, fa, aliases) {
			continue
		}
		for _, use := range *fa.Referrers() {
			if load, ok := use.(*ssa.UnOp); ok && load.Op == token.MUL {
				maps.Copy(aliases, collectPoolAliases(fn, load))
			}
		}
	}
	return aliases
}

func isByteSlice(t types.Type) bool {
	s, ok := t.Underlying().(*types.Slice)
	if !ok {
		return false
	}
	b, ok := s.Elem().Underlying().(*types.Basic)
	return ok && b.Kind() == types.Byte
}

// reusesField reports whether each value that fn assigns to field of the
// object can use the old memory of the field: a slice of it, or the result of a
// function that gets such a slice.
func reusesField(fn *ssa.Function, field *ssa.FieldAddr, aliases map[ssa.Value]bool) bool {
	same := func(v ssa.Value) bool {
		fa, ok := v.(*ssa.FieldAddr)
		return ok && fa.Field == field.Field && aliases[fa.X]
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			store, ok := instr.(*ssa.Store)
			if !ok || !same(store.Addr) {
				continue
			}
			reuses := reusesBacking(store.Val, same, make(map[ssa.Value]bool))
			if call, ok := store.Val.(*ssa.Call); ok && !reuses && !isClone(call) {
				for _, arg := range call.Call.Args {
					reuses = reuses || reusesBacking(arg, same, make(map[ssa.Value]bool))
				}
			}
			if !reuses {
				return false
			}
		}
	}
	return true
}

// isClone reports whether call makes a copy with bytes.Clone or slices.Clone.
func isClone(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return false
	}
	if callee.Origin() != nil {
		callee = callee.Origin()
	}
	return callee.String() == "bytes.Clone" || callee.String() == "slices.Clone"
}
