package leaks

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Some values work only while the context of the call that gave them is alive: the body of
// an HTTP response, a result set, a transaction, or a stream. A function must not cancel
// the context and then use such a value, or give it to its caller:
//
//	func (c *client) get(ctx context.Context, url string) (*http.Response, error) {
//		ctx, cancel := context.WithTimeout(ctx, time.Minute)
//		defer cancel()
//		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
//		if err != nil {
//			return nil, err
//		}
//		return c.http.Do(req) // the caller cannot read the body
//	}
//
// A small body can already be in memory. Such code then works in a test, and fails for a
// large body or a slow server.

// bound is a value that works only while a context is alive.
type bound struct {
	call  *ssa.Call   // the call that gives the value
	ctxs  []ssa.Value // the contexts that it can have
	name  string      // such as "response"
	reads string      // what fails after the end of the context
}

// checkAfterCancel reports the bound values that a function uses, or returns, after it
// cancels their context.
func (c *checker) checkAfterCancel() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if call, ok := instr.(*ssa.Call); ok {
					if v, ok := c.boundBy(call); ok {
						c.checkBound(fn, v)
					}
				}
			}
		}
	}
}

// boundBy returns the bound value that call gives.
func (c *checker) boundBy(call *ssa.Call) (bound, bool) {
	callee, results := calleeOf(&call.Call), call.Call.Signature().Results()
	if callee == nil || results.Len() != 2 || !isError(results.At(1).Type()) {
		return bound{}, false
	}
	if c.getsObject(&call.Call) {
		return bound{call, contextArgs(&call.Call), "object", "a read of its body fails"}, true
	}
	if pointee(results.At(0).Type()) == "net/http.Response" {
		sends := callee.Name() == "Do" || callee.Name() == "RoundTrip"
		if !sends && !c.givesResponse(call) {
			return bound{}, false
		}
		ctxs := contextArgs(&call.Call)
		for _, arg := range call.Call.Args {
			if isRequest(arg.Type()) {
				if isHeadRequest(arg) {
					return bound{}, false
				}
				ctxs = requestContexts(arg)
			}
		}
		return bound{call, ctxs, "response", "a read of its body fails"}, true
	}
	ctxs := contextArgs(&call.Call)
	if isClientStream(results.At(0).Type()) {
		return bound{call, ctxs, "stream", "the next message fails"}, true
	}
	if fn := call.Call.StaticCallee(); fn != nil {
		switch r := acquirers[fn.RelString(nil)]; r {
		case rows, pgxRows:
			return bound{call, ctxs, r.name, "a call of Next can return false before the last row"}, true
		case transaction:
			// The context of pgx is only for the start of the transaction.
			return bound{call, ctxs, r.name, "the database rolls it back"}, !strings.Contains(fn.RelString(nil), "/pgx/")
		case objectReader, minioObject:
			return bound{call, ctxs, r.name, "a read fails"}, true
		}
	}
	return bound{}, false
}

// isClientStream reports whether t is a stream of a gRPC client.
func isClientStream(t types.Type) bool {
	if !types.IsInterface(t) {
		return false
	}
	for _, name := range []string{"CloseSend", "RecvMsg", "Trailer"} {
		if m, _, _ := types.LookupFieldOrMethod(t, false, nil, name); m == nil {
			return false
		}
	}
	return true
}

func isContext(t types.Type) bool { return types.TypeString(t, nil) == "context.Context" }

// contextArg returns the first argument of a call that is a context, or nil.
func contextArg(call *ssa.CallCommon) ssa.Value {
	if i := slices.IndexFunc(call.Args, func(arg ssa.Value) bool { return isContext(arg.Type()) }); i >= 0 {
		return call.Args[i]
	}
	return nil
}

func contextArgs(call *ssa.CallCommon) []ssa.Value {
	if ctx := contextArg(call); ctx != nil {
		return []ssa.Value{ctx}
	}
	return nil
}

// requestContexts returns the contexts that the function gives to the request req.
func requestContexts(req ssa.Value) []ssa.Value {
	var out []ssa.Value
	seen := make(map[ssa.Value]bool)
	var find func(v ssa.Value)
	find = func(v ssa.Value) {
		if seen[v] {
			return
		}
		seen[v] = true
		switch x := v.(type) {
		case *ssa.Extract:
			find(x.Tuple)
		case *ssa.UnOp:
			if val, ok := engine.SoleValue(x.X); ok {
				find(val)
			}
		case *ssa.Phi:
			for _, e := range x.Edges {
				find(e)
			}
		case *ssa.Call:
			// A helper, such as c.newRequest(ctx, path), also gives its context to the request.
			if ctx := contextArg(&x.Call); ctx != nil {
				out = append(out, ctx)
			} else if i := slices.IndexFunc(x.Call.Args, func(arg ssa.Value) bool { return isRequest(arg.Type()) }); i >= 0 {
				find(x.Call.Args[i])
			}
		}
	}
	find(req)
	return out
}

// maxContextDepth is the number of steps to the function that made a context.
const maxContextDepth = 12

// cancelers returns the calls, such as context.WithTimeout, that made ctx and its parents.
func cancelers(ctx ssa.Value) []*ssa.Call {
	var out []*ssa.Call
	for range maxContextDepth {
		switch x := ctx.(type) {
		case *ssa.Extract:
			ctx = x.Tuple
		case *ssa.UnOp:
			val, ok := engine.SoleValue(x.X)
			if !ok {
				return out
			}
			ctx = val
		case *ssa.Call:
			callee := calleeOf(&x.Call)
			if callee == nil || callee.Name() == "WithoutCancel" {
				return out
			}
			if callee.Pkg() != nil && callee.Pkg().Path() == "context" && x.Call.Signature().Results().Len() == 2 {
				out = append(out, x)
			}
			if ctx = contextArg(&x.Call); ctx == nil {
				return out
			}
		default:
			return out
		}
	}
	return out
}

// cancels reports whether instr calls, or defers, the cancel function that the call made
// gives.
func cancels(instr ssa.Instruction, made *ssa.Call) bool {
	call, ok := instr.(ssa.CallInstruction)
	if _, isGo := instr.(*ssa.Go); !ok || isGo {
		return false
	}
	isCancel := func(v ssa.Value) bool {
		if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
			v, _ = engine.SoleValue(load.X)
		}
		ext, ok := v.(*ssa.Extract)
		return ok && ext.Index == 1 && ext.Tuple == made
	}
	if call.Common().IsInvoke() {
		return false // a method of the second result, such as a trace span
	}
	if isCancel(call.Common().Value) {
		return true
	}
	// A closure must call it on each path.
	lit, ok := call.Common().Value.(*ssa.MakeClosure)
	if !ok {
		return false
	}
	return !slices.ContainsFunc(lit.Fn.(*ssa.Function).Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		return ok && b != b.Parent().Recover && reachesFromEntry(b.Parent(), ret, func(inner ssa.Instruction) bool {
			call, ok := inner.(*ssa.Call)
			return ok && isCancel(call.Call.Value)
		}, nil)
	})
}

func (c *checker) checkBound(fn *ssa.Function, v bound) {
	a := acquired(v.call)
	if a.value == nil {
		return
	}
	for _, ctx := range v.ctxs {
		for _, made := range cancelers(ctx) {
			if made.Parent() != fn {
				break
			}
			if cancel, use := c.useAfterCancel(fn, v, a, made); use != nil {
				c.reportAfterCancel(fn, v, cancel, use)
				return
			}
		}
	}
}

// useAfterCancel returns a use of the value of a, or a return that gives it to the caller,
// that comes after a call of the cancel function of made.
func (c *checker) useAfterCancel(fn *ssa.Function, v bound, a acquisition, made *ssa.Call) (cancel, use ssa.Instruction) {
	isCancel := func(instr ssa.Instruction) bool { return cancels(instr, made) }
	flow := c.followBound(a.value)
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if _, deferred := instr.(*ssa.Defer); deferred || !isCancel(instr) {
				continue
			}
			for _, read := range flow.reads {
				if engine.Dominates(instr, read) && engine.Reaches(v.call, instr, never, nil) && !expectsCancel(read) {
					return instr, read
				}
			}
		}
	}
	if flow.closed || flow.unknown {
		return nil, nil // the caller cannot read the value, or the function can read the body and replace it
	}
	failed := a.nothingAfter()
	for _, ret := range flow.returns {
		if engine.Reaches(v.call, ret, never, failed) && !engine.Reaches(made, ret, isCancel, nil) && c.callersRead(fn, v) {
			for _, b := range fn.Blocks {
				if i := slices.IndexFunc(b.Instrs, func(instr ssa.Instruction) bool {
					return isCancel(instr) && engine.MayPrecede(instr, ret, nil)
				}); i >= 0 {
					return b.Instrs[i], ret
				}
			}
		}
	}
	return nil, nil
}

// expectsCancel reports whether the code compares the error of read with the one of a
// canceled context. The author then knows that read fails:
//
//	cancel()
//	if _, err := stream.Recv(); status.Code(err) != codes.Canceled {
func expectsCancel(read ssa.Instruction) bool {
	isCanceled := func(v ssa.Value) bool {
		switch x := v.(type) {
		case *ssa.Const:
			return typeName(x.Type()) == "google.golang.org/grpc/codes.Code" && x.Value != nil && x.Int64() == grpcCanceled
		case *ssa.UnOp:
			err, ok := x.X.(*ssa.Global)
			return ok && err.RelString(nil) == "context.Canceled"
		}
		return false
	}
	return slices.ContainsFunc(read.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.BinOp:
				return isCanceled(x.Y) && isErrorOf(x.X, read) || isCanceled(x.X) && isErrorOf(x.Y, read)
			case *ssa.Call:
				callee := calleeOf(&x.Call)
				return callee != nil && callee.FullName() == "errors.Is" && isCanceled(x.Call.Args[1]) && isErrorOf(x.Call.Args[0], read)
			}
			return false
		})
	})
}

// isErrorOf reports whether v is the error that the call read gives, or its gRPC code.
func isErrorOf(v ssa.Value, read ssa.Instruction) bool {
	if code, ok := v.(*ssa.Call); ok {
		if callee := calleeOf(&code.Call); callee != nil && callee.FullName() == "google.golang.org/grpc/status.Code" {
			v = code.Call.Args[0]
		}
	}
	v = engine.Origin(v)
	if result, ok := v.(*ssa.Extract); ok {
		v = result.Tuple
	}
	call, ok := v.(*ssa.Call)
	return ok && call == read
}

// grpcCanceled is the value of codes.Canceled in google.golang.org/grpc.
const grpcCanceled = 1

// boundFlow is what a function does with a bound value.
type boundFlow struct {
	reads   []ssa.Instruction // the instructions that need the context
	returns []ssa.Instruction // the returns that give the value to the caller
	closed  bool              // a deferred call closes the value
	unknown bool              // other code gets the value, or its body has a new value
}

// followBound finds the uses of the bound value v.
func (c *checker) followBound(v ssa.Value) boundFlow {
	var flow boundFlow
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value)
	visit = func(v ssa.Value) {
		if seen[v] || v.Referrers() == nil {
			return
		}
		seen[v] = true
		for _, ref := range *v.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp, *ssa.Return:
			case *ssa.Phi, *ssa.MakeInterface, *ssa.ChangeInterface:
				visit(x.(ssa.Value))
			case *ssa.FieldAddr:
				if field, ok := engine.FieldVar(x); ok && field.Name() == "Body" {
					visit(x)
				}
			case *ssa.UnOp:
				visit(x)
			case *ssa.Store:
				switch addr := x.Addr.(type) {
				case *ssa.Alloc:
					visit(addr) // a named result
				case *ssa.FieldAddr:
					// A new object that holds the value.
					object, ok := addr.X.(*ssa.Alloc)
					if ok && x.Val == v {
						visit(object)
						continue
					}
					flow.unknown = true
				default:
					flow.unknown = true
				}
			case ssa.CallInstruction:
				c.boundCall(&flow, x, v, visit)
			default:
				flow.unknown = true
			}
		}
	}
	visit(v)
	for _, b := range v.Parent().Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && b != v.Parent().Recover {
			for i := range ret.Results {
				if seen[engine.ReturnedValue(ret, i)] {
					flow.returns = append(flow.returns, ret)
					break
				}
			}
		}
	}
	return flow
}

// boundCall adds to flow what a call does with the bound value v.
func (c *checker) boundCall(flow *boundFlow, call ssa.CallInstruction, v ssa.Value, visit func(ssa.Value)) {
	common := call.Common()
	callee := calleeOf(common)
	value, isCall := call.(*ssa.Call)
	if callee == nil || !isCall {
		if _, deferred := call.(*ssa.Defer); deferred && callee != nil && callee.Name() == "Close" {
			flow.closed = true
		} else {
			flow.unknown = true
		}
		return
	}
	isReceiver := common.Value == v || !common.IsInvoke() && callee.Signature().Recv() != nil && common.Args[0] == v
	if isReceiver {
		if !isSafeHTTPResponseMethod(common) && !needsNoContext[callee.Name()] {
			flow.reads = append(flow.reads, call)
		}
		return
	}
	switch {
	case isSafeNonClosingBodyReader(common, v):
		if _, tuple := value.Type().(*types.Tuple); tuple {
			flow.reads = append(flow.reads, call) // io.ReadAll, io.Copy
			flow.unknown = true
			return
		}
		visit(value) // a reader that wraps the body
	default:
		if i := slices.Index(common.Args, v); i >= 0 && common.StaticCallee() != nil && c.onlyLooksAt(common.StaticCallee(), i, 0) {
			return
		}
		flow.unknown = true
	}
}

// needsNoContext holds the methods that work after the end of the context: they end the use
// of a value, or give data that is in memory.
var needsNoContext = map[string]bool{
	"Close": true, "CloseSend": true, "Rollback": true, "Err": true,
	"Trailer": true, "Header": true, "Context": true, "Columns": true, "Attrs": true,
}

// onlyLooksAt reports whether fn uses the response in its parameter i without its body.
func (c *checker) onlyLooksAt(fn *ssa.Function, i, depth int) bool {
	if len(fn.Blocks) == 0 || i >= len(fn.Params) || depth > 2 || pointee(fn.Params[i].Type()) != "net/http.Response" {
		return false
	}
	return !slices.ContainsFunc(*fn.Params[i].Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.BinOp:
			return false
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(x)
			return !ok || field.Name() == "Body"
		case *ssa.Call:
			callee := x.Call.StaticCallee()
			at := slices.Index(x.Call.Args, ssa.Value(fn.Params[i]))
			return callee == nil || !isSafeHTTPResponseMethod(&x.Call) && !c.onlyLooksAt(callee, at, depth+1)
		}
		return true
	})
}

// callersRead reports whether a caller of fn can need the context of v. A caller that gets
// only the status of a response does not. The callers of an exported function are not known.
func (c *checker) callersRead(fn *ssa.Function, v bound) bool {
	if v.name != "response" || token.IsExported(fn.Name()) || fn.Signature.Results().Len() == 0 || pointee(fn.Signature.Results().At(0).Type()) != "net/http.Response" {
		return true
	}
	called := false
	for _, caller := range c.prog.Funcs {
		for _, b := range caller.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || call.Call.StaticCallee() != fn {
					continue
				}
				called = true
				a := acquired(call)
				if a.value == nil {
					continue
				}
				if flow := c.followBound(a.value); flow.unknown || len(flow.reads)+len(flow.returns) > 0 {
					return true
				}
			}
		}
	}
	return !called
}

func (c *checker) reportAfterCancel(fn *ssa.Function, v bound, cancel, use ssa.Instruction) {
	what, label := "the function uses the "+v.name, "the code uses the "+v.name+" here"
	if _, ok := use.(*ssa.Return); ok {
		what, label = "the function returns the "+v.name, "the caller gets the "+v.name+" here"
	}
	when := "cancels the context at " + c.at(cancel.Pos())
	if _, ok := cancel.(*ssa.Defer); ok {
		when = "cancels the context when it returns, at " + c.at(cancel.Pos())
	}
	pos := engine.PosOf(use)
	c.emit(fn, report.RuleAfterCancel, pos, engine.Frame(fn).RelString(c.pass.Pkg),
		"the "+v.name+" is used after the end of its context",
		fmt.Sprintf("%s from %s, but it %s; after that, %s", what, calleeOf(&v.call.Call).Name(), when, v.reads),
		[]report.Evidence{
			{Pos: v.call.Pos(), Label: "the call gives the " + v.name + ", which needs the context"},
			{Pos: cancel.Pos(), Label: "this call cancels the context", Kind: report.StepConflict},
			{Pos: pos, Label: label, Kind: report.StepConflict},
		})
}
