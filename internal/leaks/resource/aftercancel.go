package resource

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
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

// CheckAfterCancel reports the bound values that a function uses, or returns, after it
// cancels their context.
func CheckAfterCancel(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if call, ok := instr.(*ssa.Call); ok {
					if v, ok := boundBy(c, call); ok {
						checkBound(c, fn, v)
					}
				}
			}
		}
	}
}

// boundBy returns the bound value that call gives.
func boundBy(c *inspect.Checker, call *ssa.Call) (bound, bool) {
	callee, results := engine.CalleeOf(&call.Call), call.Call.Signature().Results()
	if callee == nil || results.Len() != 2 || !inspect.IsError(results.At(1).Type()) {
		return bound{}, false
	}
	if c.GetsObject(&call.Call) {
		return bound{call, contextArgs(&call.Call), "object", "a read of its body fails"}, true
	}
	if engine.PointsTo(results.At(0).Type(), "net/http.Response") {
		sends := callee.Name() == "Do" || callee.Name() == "RoundTrip"
		if !sends && !c.GivesResponse(call) {
			return bound{}, false
		}
		ctxs := contextArgs(&call.Call)
		for _, arg := range call.Call.Args {
			if inspect.IsRequest(arg.Type()) {
				if inspect.IsHeadRequest(arg) {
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
		switch r, _ := inspect.Acquirers.Of(fn); r {
		case inspect.Rows, inspect.PgxRows:
			return bound{call, ctxs, r.Name, "a call of Next can return false before the last row"}, true
		case inspect.Transaction:
			// The context of pgx is only for the start of the transaction.
			return bound{call, ctxs, r.Name, "the database rolls it back"}, !strings.Contains(fn.RelString(nil), "/pgx/")
		case inspect.ObjectReader, inspect.MinioObject:
			return bound{call, ctxs, r.Name, "a read fails"}, true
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

func isContext(t types.Type) bool { return engine.TypeIs(t, "context.Context") }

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
			} else if i := slices.IndexFunc(x.Call.Args, func(arg ssa.Value) bool { return inspect.IsRequest(arg.Type()) }); i >= 0 {
				find(x.Call.Args[i])
			}
		}
	}
	find(req)
	return out
}

// cancelers returns the calls, such as context.WithTimeout, that made ctx and its parents.
func cancelers(ctx ssa.Value) []*ssa.Call {
	var out []*ssa.Call
	for range inspect.MaxContextDepth {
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
			callee := engine.CalleeOf(&x.Call)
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

func checkBound(c *inspect.Checker, fn *ssa.Function, v bound) {
	a := inspect.Acquired(v.call)
	if a.Value == nil {
		return
	}
	for _, ctx := range v.ctxs {
		for _, made := range cancelers(ctx) {
			if made.Parent() != fn {
				break
			}
			if cancel, use := useAfterCancel(c, fn, v, a, made); use != nil {
				if f := reportAfterCancel(c, fn, v, cancel, use); f != nil && isSurelyLate(c, fn, v, a, cancel, use) {
					f.Confirm()
				}
				return
			}
		}
	}
}

// isSurelyLate reports whether a run reads the body of the response v after cancel. The server can send the end of the body later, so the read
// then fails. use is the read, or a return that gives the response to the caller, who must read the body.
func isSurelyLate(c *inspect.Checker, fn *ssa.Function, v bound, a inspect.Acquisition, cancel, use ssa.Instruction) bool {
	if v.name != "response" || !c.GetsBody(a) {
		return false
	}
	flow := followBound(c, a.Value)
	if _, deferred := cancel.(*ssa.Defer); !deferred && !engine.Dominates(v.call, cancel) {
		return false
	}
	if _, returns := use.(*ssa.Return); !returns {
		return flow.readsFirstBody(c, a, use, true)
	}
	if !a.BodyGetsTo(c.Outcomes(), use, flow.isClose) {
		return false
	}
	calls, _ := c.Prog.CallsOf(fn)
	return c.CalledOutside(fn) || slices.ContainsFunc(calls, func(call ssa.CallInstruction) bool {
		value, ok := call.(*ssa.Call)
		if !ok {
			return false
		}
		got := inspect.Acquired(value)
		if got.Value == nil {
			return false
		}
		flow := followBound(c, got.Value)
		return slices.ContainsFunc(flow.reads, func(read boundRead) bool { return flow.readsFirstBody(c, got, read.at, false) })
	})
}

// readsFirstBody reports whether a run gets the response of a and reads the body that the response had first with the instruction at. If
// isOpen, the run does not close the response before. The result is false if the code possibly replaces this body, also on only some paths.
func (flow boundFlow) readsFirstBody(c *inspect.Checker, a inspect.Acquisition, at ssa.Instruction, isOpen bool) bool {
	mayReplace := inspect.BodyChangesIn(at.Parent()).MayReplace(a.Value)
	return slices.ContainsFunc(flow.reads, func(read boundRead) bool {
		return read.at == at && !engine.AnyInstr(at.Parent(), func(instr ssa.Instruction) bool {
			return mayReplace(instr) && engine.MayPrecede(instr, read.from, a.Call)
		}) && a.BodyGetsTo(c.Outcomes(), at, func(instr ssa.Instruction) bool {
			// A new body does not change a reader that the code got before.
			return isOpen && flow.isClose(instr) || mayReplace(instr) && !engine.Dominates(read.from, instr)
		})
	})
}

// useAfterCancel returns a use of the value of a, or a return that gives it to the caller,
// that comes after a call of the cancel function of made.
func useAfterCancel(c *inspect.Checker, fn *ssa.Function, v bound, a inspect.Acquisition, made *ssa.Call) (cancel, use ssa.Instruction) {
	isCancel := func(instr ssa.Instruction) bool { return inspect.Cancels(instr, made) }
	flow := followBound(c, a.Value)
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if _, deferred := instr.(*ssa.Defer); deferred || !isCancel(instr) {
				continue
			}
			for _, read := range flow.reads {
				if engine.Dominates(instr, read.at) && engine.Reaches(v.call, instr, inspect.Never, nil) && !expectsCancel(read.at) {
					return instr, read.at
				}
			}
		}
	}
	if flow.closed || flow.unknown {
		return nil, nil // the caller cannot read the value, or the function can read the body and replace it
	}
	failed := a.NothingAfter()
	for _, ret := range flow.returns {
		if engine.Reaches(v.call, ret, flow.isClose, failed) && !engine.Reaches(made, ret, isCancel, nil) && callersRead(c, fn, v) {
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
// canceled context, or ends the run if there is no error. The author then knows that read fails:
//
//	cancel()
//	if _, err := stream.Recv(); status.Code(err) != codes.Canceled {
//
//	_, err := stream.Recv()
//	require.Error(t, err)
func expectsCancel(read ssa.Instruction) bool {
	isCanceled := func(v ssa.Value) bool {
		switch x := v.(type) {
		case *ssa.Const:
			return inspect.TypeIs(x.Type(), "google.golang.org/grpc/codes.Code") && x.Value != nil && x.Int64() == grpcCanceled
		case *ssa.UnOp:
			err, ok := x.X.(*ssa.Global)
			return ok && err.RelString(nil) == "context.Canceled"
		}
		return false
	}
	return engine.AnyInstr(read.Parent(), func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.If:
			err, isNil, ok := engine.NilTest(x.Cond, true)
			if !ok || !inspect.IsErrorOf(err, read) {
				return false
			}
			success := x.Block().Succs[0]
			if !isNil {
				success = x.Block().Succs[1]
			}
			_, ends := success.Instrs[len(success.Instrs)-1].(*ssa.Panic) // the SSA form also has it after t.Fatal
			return ends
		case *ssa.BinOp:
			return isCanceled(x.Y) && inspect.IsErrorOf(x.X, read) || isCanceled(x.X) && inspect.IsErrorOf(x.Y, read)
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			return engine.FuncIs(callee, "errors.Is") && isCanceled(x.Call.Args[1]) && inspect.IsErrorOf(x.Call.Args[0], read)
		}
		return false
	})
}

// grpcCanceled is the value of codes.Canceled in google.golang.org/grpc.
const grpcCanceled = 1

// boundFlow is what a function does with a bound value.
type boundFlow struct {
	reads   []boundRead       // the instructions that need the context
	returns []ssa.Instruction // the returns that give the value to the caller
	closes  []ssa.Instruction // direct calls that close the value
	closed  bool              // a deferred call closes the value
	unknown bool              // other code gets the value, or its body has a new value
}

func (flow boundFlow) isClose(instr ssa.Instruction) bool { return slices.Contains(flow.closes, instr) }

// boundRead is an instruction that needs the context of a bound value.
type boundRead struct {
	at ssa.Instruction
	// from is the instruction that gets the body from the response. It is at if the code gives the complete value to a method.
	from ssa.Instruction
}

// followBound finds the uses of the bound value v. A body that the code stored in a response does not need the context.
func followBound(c *inspect.Checker, v ssa.Value) boundFlow {
	var flow boundFlow
	type part struct {
		value ssa.Value
		from  ssa.Instruction // see boundRead, or nil for the complete value
	}
	seen, values := make(map[part]bool), make(map[ssa.Value]bool)
	changes := sync.OnceValue(func() inspect.BodyChanges { return inspect.BodyChangesIn(v.Parent()) })
	var visit func(v ssa.Value, from ssa.Instruction)
	visit = func(v ssa.Value, from ssa.Instruction) {
		if seen[part{v, from}] || v.Referrers() == nil {
			return
		}
		seen[part{v, from}], values[v] = true, true
		for _, ref := range *v.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp, *ssa.Return:
			case *ssa.Phi, *ssa.MakeInterface, *ssa.ChangeInterface:
				visit(x.(ssa.Value), from)
			case *ssa.FieldAddr:
				if field, ok := engine.FieldVar(x); ok && field.Name() == "Body" {
					visit(x, from)
				}
			case *ssa.UnOp:
				if field, ok := x.X.(*ssa.FieldAddr); !ok || from != nil {
					visit(x, from)
				} else if !changes().IsNewAt(field.X, x) {
					visit(x, x)
				}
			case *ssa.Store:
				switch addr := x.Addr.(type) {
				case *ssa.Alloc:
					visit(addr, from) // a named result
				case *ssa.FieldAddr:
					// A new object that holds the value.
					object, ok := addr.X.(*ssa.Alloc)
					if ok && x.Val == v {
						if !inspect.IsOnlyCloser(v.Type()) { // the object only closes the value
							visit(object, from)
						}
						continue
					}
					flow.unknown = true
				default:
					flow.unknown = true
				}
			case ssa.CallInstruction:
				if from == nil && engine.PointsTo(v.Type(), "net/http.Response") && changes().IsNewAt(v, x) {
					continue
				}
				boundCall(c, &flow, x, v, from, func(v ssa.Value) { visit(v, from) })
			default:
				flow.unknown = true
			}
		}
	}
	visit(v, nil)
	for _, b := range v.Parent().Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && b != v.Parent().Recover {
			for i := range ret.Results {
				if values[engine.ReturnedValue(ret, i)] {
					flow.returns = append(flow.returns, ret)
					break
				}
			}
		}
	}
	return flow
}

// boundCall adds to flow what a call does with v, a bound value or a part of it. For from, see boundRead. It calls visit for a reader that wraps v.
func boundCall(c *inspect.Checker, flow *boundFlow, call ssa.CallInstruction, v ssa.Value, from ssa.Instruction, visit func(ssa.Value)) {
	common := call.Common()
	callee := engine.CalleeOf(common)
	value, isCall := call.(*ssa.Call)
	if callee == nil || !isCall {
		if _, deferred := call.(*ssa.Defer); deferred && callee != nil && callee.Name() == "Close" {
			flow.closed = true
		} else {
			flow.unknown = true
		}
		return
	}
	if from == nil {
		from = call
	}
	isReceiver := common.Value == v || !common.IsInvoke() && callee.Signature().Recv() != nil && common.Args[0] == v
	if isReceiver {
		if callee.Name() == "Close" {
			flow.closes = append(flow.closes, call)
		} else if !inspect.IsSafeHTTPResponseMethod(common) && !needsNoContext[callee.Name()] {
			flow.reads = append(flow.reads, boundRead{call, from})
		}
		return
	}
	switch {
	case inspect.IsSafeNonClosingBodyReader(common):
		if _, tuple := value.Type().(*types.Tuple); tuple {
			flow.reads = append(flow.reads, boundRead{call, from}) // io.ReadAll, io.Copy
			flow.unknown = true
			return
		}
		visit(value) // a reader that wraps the body
	default:
		if i := slices.Index(common.Args, v); i >= 0 && common.StaticCallee() != nil && onlyLooksAt(c, common.StaticCallee(), i, 0) {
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
func onlyLooksAt(c *inspect.Checker, fn *ssa.Function, i, depth int) bool {
	if len(fn.Blocks) == 0 || i >= len(fn.Params) || depth > 2 || !engine.PointsTo(fn.Params[i].Type(), "net/http.Response") {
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
			return callee == nil || !inspect.IsSafeHTTPResponseMethod(&x.Call) && !onlyLooksAt(c, callee, at, depth+1)
		}
		return true
	})
}

// callersRead reports whether a caller of fn can need the context of v. A caller that gets
// only the status of a response does not. The callers of an exported function are not known.
func callersRead(c *inspect.Checker, fn *ssa.Function, v bound) bool {
	if v.name != "response" || token.IsExported(fn.Name()) || fn.Signature.Results().Len() == 0 || !engine.PointsTo(fn.Signature.Results().At(0).Type(), "net/http.Response") {
		return true
	}
	called := false
	for _, caller := range c.Prog.Funcs {
		for _, b := range caller.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || call.Call.StaticCallee() != fn {
					continue
				}
				called = true
				a := inspect.Acquired(call)
				if a.Value == nil {
					continue
				}
				if flow := followBound(c, a.Value); flow.unknown || len(flow.reads)+len(flow.returns) > 0 {
					return true
				}
			}
		}
	}
	return !called
}

func reportAfterCancel(c *inspect.Checker, fn *ssa.Function, v bound, cancel, use ssa.Instruction) *claim.Finding {
	what, label := "the function uses the "+v.name, "the code uses the "+v.name+" here"
	if _, ok := use.(*ssa.Return); ok {
		what, label = "the function returns the "+v.name, "the caller gets the "+v.name+" here"
	}
	when := "cancels the context at " + c.At(cancel.Pos())
	if _, ok := cancel.(*ssa.Defer); ok {
		when = "cancels the context when it returns, at " + c.At(cancel.Pos())
	}
	pos := engine.PosOf(use)
	return c.Emit(fn, report.RuleAfterCancel, pos, engine.Frame(fn).RelString(c.Pass.Pkg),
		"the "+v.name+" is used after the end of its context",
		fmt.Sprintf("%s from %s, but it %s; after that, %s", what, engine.CalleeOf(&v.call.Call).Name(), when, v.reads),
		[]report.Evidence{
			{Pos: v.call.Pos(), Label: "the call gives the " + v.name + ", which needs the context"},
			{Pos: cancel.Pos(), Label: "this call cancels the context", Kind: report.StepConflict},
			{Pos: pos, Label: label, Kind: report.StepConflict},
		})
}
