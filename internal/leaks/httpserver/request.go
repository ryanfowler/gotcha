package httpserver

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckRequestUses reports the goroutines of a handler that use a request after its end.
func CheckRequestUses(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) || !inspect.IsHandler(fn) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if start, ok := instr.(*ssa.Go); ok && !inspect.UnreachableBlock(b) {
					checkRequestUse(c, fn, start)
				}
			}
		}
	}
}

func checkRequestUse(c *inspect.Checker, fn *ssa.Function, start *ssa.Go) {
	end := endsAfter(start)
	if end == nil || givesWait(fn, start) {
		return
	}
	u := requestUses{parts: make(map[ssa.Value]inspect.RequestPart), seen: make(map[*ssa.Function]bool)}
	for _, p := range fn.Params {
		u.parts[p] = inspect.HandlerPart(p)
	}
	if fn := start.Call.StaticCallee(); fn != nil && len(fn.Blocks) > 0 {
		u.call(&start.Call, 0)
	} else {
		u.examine(start, 0)
	}
	if u.use == nil || u.part == inspect.RequestCtx && u.ends {
		return
	}
	var what, effect string
	switch u.part {
	case inspect.RequestCtx:
		what, effect = "the context of the request", "the server cancels it when the handler returns, and this work then stops; use context.WithoutCancel, or a new context"
	case inspect.RequestBody:
		what, effect = "the body of the request", "the server closes it when the handler returns; read it before the go statement"
	case inspect.ResponseOut:
		what, effect = "the response", "it is not valid after the handler returns; write the response in the handler"
	case inspect.PooledContext:
		what, effect = "the context of the web framework", "the framework uses it for another request after the handler returns; copy the data before the go statement"
	}
	c.Emit(fn, report.RuleRequestUse, engine.PosOf(u.use), engine.Frame(fn).RelString(c.Pass.Pkg),
		what+" is used after the handler can return",
		fmt.Sprintf("the goroutine that starts at %s uses %s, but the handler can return first at %s; %s", c.At(start.Pos()), what, c.At(engine.PosOf(end)), effect),
		[]report.Evidence{
			{Pos: start.Pos(), Label: "the handler starts a goroutine"},
			{Pos: engine.PosOf(end), Label: "the handler can return without a wait for it"},
			{Pos: engine.PosOf(u.use), Label: "the goroutine uses " + what, Kind: report.StepConflict},
		})
}

// givesWait reports whether fn returns a closure that can wait for the goroutine of start: both
// use the same channel or WaitGroup. The handler is then the caller of fn:
//
//	finish := keepAlive(w, r)
//	finish(work())
func givesWait(fn *ssa.Function, start *ssa.Go) bool {
	used := slices.Clone(start.Call.Args)
	if goroutine, ok := start.Call.Value.(*ssa.MakeClosure); ok {
		used = append(used, goroutine.Bindings...)
	}
	shares := func(closure *ssa.MakeClosure) bool {
		return slices.ContainsFunc(closure.Bindings, func(v ssa.Value) bool { return canSignal(v.Type()) && slices.Contains(used, v) })
	}
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok {
			return false
		}
		for i := range ret.Results {
			closure, ok := engine.ReturnedValue(ret, i).(*ssa.MakeClosure)
			if ok && shares(closure) && slices.ContainsFunc(closure.Fn.(*ssa.Function).Blocks, func(b *ssa.BasicBlock) bool {
				return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool { return inspect.WaitsHere(instr, 0) })
			}) {
				return true
			}
		}
		return false
	})
}

// canSignal reports whether t is a channel or a WaitGroup, or a pointer to one of them.
func canSignal(t types.Type) bool {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	_, channel := t.Underlying().(*types.Chan)
	return channel || inspect.TypeIs(t, "sync.WaitGroup")
}

// longName matches the names of functions that can run for the rest of the request.
var longName = inspect.NameWords{MatchCase: true, Is: inspect.Words("Do"), Starts: inspect.Words("Read Recv Receive Next Scan Accept Serve Copy Listen Stream Proxy")}

// endsAfter returns a return statement that the function can reach soon after start. It
// returns nil if the function can wait after start on any path, or can call code that takes
// as long as the goroutine: its author then thought about the end of the goroutine.
func endsAfter(start *ssa.Go) ssa.Instruction {
	fn := start.Parent()
	delays := func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		if !ok {
			return inspect.WaitsHere(instr, 0)
		}
		if _, isGo := instr.(*ssa.Go); isGo {
			return false
		}
		name := ""
		if callee := inspect.CalleeOf(call.Common()); callee != nil {
			name = callee.Name()
			if callee.Pkg() != nil && callee.Pkg().Path() == "sync" && strings.HasSuffix(name, "ock") || name == "Close" {
				return false
			}
		}
		return longName.Matches(name) || inspect.WaitsHere(instr, 0)
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if _, deferred := instr.(*ssa.Defer); delays(instr) && (deferred || engine.MayPrecede(start, instr, nil)) {
				return nil
			}
		}
	}
	for _, b := range fn.Blocks {
		if b == fn.Recover {
			continue
		}
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && engine.Reaches(start, ret, inspect.Never, nil) {
			return ret
		}
	}
	return nil
}

// maxUseCalls is the number of calls that requestUses follows from the goroutine.
const maxUseCalls = 3

// requestUses finds the first use of a part of a request in a goroutine.
type requestUses struct {
	parts map[ssa.Value]inspect.RequestPart // the part that each known value holds
	seen  map[*ssa.Function]bool
	use   ssa.Instruction
	part  inspect.RequestPart
	// ends is true if the goroutine examines whether the context is done. Its author
	// expects that the request ends first.
	ends bool
}

// of returns the part of a request that v holds.
func (u *requestUses) of(v ssa.Value) inspect.RequestPart {
	v = engine.Origin(v)
	part, known := u.parts[v]
	if !known {
		u.parts[v] = inspect.NoPart // a variable can get a value that is made from the variable
		part = u.find(v)
		u.parts[v] = part
	}
	return part
}

// find returns the part of a request that v holds, for a value that is not in u.parts.
func (u *requestUses) find(v ssa.Value) inspect.RequestPart {
	switch x := v.(type) {
	case *ssa.MakeInterface:
		return u.of(x.X)
	case *ssa.ChangeInterface:
		return u.of(x.X)
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok && x.Index == 0 {
			return u.derived(call)
		}
	case *ssa.Call:
		return u.derived(x)
	case *ssa.UnOp:
		field, ok := x.X.(*ssa.FieldAddr)
		if !ok || x.Op != token.MUL {
			return inspect.NoPart
		}
		v, ok := engine.FieldVar(field)
		if !ok {
			return inspect.NoPart
		}
		name := v.Name()
		switch u.of(field.X) {
		case inspect.WholeRequest:
			if name == "Body" {
				return inspect.RequestBody
			}
		case inspect.PooledContext:
			switch name {
			case "Request":
				return inspect.WholeRequest
			case "Writer":
				return inspect.ResponseOut
			}
		}
	}
	return inspect.NoPart
}

// derived returns the part of a request that the first result of a call holds.
func (u *requestUses) derived(call *ssa.Call) inspect.RequestPart {
	common := &call.Call
	callee := inspect.CalleeOf(common)
	if callee == nil {
		return inspect.NoPart
	}
	args := common.Args
	if common.IsInvoke() {
		args = append([]ssa.Value{common.Value}, args...)
	}
	if len(args) == 0 {
		return inspect.NoPart
	}
	name := callee.Name()
	switch u.of(args[0]) {
	case inspect.WholeRequest:
		if name == "Context" {
			return inspect.RequestCtx
		}
	case inspect.PooledContext:
		switch name {
		case "Request": // echo
			return inspect.WholeRequest
		case "Response", "UserContext":
			return inspect.NoPart
		}
	case inspect.RequestCtx:
		if callee.Pkg() != nil && callee.Pkg().Path() == "context" && name != "WithoutCancel" {
			return inspect.RequestCtx
		}
	}
	if name == "Start" && len(args) > 1 && u.of(args[1]) == inspect.RequestCtx { // a tracer
		return inspect.RequestCtx
	}
	return inspect.NoPart
}

// call examines the function that a call or a go statement runs.
func (u *requestUses) call(common *ssa.CallCommon, depth int) {
	fn := common.StaticCallee()
	if fn == nil || u.seen[fn] {
		return
	}
	u.seen[fn] = true
	for i, arg := range common.Args {
		if i < len(fn.Params) {
			u.parts[fn.Params[i]] = u.of(arg)
		}
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			u.examine(instr, depth)
		}
	}
}

// found records the use of a part. A use of the context is only a defect if the goroutine
// does not examine the context, so a use of another part is better.
func (u *requestUses) found(instr ssa.Instruction, part inspect.RequestPart) {
	if u.use == nil || u.part == inspect.RequestCtx && part != inspect.RequestCtx {
		u.use, u.part = instr, part
	}
}

// hasPart reports whether v, or the value stored in an alloc that v points to, holds a part of a request.
func (u *requestUses) hasPart(v ssa.Value) bool {
	if u.of(v) != inspect.NoPart {
		return true
	}
	if alloc, ok := engine.Origin(v).(*ssa.Alloc); ok {
		if sole, ok := engine.SoleValue(alloc); ok {
			return u.of(sole) != inspect.NoPart
		}
	}
	return false
}

func (u *requestUses) examine(instr ssa.Instruction, depth int) {
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return
	}
	common := call.Common()
	callee := inspect.CalleeOf(common)
	if common.IsInvoke() {
		switch part := u.of(common.Value); part {
		case inspect.RequestCtx:
			u.ends = u.ends || callee.Name() == "Done" || callee.Name() == "Err"
			return
		case inspect.RequestBody:
			if callee.Name() == "Read" {
				u.found(instr, part)
			}
			return
		case inspect.ResponseOut, inspect.PooledContext:
			u.found(instr, part)
			return
		}
	}
	if fn := common.StaticCallee(); fn != nil && len(fn.Blocks) > 0 && depth < maxUseCalls {
		closure, isClosure := common.Value.(*ssa.MakeClosure)
		if slices.ContainsFunc(common.Args, u.hasPart) || isClosure && slices.ContainsFunc(closure.Bindings, u.hasPart) {
			u.call(common, depth+1)
		}
		return
	}
	if callee == nil {
		return
	}
	for i, arg := range common.Args {
		switch part := u.of(arg); part {
		case inspect.RequestCtx:
			if worksWith(callee) {
				u.found(instr, part)
			}
		case inspect.RequestBody, inspect.ResponseOut:
			u.found(instr, part)
		case inspect.PooledContext:
			// A copy is valid after the request, but the copy itself must be first.
			if i == 0 && callee.Signature().Recv() != nil {
				u.found(instr, part)
			}
		}
	}
}

// logName matches the names of functions that use a context only for its values.
var logName = inspect.NameWords{Is: inspect.Words("start add"), Starts: inspect.Words("debug info warn error fatal trace print log with from ctx record observe inject extract newincoming newoutgoing"), Contains: inspect.Words("logger span metadata requestid traceid")}

// logPath matches the import paths of packages for logs, traces, and metrics.
var logPath = inspect.NameWords{MatchCase: true, Contains: inspect.Words("log otel opentelemetry trac metric sentry")}

// worksWith reports whether a function that gets a context can stop when the context is
// done. A logger, for example, only takes values from the context.
func worksWith(callee *types.Func) bool {
	results := callee.Signature().Results()
	if logName.Matches(callee.Name()) || results.Len() > 0 && engine.TypeIs(results.At(0).Type(), "context.Context") {
		return false
	}
	return callee.Pkg() == nil || !strings.HasSuffix(callee.Pkg().Name(), "context") && !logPath.Matches(callee.Pkg().Path())
}
