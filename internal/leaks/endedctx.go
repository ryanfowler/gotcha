package leaks

import (
	"fmt"
	"go/token"
	"go/types"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A call with a context that already ended does no work: it fails at once. Code often does
// this when it stops:
//
//	<-ctx.Done()
//	return server.Shutdown(ctx) // does not wait for the active requests
//
// The context of an errgroup also ends when Wait returns:
//
//	g, ctx := errgroup.WithContext(ctx)
//	...
//	if err := g.Wait(); err != nil {
//		return err
//	}
//	return store.Save(ctx, result) // always fails

// ending is a point after which a context has certainly ended. A path that is after the
// point went through at.
type ending struct {
	at  ssa.Instruction
	why string // such as "the function waits for its end"
	// tested is true if the function only looks if the context ended. It is false if the
	// function waits for the end, or causes it.
	tested bool
}

// checkEndedContexts reports the calls that get a context that already ended.
func (c *checker) checkEndedContexts() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if call, ok := instr.(ssa.CallInstruction); ok && !isGo(instr) && needsContext(call.Common(), 0) {
					if end, ok := endsBefore(contextArg(call.Common()), call); ok {
						c.reportEndedContext(fn, call, end)
					}
				}
			}
		}
	}
}

func isGo(instr ssa.Instruction) bool { _, ok := instr.(*ssa.Go); return ok }

// endsBefore returns the point where ctx, or one of its parents, ended before call uses it.
// A deferred call uses it at each return after the defer statement. If the function only
// tests the context before some of these returns, the call is for the other returns.
func endsBefore(ctx ssa.Value, call ssa.CallInstruction) (ending, bool) {
	fn := call.Parent()
	if _, deferred := call.(*ssa.Defer); deferred {
		all, last := true, ending{}
		for _, b := range fn.Blocks {
			ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			if !ok || b == fn.Recover || !engine.Reaches(call, ret, never, nil) {
				continue
			}
			end, ok := endedAt(ctx, ret)
			if ok && !end.tested {
				return end, true
			}
			all, last = all && ok, end
		}
		return last, all && last.at != nil
	}
	if end, ok := endedAt(ctx, call); ok {
		return end, true
	}
	if outer := deferOf(fn); outer != nil {
		if param, ok := ctx.(*ssa.Parameter); ok {
			ctx = outer.Call.Args[slices.Index(fn.Params, param)]
		}
		return endsBefore(ctx, outer)
	}
	return ending{}, false
}

// deferOf returns the defer statement that runs the function literal fn, or nil.
func deferOf(fn *ssa.Function) *ssa.Defer {
	if fn.Parent() == nil {
		return nil
	}
	for _, b := range fn.Parent().Blocks {
		for _, instr := range b.Instrs {
			d, ok := instr.(*ssa.Defer)
			if !ok {
				continue
			}
			if lit, ok := d.Call.Value.(*ssa.MakeClosure); ok && lit.Fn == fn || d.Call.Value == fn {
				return d
			}
		}
	}
	return nil
}

// endedAt returns the point where ctx, or one of its parents, ended before instr.
func endedAt(ctx ssa.Value, instr ssa.Instruction) (ending, bool) {
	for _, parent := range contextChain(ctx) {
		if end, ok := lastEnding(parent, instr); ok {
			return end, true
		}
	}
	return ending{}, false
}

// contextChain returns ctx and the contexts from which it comes. ctx ends when one of them
// ends.
func contextChain(ctx ssa.Value) []ssa.Value {
	var out []ssa.Value
	for range maxContextDepth {
		ctx = contextValue(ctx)
		out = append(out, ctx)
		made := madeBy(ctx)
		if made == nil {
			break
		}
		if ctx = contextArg(&made.Call); ctx == nil {
			break
		}
	}
	return out
}

// contextValue is like origin. It also follows a variable that the function sets again, as
// in g, ctx := errgroup.WithContext(ctx), to the last value before the use.
func contextValue(v ssa.Value) ssa.Value {
	for range maxContextDepth {
		v = origin(v)
		load, ok := v.(*ssa.UnOp)
		if !ok || load.Op != token.MUL {
			break
		}
		last := lastStore(load)
		if last == nil {
			break
		}
		v = last.Val
	}
	return v
}

// lastStore returns the store that gives a local variable the value that load reads. It
// returns nil if other stores can be the last one.
func lastStore(load *ssa.UnOp) *ssa.Store {
	cell, ok := load.X.(*ssa.Alloc)
	if !ok {
		return nil
	}
	var stores []*ssa.Store
	for _, ref := range *cell.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr != cell {
				return nil
			}
			stores = append(stores, x)
		case *ssa.MakeClosure:
			fn := x.Fn.(*ssa.Function)
			for i, binding := range x.Bindings {
				if binding == cell && changes(fn, fn.FreeVars[i]) {
					return nil
				}
			}
		case *ssa.UnOp, *ssa.DebugRef:
		default:
			return nil
		}
	}
	isStore := func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		return ok && store.Addr == cell
	}
	var last *ssa.Store
	for _, store := range stores {
		if engine.Reaches(store, load, isStore, nil) {
			if last != nil {
				return nil
			}
			last = store
		}
	}
	return last
}

// madeBy returns the call that made ctx from a different context, and that keeps the end of
// that context.
func madeBy(ctx ssa.Value) *ssa.Call {
	if ext, ok := ctx.(*ssa.Extract); ok {
		ctx = ext.Tuple
	}
	made, ok := ctx.(*ssa.Call)
	if !ok {
		return nil
	}
	callee := calleeOf(&made.Call)
	if callee == nil || callee.Pkg() == nil || callee.Name() == "WithoutCancel" {
		return nil
	}
	switch path := callee.Pkg().Path(); {
	case path == "context", path == "os/signal", path == "golang.org/x/sync/errgroup",
		path == "google.golang.org/grpc/metadata", strings.HasPrefix(path, "go.opentelemetry.io/otel"):
		return made
	}
	return nil
}

// lastEnding returns a point where ctx ends, and that each path to instr goes through after
// the code made ctx.
func lastEnding(ctx ssa.Value, instr ssa.Instruction) (ending, bool) {
	made := madeBy(ctx)
	before := func(end ssa.Instruction) bool {
		if end == instr {
			return true
		}
		if !engine.Dominates(end, instr) || replacedBetween(ctx, end, instr) {
			return false
		}
		// A loop can make a new context after end.
		def, ok := ctx.(ssa.Instruction)
		return !ok || def.Parent() != instr.Parent() || engine.Dominates(end, def) || !engine.Reaches(def, instr, func(x ssa.Instruction) bool { return x == end }, nil)
	}
	for _, b := range instr.Parent().Blocks {
		if !b.Dominates(instr.Block()) {
			continue
		}
		for _, x := range b.Instrs {
			why := ""
			switch x := x.(type) {
			case *ssa.UnOp:
				if x.Op == token.ARROW && isDoneOf(x.X, ctx) {
					why = "the function waits for the end of the context"
				}
			case *ssa.Call:
				if made == nil {
					break
				}
				if endsGroup(x, made) {
					why = "Wait ends the context of the group"
				} else if cancels(x, made) && usedBefore(ctx, x, made) {
					why = "this call cancels the context"
				}
			}
			if why != "" && before(x) {
				return ending{at: x, why: why}, true
			}
		}
	}
	var end ending
	engine.VisitConditions(instr, func(branch *ssa.If, holds bool) bool {
		succ := branch.Block().Succs[1]
		if holds {
			succ = branch.Block().Succs[0]
		}
		state := engine.SelectedCase(branch.Block(), succ)
		switch {
		case state != nil && state.Dir == types.RecvOnly && isDoneOf(state.Chan, ctx):
			end = ending{succ.Instrs[0], "the function sees the end of the context", true}
		case failsIf(branch.Cond, ctx) == yesNo(holds):
			end = ending{succ.Instrs[0], "the function sees the end of the context", true}
		default:
			return true
		}
		if !before(end.at) {
			end = ending{}
		}
		return end.at == nil
	})
	return end, end.at != nil
}

// yesNo makes an answer from a result of a condition.
func yesNo(holds bool) int {
	if holds {
		return 1
	}
	return -1
}

// failsIf tells which result of cond shows that ctx ended: 1 for true, and -1 for false. It
// returns 0 if cond does not test ctx.Err().
func failsIf(cond ssa.Value, ctx ssa.Value) int {
	op, ok := cond.(*ssa.BinOp)
	if !ok {
		return 0
	}
	if k, ok := op.Y.(*ssa.Const); !ok || !k.IsNil() || !isMethodOf(op.X, "Err", ctx) {
		return 0
	}
	switch op.Op {
	case token.NEQ:
		return 1
	case token.EQL:
		return -1
	}
	return 0
}

// isDoneOf reports whether ch is the channel ctx.Done().
func isDoneOf(ch, ctx ssa.Value) bool { return isMethodOf(contextValue(ch), "Done", ctx) }

// isMethodOf reports whether v is the result of a call of the method name of ctx.
func isMethodOf(v ssa.Value, name string, ctx ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	return ok && call.Call.IsInvoke() && call.Call.Method.Name() == name && sameContext(call.Call.Value, ctx)
}

// sameContext reports whether a and b are the same context.
func sameContext(a, b ssa.Value) bool {
	a, b = contextValue(a), contextValue(b)
	if sameOrigin(a, b) {
		return true
	}
	// Each call of a method such as (*http.Request).Context gives the same context.
	x, ok := a.(*ssa.Call)
	y, also := b.(*ssa.Call)
	return ok && also && calleeOf(&x.Call) != nil && calleeOf(&x.Call).Name() == "Context" && calleeOf(&x.Call) == calleeOf(&y.Call) &&
		sameOrigin(origin(x.Call.Value), origin(y.Call.Value)) &&
		slices.EqualFunc(x.Call.Args, y.Call.Args, func(a, b ssa.Value) bool { return sameOrigin(origin(a), origin(b)) })
}

// replacedBetween reports whether a call between end and instr can replace the object or the
// field from which the function reads ctx.
func replacedBetween(ctx ssa.Value, end, instr ssa.Instruction) bool {
	var replaces func(call *ssa.CallCommon) bool
	switch x := ctx.(type) {
	case *ssa.UnOp:
		field, ok := x.X.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		replaces = func(call *ssa.CallCommon) bool { return setsField(call.StaticCallee(), field, 0) }
	case *ssa.Call:
		callee := calleeOf(&x.Call)
		if callee == nil || callee.Name() != "Context" || callee.FullName() == "(*net/http.Request).Context" {
			return false
		}
		replaces = func(call *ssa.CallCommon) bool {
			other := calleeOf(call)
			return other != nil && other != callee && sameReceiver(call, &x.Call)
		}
	default:
		return false
	}
	return slices.ContainsFunc(instr.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(between ssa.Instruction) bool {
			call, ok := between.(*ssa.Call)
			return ok && between != instr && replaces(&call.Call) && engine.MayPrecede(end, between, nil) && engine.MayPrecede(between, instr, nil)
		})
	})
}

// sameReceiver reports whether a and b are calls of methods of one object.
func sameReceiver(a, b *ssa.CallCommon) bool {
	receiver := func(call *ssa.CallCommon) ssa.Value {
		if call.IsInvoke() {
			return call.Value
		}
		if call.Signature().Recv() == nil {
			return nil
		}
		return call.Args[0]
	}
	x, y := receiver(a), receiver(b)
	return x != nil && y != nil && sameOrigin(origin(x), origin(y))
}

// setsField reports whether fn, or a function that it calls, stores a value in the given
// field of some object.
func setsField(fn *ssa.Function, field *ssa.FieldAddr, depth int) bool {
	if fn == nil || depth == maxNeedsDepth {
		return false
	}
	want, _ := engine.FieldVar(field)
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.Store:
				addr, ok := x.Addr.(*ssa.FieldAddr)
				if !ok {
					return false
				}
				v, ok := engine.FieldVar(addr)
				return ok && v == want
			case *ssa.Call:
				return setsField(x.Call.StaticCallee(), field, depth+1)
			}
			return false
		})
	})
}

// usedBefore reports whether the function uses ctx before the instruction end. If not, the
// function ends the context on purpose, so that the next call does not wait. The call made
// gives the context.
func usedBefore(ctx ssa.Value, end, made ssa.Instruction) bool {
	return slices.ContainsFunc(*ctx.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.Defer:
			return false // a deferred call runs later
		case *ssa.Store:
			cell, ok := x.Addr.(*ssa.Alloc)
			return x.Val == ctx && ok && usedBefore(cell, end, made)
		}
		return ref.Parent() == end.Parent() && engine.MayPrecede(ref, end, made)
	})
}

// endsGroup reports whether call is the Wait of the group that the call made gives.
func endsGroup(call, made *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if callee == nil || callee.RelString(nil) != "(*golang.org/x/sync/errgroup.Group).Wait" {
		return false
	}
	ext, ok := contextValue(call.Call.Args[0]).(*ssa.Extract)
	return ok && ext.Index == 0 && ext.Tuple == made
}

// maxNeedsDepth is the number of calls that needsContext follows.
const maxNeedsDepth = 3

// worksAnyway matches the names of functions that do their work with an ended context: they
// make a log entry, an error, or an object.
var worksAnyway = regexp.MustCompile(`(?i)(log|err|cause|wrap|event|metric|record|trace|rollback)|^(new|with|from|to|as|is|get|must|parse|debug|info|warn|print)`)

// needsContext reports whether a call fails if its context already ended. The names tell
// this if the code of the function is not known.
func needsContext(call *ssa.CallCommon, depth int) bool {
	ctx := contextArg(call)
	results := call.Signature().Results()
	if ctx == nil || results.Len() == 0 || !isError(results.At(results.Len()-1).Type()) {
		return false
	}
	callee := calleeOf(call)
	if callee == nil || callee.Pkg() == nil {
		return false
	}
	if fn := call.StaticCallee(); fn != nil && len(fn.Blocks) > 0 {
		i := slices.Index(call.Args, ctx)
		return depth < maxNeedsDepth && i < len(fn.Params) && waitsForContext(fn, fn.Params[i], depth)
	}
	if strings.HasPrefix(callee.Name(), "NewRequest") && callee.Pkg().Path() == "net/http" {
		return true
	}
	params := callee.Signature().Params()
	for i := range params.Len() {
		if isError(params.At(i).Type()) {
			return false
		}
	}
	return !worksAnyway.MatchString(callee.Name()) && !strings.Contains(callee.Pkg().Path(), "log")
}

// waitsForContext reports whether fn gives its parameter ctx to a call that needs it, or
// stops when ctx ends.
func waitsForContext(fn *ssa.Function, ctx *ssa.Parameter, depth int) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Select:
				if slices.ContainsFunc(x.States, func(s *ssa.SelectState) bool { return isDoneOf(s.Chan, ctx) }) {
					return true
				}
			case *ssa.Call:
				if arg := contextArg(&x.Call); arg != nil && slices.Contains(contextChain(arg), ssa.Value(ctx)) && needsContext(&x.Call, depth+1) {
					return true
				}
			}
		}
	}
	return false
}

func (c *checker) reportEndedContext(fn *ssa.Function, call ssa.CallInstruction, end ending) {
	name := calleeOf(call.Common()).Name()
	effect := "the call fails at once"
	if isServerMethod(call.Common(), "Shutdown") {
		effect = "the server does not wait for its active requests"
	}
	when := ""
	if _, ok := call.(*ssa.Defer); ok || end.at.Parent() != fn {
		when = "when it returns, "
	}
	at := engine.PosOf(end.at)
	c.emit(fn, report.RuleEndedContext, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the call of "+name+" gets a context that already ended",
		fmt.Sprintf("%sthe function calls %s with a context that ended at %s; %s", when, name, c.at(at), effect),
		[]report.Evidence{
			{Pos: at, Label: end.why},
			{Pos: call.Pos(), Label: "the code uses the context here", Kind: report.StepConflict},
		})
}
