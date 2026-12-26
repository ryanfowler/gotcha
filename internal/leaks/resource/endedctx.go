package resource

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

// A call with a context that already ended does no work: it fails at once. Code often does
// this when it stops:
//
//	case <-ctx.Done():
//		return store.Save(ctx, last) // does not save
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

// CheckEndedContexts reports the calls that get a context that already ended. The rule
// shutdown-without-wait has the calls of Shutdown.
func CheckEndedContexts(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if call, ok := instr.(ssa.CallInstruction); ok && !inspect.IsGo(instr) && shutdownContext(call.Common()) == nil && (c.Pass.ResultOf[ContextAnalyzer].(*contextNeeds).call(call.Common()) || runsCommand(call.Common())) {
					if end, ok := endsBefore(contextArg(call.Common()), call); ok {
						reportEndedContext(c, fn, call, end)
					}
				}
			}
		}
	}
}

// endsBefore returns the point where ctx, or one of its parents, ended before call uses it.
// A deferred call uses it at each return after the defer statement. If the function only
// tests the context before some of these returns, the call is for the other returns.
func endsBefore(ctx ssa.Value, call ssa.CallInstruction) (ending, bool) {
	fn := call.Parent()
	if _, deferred := call.(*ssa.Defer); deferred {
		all, last := true, ending{}
		for _, b := range fn.Blocks {
			ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			if !ok || b == fn.Recover || !engine.Reaches(call, ret, inspect.Never, nil) {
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
	if outer := inspect.SoleCall(fn); outer != nil {
		if ctx = contextOutside(fn, ctx, outer); ctx != nil {
			return endsBefore(ctx, outer)
		}
	}
	return ending{}, false
}

// contextOutside returns the nearest parent of ctx, or ctx itself, that exists before call runs the function literal fn.
// It returns nil if fn makes ctx from no such context.
func contextOutside(fn *ssa.Function, ctx ssa.Value, call ssa.CallInstruction) ssa.Value {
	for _, parent := range contextChain(ctx) {
		if param, ok := parent.(*ssa.Parameter); ok && param.Parent() == fn {
			return call.Common().Args[slices.Index(fn.Params, param)]
		}
		if parent.Parent() != fn {
			return parent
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
	for range inspect.MaxContextDepth {
		ctx = inspect.ContextValue(ctx)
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
	callee := engine.CalleeOf(&made.Call)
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
		if !engine.Dominates(end, instr) || inspect.ReplacedBetween(ctx, end, instr) {
			return false
		}
		// A loop can make a new context after end.
		def, ok := ctx.(ssa.Instruction)
		return !ok || def.Parent() != instr.Parent() || (made == nil && engine.Dominates(end, def)) || !engine.Reaches(def, instr, func(x ssa.Instruction) bool { return x == end }, nil)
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
				if made == nil || x == instr { // the function that instr runs can cancel the context at its end
					break
				}
				if endsGroup(x, made) {
					why = "Wait ends the context of the group"
				} else if inspect.Cancels(x, made) && !cancelsNew(x, made) {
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
func isDoneOf(ch, ctx ssa.Value) bool { return isMethodOf(inspect.ContextValue(ch), "Done", ctx) }

// isMethodOf reports whether v is the result of a call of the method name of ctx.
func isMethodOf(v ssa.Value, name string, ctx ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	return ok && call.Call.IsInvoke() && call.Call.Method.Name() == name && sameContext(call.Call.Value, ctx)
}

// sameContext reports whether a and b are the same context.
func sameContext(a, b ssa.Value) bool {
	a, b = inspect.ContextValue(a), inspect.ContextValue(b)
	if inspect.SameOrigin(a, b) {
		return true
	}
	// Each call of a method such as (*http.Request).Context gives the same context.
	x, ok := a.(*ssa.Call)
	y, also := b.(*ssa.Call)
	return ok && also && engine.CalleeOf(&x.Call) != nil && engine.CalleeOf(&x.Call).Name() == "Context" && engine.CalleeOf(&x.Call) == engine.CalleeOf(&y.Call) &&
		inspect.SameOrigin(engine.Origin(x.Call.Value), engine.Origin(y.Call.Value)) &&
		slices.EqualFunc(x.Call.Args, y.Call.Args, func(a, b ssa.Value) bool { return inspect.SameOrigin(engine.Origin(a), engine.Origin(b)) })
}

// cancelsNew reports whether the code calls cancel directly after the call made. The
// function then makes a context that is done on purpose, so that the next call does not wait:
//
//	ctx, cancel := context.WithCancel(context.Background())
//	cancel()
//	srv.Shutdown(ctx)
func cancelsNew(cancel, made *ssa.Call) bool {
	if !inspect.IsContextFunc(made, "WithCancel", "WithCancelCause") || made.Block() != cancel.Block() {
		return false
	}
	instrs := made.Block().Instrs
	mi := slices.Index(instrs, ssa.Instruction(made))
	ci := slices.Index(instrs, ssa.Instruction(cancel))
	if mi < 0 || ci <= mi {
		return false
	}
	between := instrs[mi+1 : ci]
	return !slices.ContainsFunc(between, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Extract, *ssa.Store, *ssa.DebugRef:
			return false
		case *ssa.UnOp:
			return x.Op != token.MUL
		}
		return true
	})
}

// endsGroup reports whether call is the Wait of the group that the call made gives.
func endsGroup(call, made *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if !engine.SSAFuncIs(callee, "(*golang.org/x/sync/errgroup.Group).Wait") {
		return false
	}
	ext, ok := inspect.ContextValue(call.Call.Args[0]).(*ssa.Extract)
	return ok && ext.Index == 0 && ext.Tuple == made
}

func reportEndedContext(c *inspect.Checker, fn *ssa.Function, call ssa.CallInstruction, end ending) {
	name := engine.CalleeOf(call.Common()).Name()
	when := ""
	if _, ok := call.(*ssa.Defer); ok || end.at.Parent() != fn {
		when = "when it returns, "
	}
	at := engine.PosOf(end.at)
	c.Emit(fn, report.RuleEndedContext, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the call of "+name+" gets a context that already ended",
		fmt.Sprintf("%sthe function calls %s with a context that ended at %s; the call fails at once", when, name, c.At(at)),
		[]report.Evidence{
			{Pos: at, Label: end.why},
			{Pos: call.Pos(), Label: "the code uses the context here", Kind: report.StepConflict},
		})
}
