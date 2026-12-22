package leaks

import (
	"fmt"
	"go/token"
	"go/types"
	"regexp"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkShutdowns reports a call of a method Shutdown that does not give the active
// work time to end. There are two reasons:
//
//   - The context is already done, so Shutdown does not wait.
//   - A goroutine calls the method Shutdown of an http.Server. The Serve method then
//     returns immediately, and the main function ends the program.
func (c *checker) checkShutdowns() {
	for _, fn := range c.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if call, ok := instr.(ssa.CallInstruction); ok && !c.skip(instr.Pos()) {
					c.checkShutdownContext(fn, call)
				}
			}
		}
	}
	if c.pass.Pkg.Name() != "main" {
		return
	}
	ends := &programEnds{checker: c, seen: make(map[*ssa.Function]bool)}
	for _, fn := range c.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if start, ok := instr.(*ssa.Go); ok {
					c.checkShutdownGoroutine(fn, start, ends)
				}
			}
		}
	}
}

// checkShutdownContext checks the context of a call of a method Shutdown.
func (c *checker) checkShutdownContext(fn *ssa.Function, call ssa.CallInstruction) {
	ctx := shutdownContext(call.Common())
	if ctx == nil {
		return
	}
	done := doneBefore(ctx, call)
	if done == nil {
		return
	}
	work := "work"
	if isServerMethod(call.Common(), "Shutdown") {
		work = "requests"
	}
	c.emit(fn, report.RuleShutdownWait, call.Pos(), "shutdown-without-wait",
		"Shutdown does not wait for the active "+work,
		fmt.Sprintf("the context of Shutdown is already done at %s, so Shutdown cannot wait for the active %s; give it a new context with a timeout, such as context.WithTimeout(context.Background(), 10*time.Second)", c.at(done.Pos()), work),
		[]report.Evidence{
			{Pos: done.Pos(), Label: "the context is done after this"},
			{Pos: call.Pos(), Label: "Shutdown cannot wait", Kind: report.StepConflict},
		})
}

// shutdownContext returns the context that a call gives to a method Shutdown, or
// nil. A method of this package can make its own context, so it does not count.
func shutdownContext(call *ssa.CallCommon) ssa.Value {
	args := call.Args
	if call.IsInvoke() {
		if call.Method.Name() != "Shutdown" {
			return nil
		}
	} else {
		callee := call.StaticCallee()
		if callee == nil || callee.Name() != "Shutdown" || callee.Signature.Recv() == nil || len(callee.Blocks) > 0 {
			return nil
		}
		args = args[1:]
	}
	if len(args) != 1 || types.TypeString(args[0].Type(), nil) != "context.Context" {
		return nil
	}
	return args[0]
}

// checkShutdownGoroutine checks a goroutine of fn that shuts down the server that
// fn runs.
func (c *checker) checkShutdownGoroutine(fn *ssa.Function, start *ssa.Go, ends *programEnds) {
	lit, ok := start.Call.Value.(*ssa.MakeClosure)
	if !ok {
		return
	}
	for _, b := range lit.Fn.(*ssa.Function).Blocks {
		for _, instr := range b.Instrs {
			shutdown, ok := instr.(*ssa.Call)
			if !ok || !isServerMethod(&shutdown.Call, "Shutdown") {
				continue
			}
			server := origin(shutdown.Call.Args[0])
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					serve, ok := instr.(*ssa.Call)
					if !ok || !isServerMethod(&serve.Call, "Serve", "ServeTLS", "ListenAndServe", "ListenAndServeTLS") ||
						!sameOrigin(origin(serve.Call.Args[0]), server) || !engine.MayPrecede(start, serve, nil) {
						continue
					}
					end := ends.after(serve)
					if end == nil {
						continue
					}
					c.emit(fn, report.RuleShutdownWait, shutdown.Pos(), "shutdown-without-wait",
						"the program does not wait for the shutdown of the server",
						fmt.Sprintf("%s at %s returns when this goroutine calls Shutdown, and the program then ends at %s before Shutdown has waited for the active requests; let the main function wait for the goroutine",
							serve.Call.StaticCallee().Name(), c.at(serve.Pos()), c.at(engine.PosOf(end))),
						[]report.Evidence{
							{Pos: serve.Pos(), Label: "returns immediately when Shutdown starts"},
							{Pos: engine.PosOf(end), Label: "the program can end here"},
							{Pos: shutdown.Pos(), Label: "Shutdown still waits for the active requests", Kind: report.StepConflict},
						})
					return
				}
			}
		}
	}
}

// programEnds finds the ends of the program.
type programEnds struct {
	*checker
	seen map[*ssa.Function]bool // the functions that after examines
}

// after returns an instruction that ends the program after call, on a path that
// does not wait for another goroutine. It returns nil if there is none. If call
// runs a server, the path is the one after a shutdown.
func (p *programEnds) after(call *ssa.Call) ssa.Instruction {
	fn := call.Parent()
	if p.seen[fn] {
		return nil
	}
	p.seen[fn] = true
	defer delete(p.seen, fn)
	var ends []ssa.Instruction
	isMain := fn.Name() == "main" && fn.Parent() == nil
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Defer:
				if canWait(&x.Call, 0) {
					return nil
				}
			case *ssa.Call:
				if isNoReturnCall(x) {
					ends = append(ends, x)
				}
			case *ssa.Return:
				if isMain || p.endsAfterReturn(fn) {
					ends = append(ends, x)
				}
			}
		}
	}
	wait := func(instr ssa.Instruction) bool {
		return waitsHere(instr, 0) || slices.Contains(ends, instr)
	}
	for _, end := range ends {
		if engine.Reaches(call, end, wait, notAfterShutdown(call)) {
			return end
		}
	}
	return nil
}

// endsAfterReturn reports whether the program ends after a call of fn returns, at
// each call in the package.
func (p *programEnds) endsAfterReturn(fn *ssa.Function) bool {
	found := false
	for _, caller := range p.prog.Funcs {
		for _, b := range caller.Blocks {
			for _, instr := range b.Instrs {
				for _, op := range instr.Operands(nil) {
					if *op != fn {
						continue
					}
					call, ok := instr.(*ssa.Call)
					if !ok || call.Call.Value != fn || p.after(call) == nil {
						return false
					}
					found = true
				}
			}
		}
	}
	return found
}

// notAfterShutdown returns the edges that the program does not take after the
// server of the call stops: the error is then http.ErrServerClosed.
func notAfterShutdown(serve *ssa.Call) func(from, to *ssa.BasicBlock) bool {
	if !isServerMethod(&serve.Call, "Serve", "ServeTLS", "ListenAndServe", "ListenAndServeTLS") {
		return nil
	}
	isError := func(v ssa.Value) bool {
		phi, ok := v.(*ssa.Phi)
		return v == serve || ok && slices.Contains(phi.Edges, ssa.Value(serve))
	}
	return func(from, to *ssa.BasicBlock) bool {
		branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
		if !ok || from.Succs[0] == from.Succs[1] {
			return false
		}
		cond, holds := branch.Cond, true
		if not, ok := cond.(*ssa.UnOp); ok && not.Op == token.NOT {
			cond, holds = not.X, false
		}
		switch x := cond.(type) {
		case *ssa.BinOp:
			if x.Op != token.EQL && x.Op != token.NEQ {
				return false
			}
			err, other := x.X, x.Y
			if !isError(err) {
				err, other = other, err
			}
			if !isError(err) {
				return false
			}
			switch {
			case isServerClosed(other):
				holds = holds == (x.Op == token.EQL)
			case isNilConst(other):
				holds = holds == (x.Op == token.NEQ)
			default:
				return false
			}
		case *ssa.Call:
			callee := x.Call.StaticCallee()
			if callee == nil || callee.RelString(nil) != "errors.Is" || !isError(x.Call.Args[0]) || !isServerClosed(x.Call.Args[1]) {
				return false
			}
		default:
			return false
		}
		return (to == from.Succs[0]) != holds
	}
}

func isServerClosed(v ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	if !ok {
		return false
	}
	g, ok := load.X.(*ssa.Global)
	return ok && g.RelString(nil) == "net/http.ErrServerClosed"
}

// isServerMethod reports whether a call runs one of the methods of http.Server.
func isServerMethod(call *ssa.CallCommon, names ...string) bool {
	callee := call.StaticCallee()
	return callee != nil && slices.ContainsFunc(names, func(name string) bool {
		return callee.Name() == name && callee.RelString(nil) == "(*net/http.Server)."+name
	})
}

// waitName matches the names of functions that can wait for other goroutines.
var waitName = regexp.MustCompile(`^(Wait|Join|Shutdown|Stop|Close|Sleep|Lock|Run|Graceful|Drain)`)

// maxWaitCalls is the largest number of calls that canWait follows.
const maxWaitCalls = 4

// waitsHere reports whether instr can wait for another goroutine.
func waitsHere(instr ssa.Instruction, depth int) bool {
	switch x := instr.(type) {
	case *ssa.UnOp:
		return x.Op == token.ARROW
	case *ssa.Select:
		return x.Blocking
	case *ssa.Send:
		return true
	case *ssa.Call:
		return canWait(&x.Call, depth)
	case *ssa.Defer:
		return canWait(&x.Call, depth)
	}
	return false
}

// canWait reports whether a call can wait for another goroutine. The names of the
// functions tell this if their code is not known.
func canWait(call *ssa.CallCommon, depth int) bool {
	if _, ok := call.Value.(*ssa.Builtin); ok {
		return false
	}
	if call.IsInvoke() {
		return waitName.MatchString(call.Method.Name())
	}
	callee := call.StaticCallee()
	if callee == nil {
		return !isCancelFunc(origin(call.Value))
	}
	if len(callee.Blocks) == 0 {
		return waitName.MatchString(callee.Name()) && !isFileMethod(callee)
	}
	if depth == maxWaitCalls {
		return true
	}
	return slices.ContainsFunc(callee.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool { return waitsHere(instr, depth+1) })
	})
}

// isFileMethod reports whether fn is a method of a package whose Close methods
// do not wait for goroutines of the program.
func isFileMethod(fn *ssa.Function) bool {
	return fn.Pkg != nil && slices.Contains([]string{"os", "net", "io"}, fn.Pkg.Pkg.Path())
}

// doneBefore returns an instruction that runs before the call at, and after which
// the context ctx is done: a receive from its Done channel, or a call of its cancel
// function. It returns nil if there is none.
func doneBefore(ctx ssa.Value, at ssa.CallInstruction) ssa.Instruction {
	for range engine.MaxSteps {
		points := []ssa.Instruction{at}
		if _, ok := at.(*ssa.Defer); ok {
			points = runsOf(at)
		}
		for _, point := range points {
			if done := doneAt(ctx, point); done != nil {
				return done
			}
		}
		if at = soleCall(at.Parent()); at == nil {
			return nil
		}
	}
	return nil
}

// runsOf returns the points of the function where a deferred call can run.
func runsOf(deferred ssa.Instruction) []ssa.Instruction {
	var runs []ssa.Instruction
	for _, b := range deferred.Parent().Blocks {
		for _, instr := range b.Instrs {
			if _, ok := instr.(*ssa.RunDefers); ok && engine.MayPrecede(deferred, instr, nil) {
				runs = append(runs, instr)
			}
		}
	}
	return runs
}

// soleCall returns the call, the defer statement, or the go statement that runs the
// function literal fn, if this is the only use of the literal.
func soleCall(fn *ssa.Function) ssa.CallInstruction {
	if fn.Parent() == nil {
		return nil
	}
	var sole ssa.CallInstruction
	for _, b := range fn.Parent().Blocks {
		for _, instr := range b.Instrs {
			for _, op := range instr.Operands(nil) {
				if lit, ok := (*op).(*ssa.MakeClosure); *op == nil || *op != fn && !(ok && lit.Fn == fn) {
					continue
				}
				if _, ok := instr.(*ssa.MakeClosure); ok {
					continue
				}
				call, ok := instr.(ssa.CallInstruction)
				if !ok || sole != nil {
					return nil
				}
				sole = call
			}
		}
	}
	return sole
}

// doneAt is doneBefore for one point of the function.
func doneAt(ctx ssa.Value, at ssa.Instruction) ssa.Instruction {
	for range engine.MaxSteps {
		ctx = origin(ctx)
		if done := doneItself(ctx, at); done != nil {
			return done
		}
		// A context is done if its parent is done.
		if result, ok := ctx.(*ssa.Extract); ok && result.Index == 0 {
			ctx = result.Tuple
		}
		call, ok := ctx.(*ssa.Call)
		if !ok || !isContextFunc(call, "WithCancel", "WithCancelCause", "WithTimeout", "WithTimeoutCause", "WithDeadline", "WithDeadlineCause", "WithValue") {
			return nil
		}
		ctx = call.Call.Args[0]
	}
	return nil
}

// doneItself is doneAt without the parents of the context.
func doneItself(ctx ssa.Value, at ssa.Instruction) ssa.Instruction {
	isDone := func(ch ssa.Value) bool {
		call, ok := origin(ch).(*ssa.Call)
		return ok && call.Call.IsInvoke() && call.Call.Method.Name() == "Done" && sameOrigin(origin(call.Call.Value), ctx)
	}
	for b := at.Block(); b != nil; b = b.Idom() {
		for _, instr := range b.Instrs {
			if instr == at {
				break
			}
			switch x := instr.(type) {
			case *ssa.UnOp:
				if x.Op == token.ARROW && isDone(x.X) {
					return x
				}
			case *ssa.Call:
				cancel, ok := origin(x.Call.Value).(*ssa.Extract)
				result, isResult := ctx.(*ssa.Extract)
				if ok && isResult && isCancelFunc(cancel) && cancel.Tuple == result.Tuple {
					return x
				}
			}
		}
		if len(b.Preds) == 1 {
			if state := engine.SelectedCase(b.Preds[0], b); state != nil && state.Dir == types.RecvOnly && isDone(state.Chan) {
				return b.Preds[0].Instrs[len(b.Preds[0].Instrs)-1].(*ssa.If).Cond.(*ssa.BinOp).X.(*ssa.Extract).Tuple.(*ssa.Select)
			}
		}
	}
	return nil
}

// isCancelFunc reports whether v is the cancel function of a context.
func isCancelFunc(v ssa.Value) bool {
	result, ok := v.(*ssa.Extract)
	if !ok || result.Index != 1 {
		return false
	}
	call, ok := result.Tuple.(*ssa.Call)
	return ok && (isContextFunc(call, "WithCancel", "WithCancelCause", "WithTimeout", "WithTimeoutCause", "WithDeadline", "WithDeadlineCause") ||
		call.Call.StaticCallee() != nil && call.Call.StaticCallee().RelString(nil) == "os/signal.NotifyContext")
}

func isContextFunc(call *ssa.Call, names ...string) bool {
	callee := call.Call.StaticCallee()
	return callee != nil && callee.Pkg != nil && callee.Pkg.Pkg.Path() == "context" && slices.Contains(names, callee.Name())
}

// origin follows the copies of a value to variables that are assigned once, also
// from a closure to the function that makes it.
func origin(v ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.FreeVar:
			if bound, ok := engine.CapturedValue(x); ok {
				v = bound
				continue
			}
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if value, ok := engine.SoleValue(x.X); ok {
					v = value
					continue
				}
			}
		}
		break
	}
	return v
}

// sameOrigin reports whether two results of origin are the same value, or the same
// field of one object.
func sameOrigin(a, b ssa.Value) bool {
	if a == b {
		return true
	}
	x, ok := a.(*ssa.UnOp)
	y, ok2 := b.(*ssa.UnOp)
	if !ok || !ok2 || x.Op != token.MUL || y.Op != token.MUL {
		return false
	}
	if x.X == y.X {
		_, global := x.X.(*ssa.Global)
		return global
	}
	f, ok := x.X.(*ssa.FieldAddr)
	g, ok2 := y.X.(*ssa.FieldAddr)
	return ok && ok2 && f.Field == g.Field && sameOrigin(origin(f.X), origin(g.X))
}
