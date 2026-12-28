package resource

import (
	"fmt"
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckShutdowns reports a call of a method Shutdown that does not give the active
// work time to end. There are three reasons:
//
//   - The context is already done, so Shutdown does not wait.
//   - A goroutine calls the method Shutdown of an http.Server. The Serve method then
//     returns immediately, and the main function ends the program.
//   - A goroutine runs the server, and ends the program after each error of the server.
func CheckShutdowns(c *inspect.Checker) {
	var serves, shutdowns []*ssa.Call // the calls of the methods of http.Server
	var starts []*ssa.Go
	for _, fn := range c.Prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if c.Skip(instr.Pos()) {
					continue
				}
				if call, ok := instr.(ssa.CallInstruction); ok {
					checkShutdownContext(c, fn, call)
				}
				switch x := instr.(type) {
				case *ssa.Go:
					starts = append(starts, x)
				case *ssa.Call:
					if isServerMethod(&x.Call, serveMethods...) {
						serves = append(serves, x)
					} else if isServerMethod(&x.Call, "Shutdown") {
						shutdowns = append(shutdowns, x)
					}
				}
			}
		}
	}
	if len(serves) == 0 || len(shutdowns) == 0 {
		return
	}
	ends := &programEnds{c.FindCallers(), make(map[*ssa.Function]bool)}
	if c.Pass.Pkg.Name() == "main" {
		for _, start := range starts {
			if serve := checkShutdownGoroutine(c, start.Parent(), start, ends); serve != nil {
				serves = slices.DeleteFunc(serves, func(call *ssa.Call) bool { return call == serve })
			}
		}
	}
	checkServeExits(c, serves, shutdowns, ends)
}

// checkShutdownContext checks the context of a call of a method Shutdown.
func checkShutdownContext(c *inspect.Checker, fn *ssa.Function, call ssa.CallInstruction) {
	ctx := shutdownContext(call.Common())
	if ctx == nil {
		return
	}
	end, ok := endsBefore(ctx, call)
	if !ok {
		return
	}
	done := engine.PosOf(end.at)
	work := "work"
	if isServerMethod(call.Common(), "Shutdown") {
		work = "requests"
	}
	c.Emit(fn, report.RuleShutdownWait, call.Pos(), "shutdown-without-wait",
		"Shutdown does not wait for the active "+work,
		fmt.Sprintf("the context of Shutdown is already done at %s, so Shutdown cannot wait for the active %s; give it a new context with a timeout, such as context.WithTimeout(context.Background(), 10*time.Second)", c.At(done), work),
		[]report.Evidence{
			{Pos: done, Label: "the context is done after this"},
			{Pos: call.Pos(), Label: "Shutdown cannot wait", Kind: report.StepConflict},
		})
}

// shutdownContext returns the context that a call gives to a method Shutdown, or
// nil. A method of this package can make its own context, so it does not count. A method
// without a result cannot tell its caller that the wait was not complete. It probably uses
// the context for something else, such as the logger that the context holds.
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
	if len(args) != 1 || call.Signature().Results().Len() == 0 || !engine.TypeIs(args[0].Type(), "context.Context") {
		return nil
	}
	return args[0]
}

// checkShutdownGoroutine checks a goroutine of fn that shuts down the server that
// fn runs. If it reports a problem, it returns the call that runs the server.
func checkShutdownGoroutine(c *inspect.Checker, fn *ssa.Function, start *ssa.Go, ends *programEnds) *ssa.Call {
	lit, ok := start.Call.Value.(*ssa.MakeClosure)
	if !ok {
		return nil
	}
	for _, b := range lit.Fn.(*ssa.Function).Blocks {
		for _, instr := range b.Instrs {
			shutdown, ok := instr.(*ssa.Call)
			if !ok || !isServerMethod(&shutdown.Call, "Shutdown") {
				continue
			}
			server := engine.Origin(shutdown.Call.Args[0])
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					serve, ok := instr.(*ssa.Call)
					if !ok || !isServerMethod(&serve.Call, serveMethods...) ||
						!inspect.SameOrigin(engine.Origin(serve.Call.Args[0]), server) || !engine.MayPrecede(start, serve, nil) {
						continue
					}
					end := ends.after(serve)
					if end == nil {
						continue
					}
					c.Emit(fn, report.RuleShutdownWait, shutdown.Pos(), "shutdown-without-wait",
						"the program does not wait for the shutdown of the server",
						fmt.Sprintf("%s at %s returns when this goroutine calls Shutdown, and the program then ends at %s before Shutdown has waited for the active requests; let the main function wait for the goroutine",
							serve.Call.StaticCallee().Name(), c.At(serve.Pos()), c.At(engine.PosOf(end))),
						[]report.Evidence{
							{Pos: serve.Pos(), Label: "returns immediately when Shutdown starts"},
							{Pos: engine.PosOf(end), Label: "the program can end here"},
							{Pos: shutdown.Pos(), Label: "Shutdown still waits for the active requests", Kind: report.StepConflict},
						})
					return serve
				}
			}
		}
	}
	return nil
}

// programEnds finds the ends of the program.
type programEnds struct {
	inspect.Callers
	// afterReturn has the results of endsAfterReturn. A function that it still examines has the result false, which ends a
	// recursion. All functions of the recursion then get this result, because each of them needs the result of the next one.
	afterReturn map[*ssa.Function]bool
}

// exitCalls has the functions that end the program, or the goroutine that runs main.
var exitCalls = engine.NewFuncSet(map[string]string{
	"os syscall":        "Exit",
	"log (*log.Logger)": "Fatal Fatalf Fatalln Panic Panicf Panicln",
	"runtime":           "Goexit",
})

// after returns an instruction that ends the program after call, on a path that
// does not wait for another goroutine. It returns nil if there is none. The call
// runs a server, and the path is the one after a shutdown.
func (p *programEnds) after(call *ssa.Call) ssa.Instruction {
	fn := call.Parent()
	var exits, returns []ssa.Instruction
	waitsAtReturn := false
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Defer:
				waitsAtReturn = waitsAtReturn || inspect.CanWait(&x.Call, 0)
			case *ssa.Call:
				if exitCalls.HasFunc(engine.CalleeOf(&x.Call)) {
					exits = append(exits, x) // the program does not run deferred calls
				}
			case *ssa.Return:
				returns = append(returns, x)
			}
		}
	}
	stop := func(instr ssa.Instruction) bool {
		return inspect.WaitsHere(instr, 0) || slices.Contains(exits, instr)
	}
	firstReached := func(ends []ssa.Instruction) ssa.Instruction {
		for _, end := range ends {
			if engine.Reaches(call, end, stop, notAfterShutdown(call)) {
				return end
			}
		}
		return nil
	}
	if exit := firstReached(exits); exit != nil || waitsAtReturn || !p.endsAfterReturn(fn) {
		return exit
	}
	return firstReached(returns)
}

// endsAfterReturn reports whether the program ends after fn returns: fn is the main
// function, or the program ends after each call of fn.
func (p *programEnds) endsAfterReturn(fn *ssa.Function) bool {
	if fn.Name() == "main" && fn.Parent() == nil {
		return true
	}
	if ends, known := p.afterReturn[fn]; known {
		return ends
	}
	p.afterReturn[fn] = false
	for _, use := range p.Callers[fn] {
		call, ok := use.(*ssa.Call)
		if !ok || call.Call.Value != fn || p.after(call) == nil {
			return false
		}
	}
	p.afterReturn[fn] = len(p.Callers[fn]) > 0
	return p.afterReturn[fn]
}

// notAfterShutdown returns the edges that the program does not take after the
// server stops. The call is a method of the server, or a function that runs it and
// can return its error. The error of the server is then http.ErrServerClosed.
func notAfterShutdown(call *ssa.Call) func(from, to *ssa.BasicBlock) bool {
	serves := isServerMethod(&call.Call, serveMethods...)
	isError := func(v ssa.Value) bool {
		if result, ok := v.(*ssa.Extract); ok {
			v = result.Tuple
		}
		phi, ok := v.(*ssa.Phi)
		return v == call || ok && slices.Contains(phi.Edges, ssa.Value(call))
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
			switch {
			case !isError(err):
				return false
			case isServerClosed(other):
				holds = holds == (x.Op == token.EQL)
			case serves && engine.IsNilConst(other):
				holds = holds == (x.Op == token.NEQ)
			default:
				return false
			}
		case *ssa.Call:
			callee := x.Call.StaticCallee()
			if !engine.SSAFuncIs(callee, "errors.Is") || !isError(x.Call.Args[0]) || !isServerClosed(x.Call.Args[1]) {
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

// serveMethods are the methods of http.Server that return when Shutdown starts.
var serveMethods = []string{"Serve", "ServeTLS", "ListenAndServe", "ListenAndServeTLS"}

// isServerMethod reports whether a call runs one of the methods of http.Server.
func isServerMethod(call *ssa.CallCommon, names ...string) bool {
	callee := call.StaticCallee()
	return callee != nil && slices.ContainsFunc(names, func(name string) bool {
		return callee.Name() == name && engine.SSAFuncIs(callee, "(*net/http.Server)."+name)
	})
}
