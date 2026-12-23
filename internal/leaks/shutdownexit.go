package leaks

import (
	"fmt"
	"go/types"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// The methods of an http.Server that serve requests return http.ErrServerClosed when Shutdown
// starts, not when it is complete. Code that ends the program after each error then also ends it
// during a shutdown:
//
//	go func() {
//		log.Fatal(srv.ListenAndServe())
//	}()
//	<-stop
//	srv.Shutdown(ctx) // the goroutine ends the program before this returns

// checkServeExits reports the code that ends the program when a server stops, if other code
// waits in Shutdown at that time.
func (c *checker) checkServeExits(serves, shutdowns []*ssa.Call, ends *programEnds) {
	for _, serve := range serves {
		end := endsProgram(serve)
		if end == nil {
			continue
		}
		server := ends.object(serve.Call.Args[0])
		i := slices.IndexFunc(shutdowns, func(shutdown *ssa.Call) bool {
			return server != nil && ends.object(shutdown.Call.Args[0]) == server && ends.goroutine(shutdown.Parent()) != ends.goroutine(serve.Parent())
		})
		if i < 0 {
			continue
		}
		name := serve.Call.StaticCallee().Name()
		c.emit(serve.Parent(), report.RuleShutdownWait, engine.PosOf(end), "shutdown-without-wait",
			"the program ends before the shutdown of the server is complete",
			fmt.Sprintf("%s returns http.ErrServerClosed when Shutdown at %s starts, and this statement then ends the program before Shutdown has waited for the active requests; continue if the error is http.ErrServerClosed",
				name, c.at(shutdowns[i].Pos())),
			[]report.Evidence{
				{Pos: serve.Pos(), Label: "returns immediately when Shutdown starts"},
				{Pos: shutdowns[i].Pos(), Label: "Shutdown waits for the active requests"},
				{Pos: engine.PosOf(end), Label: "the program ends here", Kind: report.StepConflict},
			})
	}
}

// endsProgram returns the instruction that ends the program after serve returned
// http.ErrServerClosed. It returns nil if there is none, or if the path to it has a condition that
// can know about the shutdown.
func endsProgram(serve *ssa.Call) ssa.Instruction {
	notAfter := notAfterShutdown(serve)
	blocked := func(from, to *ssa.BasicBlock) bool {
		if len(from.Succs) < 2 {
			return false
		}
		// Stop at each condition that notAfterShutdown does not know: it can test a flag that the
		// shutdown sets.
		return notAfter(from, to) || !slices.ContainsFunc(from.Succs, func(other *ssa.BasicBlock) bool { return notAfter(from, other) })
	}
	stop := func(instr ssa.Instruction) bool { return waitsHere(instr, 0) }
	for _, b := range serve.Parent().Blocks {
		for i, instr := range b.Instrs {
			if exits(b, i) && engine.Reaches(serve, instr, stop, blocked) {
				return instr
			}
		}
	}
	return nil
}

// exitName matches the names of functions that end the program.
var exitName = regexp.MustCompile(`(?i)fatal|exit|panic|die|abort`)

// exits reports whether the instruction with the index i in b ends the program.
func exits(b *ssa.BasicBlock, i int) bool {
	last, _ := b.Instrs[len(b.Instrs)-1].(*ssa.Panic)
	call, ok := b.Instrs[i].(*ssa.Call)
	if !ok {
		return last != nil && b.Instrs[i] == last && last.Pos().IsValid() && !hasDefer(b.Parent())
	}
	obj := call.Call.Method
	if callee := call.Call.StaticCallee(); callee != nil {
		obj, _ = callee.Object().(*types.Func)
	}
	if obj == nil || obj.Pkg() == nil || obj.Pkg().Path() == "testing" || obj.Pkg().Path() == "runtime" {
		return false
	}
	if call.Call.IsInvoke() {
		return strings.HasPrefix(obj.Name(), "Fatal") && call.Call.Signature().Results().Len() == 0
	}
	if last != nil && !last.Pos().IsValid() && exitName.MatchString(obj.Name()) {
		// The SSA form has a panic without a position after a call that does not return.
		return !slices.ContainsFunc(b.Instrs[i+1:], func(instr ssa.Instruction) bool {
			_, ok := instr.(ssa.CallInstruction)
			return ok
		})
	}
	return logsFatal(call)
}

func hasDefer(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			_, ok := instr.(*ssa.Defer)
			return ok
		})
	})
}

// logsFatal reports whether call writes a message of zerolog that ends the program, as in
// log.Fatal().Err(err).Msg("server").
func logsFatal(call *ssa.Call) bool {
	if last := call.Call.StaticCallee(); last == nil || !slices.Contains([]string{"Msg", "Msgf", "Send"}, last.Name()) {
		return false
	}
	for range engine.MaxSteps {
		callee := call.Call.StaticCallee()
		if callee == nil || callee.Pkg == nil || !strings.HasPrefix(callee.Pkg.Pkg.Path(), "github.com/rs/zerolog") {
			return false
		}
		if callee.Name() == "Fatal" {
			return true
		}
		if len(call.Call.Args) == 0 {
			return false
		}
		event, ok := call.Call.Args[0].(*ssa.Call)
		if !ok {
			return false
		}
		call = event
	}
	return false
}
