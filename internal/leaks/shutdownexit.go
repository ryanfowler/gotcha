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
		server := ends.server(serve.Call.Args[0])
		i := slices.IndexFunc(shutdowns, func(shutdown *ssa.Call) bool {
			return server != nil && ends.server(shutdown.Call.Args[0]) == server && ends.goroutine(shutdown.Parent()) != ends.goroutine(serve.Parent())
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
		// The edges of a condition that notAfterShutdown knows are not both open.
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
	if !slices.Contains([]string{"Msg", "Msgf", "Send"}, call.Call.StaticCallee().Name()) {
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

// server returns a value that identifies the http.Server to which v points: the field or the
// package variable that keeps it, or else the instruction that makes it. It follows the server
// into and out of the functions of the package. The result is nil if the server is not known.
func (p *programEnds) server(v ssa.Value) any {
	for range engine.MaxSteps {
		v = origin(v)
		if load, ok := v.(*ssa.UnOp); ok {
			v = load.X
		}
		switch x := v.(type) {
		case *ssa.FieldAddr:
			if field, ok := engine.FieldVar(x); ok {
				return field
			}
			return nil
		case *ssa.Global:
			return x
		case *ssa.Alloc:
			if field := keptIn(x); field != nil {
				return field
			}
			return x
		case *ssa.Parameter:
			call := p.soleUse(x.Parent())
			i := slices.Index(x.Parent().Params, x)
			if call == nil || i < 0 || i >= len(call.Common().Args) {
				return nil
			}
			v = call.Common().Args[i]
		case *ssa.Extract:
			if v = onlyResult(x.Tuple, x.Index); v == nil {
				return nil
			}
		case *ssa.Call:
			result := onlyResult(x, 0)
			if result == nil {
				return x
			}
			v = result
		default:
			return nil
		}
	}
	return nil
}

// keptIn returns the field that keeps a pointer to the new object, or nil.
func keptIn(object *ssa.Alloc) *types.Var {
	for _, ref := range *object.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Val == object {
			if addr, ok := store.Addr.(*ssa.FieldAddr); ok {
				if field, ok := engine.FieldVar(addr); ok {
					return field
				}
			}
		}
	}
	return nil
}

// onlyResult returns the value that a function of this package returns as its result with the
// index i, if each return statement returns this value or nil. Else it returns nil.
func onlyResult(v ssa.Value, i int) ssa.Value {
	call, ok := v.(*ssa.Call)
	if !ok || call.Call.StaticCallee() == nil {
		return nil
	}
	var only ssa.Value
	for _, b := range call.Call.StaticCallee().Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok {
			continue
		}
		result := origin(engine.ReturnedValue(ret, i))
		if isNilConst(result) {
			continue
		}
		if only != nil && result != only {
			return nil
		}
		only = result
	}
	return only
}

// goroutine returns the outermost function that is known to run in the same goroutine as fn.
func (p *programEnds) goroutine(fn *ssa.Function) *ssa.Function {
	for range engine.MaxSteps {
		call := p.soleUse(fn)
		if call == nil {
			break
		}
		if _, ok := call.(*ssa.Go); ok {
			break
		}
		fn = call.Parent()
	}
	return fn
}

// soleUse returns the call of fn, if this is the only use of fn in the package.
func (p *programEnds) soleUse(fn *ssa.Function) ssa.CallInstruction {
	if fn.Parent() != nil {
		return soleCall(fn)
	}
	if len(p.uses[fn]) != 1 {
		return nil
	}
	call, ok := p.uses[fn][0].(ssa.CallInstruction)
	if !ok || call.Common().Value != fn {
		return nil
	}
	return call
}
