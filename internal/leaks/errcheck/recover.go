package errcheck

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckUselessRecovers reports the calls of recover that always give nil. A call stops a panic only if a deferred
// function makes it directly:
//
//	defer recover()                    // no function calls recover here
//	defer func() { handlePanic() }()   // handlePanic is not the deferred function
//	if r := recover(); r != nil { ... } // in a function that the code calls without defer
func CheckUselessRecovers(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(ssa.CallInstruction)
				if !ok || !inspect.IsBuiltin(call.Common(), "recover") {
					continue
				}
				if _, ok := call.(*ssa.Call); !ok {
					if _, ok := call.(*ssa.Defer); ok && (isDeferred(c, fn) || onlyRuns(fn, call)) {
						continue // the end of a deferred function runs recover
					}
					reportUselessRecover(c, fn, call.Pos(), token.NoPos, "the statement runs recover itself, and not a function that calls it, so recover does not stop the panic; use a function literal that calls recover")
				} else if use := notDeferred(c, fn); use != nil {
					reportUselessRecover(c, fn, call.Pos(), use.Pos(), "the code calls this function without defer at "+c.At(use.Pos())+", and recover works only directly in a deferred function, so it always gives nil here; defer this function itself")
				}
			}
		}
	}
}

// onlyRuns reports whether fn does nothing else than call. Such a function, as in func Quiet() { defer recover() }, is
// useful only in a defer statement, maybe of a different package.
func onlyRuns(fn *ssa.Function, call ssa.CallInstruction) bool {
	return !inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch instr.(type) {
		case *ssa.RunDefers, *ssa.Return, *ssa.DebugRef:
			return false
		}
		return instr != call
	})
}

// isDeferred reports whether a defer statement of the package calls fn.
func isDeferred(c *inspect.Checker, fn *ssa.Function) bool {
	uses := c.FindCallers()[fn]
	if fn.Parent() != nil {
		uses = []ssa.Instruction{inspect.SoleCall(fn)}
	}
	return slices.ContainsFunc(uses, func(use ssa.Instruction) bool {
		_, ok := use.(*ssa.Defer)
		return ok
	})
}

// notDeferred returns a call of fn, if the package shows each use of fn, and none of them is a defer statement.
// Otherwise, it returns nil.
func notDeferred(c *inspect.Checker, fn *ssa.Function) (use ssa.CallInstruction) {
	if fn.Parent() != nil {
		use = inspect.SoleCall(fn)
		if _, ok := use.(*ssa.Defer); ok {
			return nil
		}
		return use
	}
	for _, instr := range c.FindCallers()[fn] {
		call, ok := instr.(ssa.CallInstruction)
		if _, deferred := call.(*ssa.Defer); !ok || deferred || call.Common().Value != fn {
			return nil
		}
		use = call
	}
	// Other packages can use an exported function in a different way.
	if token.IsExported(fn.Name()) && c.Pass.Pkg.Name() != "main" && !inDeferred(use) {
		return nil
	}
	return use
}

// inDeferred reports whether a deferred function literal, which does not call recover itself, makes the call. The author
// then wants the called function to stop a panic.
func inDeferred(call ssa.CallInstruction) bool {
	if call == nil {
		return false
	}
	_, ok := inspect.SoleCall(call.Parent()).(*ssa.Defer)
	return ok
}

func reportUselessRecover(c *inspect.Checker, fn *ssa.Function, call, use token.Pos, why string) {
	var evidence []report.Evidence
	if use.IsValid() {
		evidence = append(evidence, report.Evidence{Pos: use, Label: "the code calls the function here, without defer"})
	}
	c.Emit(fn, report.RuleUselessRecover, call, engine.Frame(fn).RelString(c.Pass.Pkg),
		"this recover never stops a panic", why,
		append(evidence, report.Evidence{Pos: call, Label: "recover always gives nil here", Kind: report.StepConflict}))
}
