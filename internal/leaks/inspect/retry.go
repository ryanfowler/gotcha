package inspect

import (
	"go/types"
	"reflect"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// RetryAnalyzer finds the functions that call a function again after it gave an error, and exports the fact
// facts.CallsAgain for them.
var RetryAnalyzer = &analysis.Analyzer{
	Name:       "gotcharetries",
	Doc:        "finds the functions that call a parameter again after an error",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.CallsAgain)},
	ResultType: reflect.TypeFor[*retryHelpers](),
	Run: func(pass *analysis.Pass) (any, error) {
		r := &retryHelpers{pass: pass, known: make(map[*types.Func]bool)}
		// A function can give its parameter to one that comes later, so the search continues until it finds nothing new.
		for found := true; found; {
			found = false
			for _, fn := range pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs {
				if obj, ok := fn.Object().(*types.Func); ok && !r.known[obj] && r.examine(fn) {
					r.known[obj], found = true, true
					if obj.Origin() == obj {
						pass.ExportObjectFact(obj, new(facts.CallsAgain))
					}
				}
			}
		}
		return r, nil
	},
}

// retryHelpers tells which functions call a parameter again after an error.
type retryHelpers struct {
	pass  *analysis.Pass
	known map[*types.Func]bool // the functions of this package
}

var (
	// retries matches the names of functions and packages of other modules that call a function again if it fails.
	retries = NameWords{Contains: Words("retry retries backoff untilsuccess")}
	// singleTry matches the names of functions that do not try again.
	singleTry = NameWords{Contains: Words("once noretry no_retry withoutretry without_retry")}
)

// callsAgain reports whether fn calls a function that it gets as a parameter again after a failure. The code of fn tells
// it. The name of a function of a different module is a part of its documentation, so it also tells it.
func (r *retryHelpers) callsAgain(fn *types.Func) bool {
	fn = fn.Origin()
	if r.known[fn] || fn.Pkg() != nil && fn.Pkg() != r.pass.Pkg && r.pass.ImportObjectFact(fn, new(facts.CallsAgain)) {
		return true
	}
	return !InKnownModule(r.pass, fn.Pkg()) && retries.Matches(fn.FullName()) && !singleTry.Matches(fn.Name())
}

// examine reports whether the code of fn calls a parameter again after an error, or gives it to a function that does this.
func (r *retryHelpers) examine(fn *ssa.Function) bool {
	isParameter := func(v ssa.Value) bool {
		_, isParam := engine.Origin(MadeFrom(v)).(*ssa.Parameter)
		_, isFunc := v.Type().Underlying().(*types.Signature)
		return isParam && isFunc
	}
	return slices.ContainsFunc(fn.Params, func(p *ssa.Parameter) bool { return isParameter(p) }) && engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok {
			return false
		}
		if !call.Call.IsInvoke() && isParameter(call.Call.Value) {
			return repeatsAfterError(call)
		}
		next := engine.CalleeOf(&call.Call)
		return next != nil && slices.ContainsFunc(call.Call.Args, isParameter) && r.callsAgain(next)
	})
}

// RetryOf returns the call that calls the function literal fn again after a failure, or nil.
func (c *Checker) RetryOf(fn *ssa.Function) ssa.CallInstruction {
	if fn.Parent() == nil {
		return nil
	}
	helpers := c.Pass.ResultOf[RetryAnalyzer].(*retryHelpers)
	for _, b := range fn.Parent().Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			if callee := engine.CalleeOf(&call.Call); callee == nil || !helpers.callsAgain(callee) {
				continue
			}
			if slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
				closure, ok := MadeFrom(arg).(*ssa.MakeClosure)
				return ok && closure.Fn == fn
			}) {
				return call
			}
		}
	}
	return nil
}

// repeatsAfterError reports whether call can run again with the same arguments after it gave an error. A call with other
// arguments does the work for the next element.
func repeatsAfterError(call *ssa.Call) bool {
	err := errorResult(call)
	if err == nil || slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
		made, ok := engine.Origin(arg).(ssa.Instruction)
		return ok && Repeats(made)
	}) {
		return false
	}
	succeeded := EdgesIfNil(call.Parent(), err)
	return engine.Reaches(call, call, Never, func(from, to *ssa.BasicBlock) bool { return slices.Contains(succeeded, Edge{from, to}) })
}

// errorResult returns the last result of call if it is an error that the code uses, or nil.
func errorResult(call *ssa.Call) ssa.Value {
	if IsError(call.Type()) {
		return call
	}
	for _, ref := range *call.Referrers() {
		if result, ok := ref.(*ssa.Extract); ok && IsError(result.Type()) {
			return result
		}
	}
	return nil
}
