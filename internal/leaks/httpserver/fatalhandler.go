package httpserver

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// endsProcess matches the functions that write a message and end the process.
var endsProcess = inspect.NewFuncSet(map[string]string{
	"log (*log.Logger) github.com/golang/glog k8s.io/klog/v* github.com/sirupsen/logrus " +
		"(*github.com/sirupsen/logrus.Logger) (*github.com/sirupsen/logrus.Entry) " +
		"(github.com/sirupsen/logrus.FieldLogger) (github.com/sirupsen/logrus.StdLogger) " +
		"(github.com/sirupsen/logrus.Ext1FieldLogger) (*go.uber.org/zap.Logger) (*go.uber.org/zap.SugaredLogger)": "Fatal Fatalf Fatalln Fatalw",
})

// maxHandlerCalls is the number of calls from a handler to the function that ends the process.
const maxHandlerCalls = 3

// CheckFatalHandlers reports the calls that stop a server because one request failed:
//
//	func (s *server) get(w http.ResponseWriter, r *http.Request) {
//		user, err := s.load(r.FormValue("id"))
//		if err != nil {
//			log.Fatal(err)
//		}
func CheckFatalHandlers(c *inspect.Checker) {
	for _, handler := range c.Prog.Funcs {
		if c.Skip(handler.Pos()) || !inspect.IsHandler(handler) {
			continue
		}
		// path has the calls that lead from the handler to a function.
		// A function can get a different error from each caller, so seen has each call together with the one before it.
		seen := make(map[[2]*ssa.Call]bool)
		var visit func(fn *ssa.Function, path []*ssa.Call)
		visit = func(fn *ssa.Function, path []*ssa.Call) {
			inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
				call, ok := instr.(*ssa.Call)
				if !ok {
					return false
				}
				if callee := inspect.CalleeOf(&call.Call); endsProcess.HasFunc(callee) || inspect.LogsFatal(call) {
					if !needsImpossibleError(call, path) {
						reportFatalHandler(c, handler, fn, path, call)
					}
					return false
				}
				step := [2]*ssa.Call{nil, call}
				if len(path) > 0 {
					step[0] = path[len(path)-1]
				}
				if next := call.Call.StaticCallee(); next != nil && next.Pkg == handler.Pkg && !seen[step] && len(path) < maxHandlerCalls {
					seen[step] = true
					visit(next, append(slices.Clip(path), call))
				}
				return false
			})
		}
		visit(handler, nil)
	}
}

// failsInTheory matches the functions whose error is always nil in practice. The code can then never reach log.Fatal.
var failsInTheory = inspect.NewFuncSet(map[string]string{
	"encoding/json": "Marshal MarshalIndent",
	"os":            "Hostname",
	"crypto/rand":   "Read",
})

// needsImpossibleError reports whether the code runs fatal only for an error from a function of failsInTheory. path has
// the calls that lead to the function of fatal. The nearest check of an error decides. It can be in a caller.
func needsImpossibleError(fatal *ssa.Call, path []*ssa.Call) bool {
	for at := fatal; ; at, path = path[len(path)-1], path[:len(path)-1] {
		if err := failureBefore(at); err != nil {
			made := sourceOf(err, path)
			return made != nil && failsInTheory.HasFunc(inspect.CalleeOf(&made.Call))
		}
		if len(path) == 0 {
			return false
		}
	}
}

// failureBefore returns the error that is not nil whenever call runs, because the nearest check of an error examines it.
func failureBefore(call *ssa.Call) (err ssa.Value) {
	engine.VisitConditions(call, func(branch *ssa.If, holds bool) bool {
		compare, ok := branch.Cond.(*ssa.BinOp)
		if !ok || compare.Op != token.NEQ && compare.Op != token.EQL || (compare.Op == token.NEQ) != holds {
			return true
		}
		value, other := compare.X, compare.Y
		if engine.IsNilConst(value) {
			value, other = other, value
		}
		if engine.IsNilConst(other) && inspect.IsError(value.Type()) {
			err = value
		}
		return err == nil
	})
	return err
}

// sourceOf returns the call that gives err. If err is a parameter, the last call of path has the argument for it.
func sourceOf(err ssa.Value, path []*ssa.Call) *ssa.Call {
	err = engine.Origin(err)
	for i := len(path) - 1; i >= 0; i-- {
		param, ok := err.(*ssa.Parameter)
		if !ok {
			break
		}
		at := slices.Index(param.Parent().Params, param)
		if at < 0 || at >= len(path[i].Call.Args) {
			return nil
		}
		err = engine.Origin(path[i].Call.Args[at])
	}
	if result, ok := err.(*ssa.Extract); ok {
		err = result.Tuple
	}
	made, _ := err.(*ssa.Call)
	return made
}

func reportFatalHandler(c *inspect.Checker, handler, fn *ssa.Function, path []*ssa.Call, fatal *ssa.Call) {
	evidence := []report.Evidence{{Pos: handler.Pos(), Label: "this function handles a request"}}
	for _, call := range path {
		evidence = append(evidence, report.Evidence{Pos: call.Pos(), Label: "this calls " + call.Call.StaticCallee().Name()})
	}
	evidence = append(evidence, report.Evidence{Pos: fatal.Pos(), Label: "this call ends the process", Kind: report.StepConflict})
	c.Emit(fn, report.RuleFatalInHandler, fatal.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"one failed request stops the server for all clients",
		"the request handler "+engine.Frame(handler).RelString(c.Pass.Pkg)+" at "+c.At(handler.Pos())+" leads to this call, which ends the process; send an error to the client and return",
		evidence)
}
