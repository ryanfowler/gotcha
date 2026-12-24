package leaks

import (
	"go/token"
	"regexp"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// endsProcess matches the functions that write a message and end the process.
var endsProcess = regexp.MustCompile(`^(log|\(\*log\.Logger\)|github\.com/golang/glog|k8s\.io/klog(/v2)?|\(?\*?github\.com/sirupsen/logrus(\.(Logger|Entry|FieldLogger|StdLogger|Ext1FieldLogger)\))?|\(\*go\.uber\.org/zap\.(Sugared)?Logger\))\.Fatal(f|ln|w)?$`)

// maxHandlerCalls is the number of calls from a handler to the function that ends the process.
const maxHandlerCalls = 3

// checkFatalHandlers reports the calls that stop a server because one request failed:
//
//	func (s *server) get(w http.ResponseWriter, r *http.Request) {
//		user, err := s.load(r.FormValue("id"))
//		if err != nil {
//			log.Fatal(err)
//		}
func (c *checker) checkFatalHandlers() {
	for _, handler := range c.prog.Funcs {
		if c.skip(handler.Pos()) || !isHandler(handler) {
			continue
		}
		// path has the calls that lead from the handler to a function.
		seen := make(map[*ssa.Call]bool)
		var visit func(fn *ssa.Function, path []*ssa.Call)
		visit = func(fn *ssa.Function, path []*ssa.Call) {
			anyInstr(fn, func(instr ssa.Instruction) bool {
				call, ok := instr.(*ssa.Call)
				if !ok {
					return false
				}
				if callee := calleeOf(&call.Call); callee != nil && endsProcess.MatchString(callee.FullName()) || logsFatal(call) {
					if !needsImpossibleError(call, path) {
						c.reportFatalHandler(handler, fn, path, call)
					}
				} else if next := call.Call.StaticCallee(); next != nil && next.Pkg == handler.Pkg && !seen[call] && len(path) < maxHandlerCalls {
					seen[call] = true
					visit(next, append(slices.Clip(path), call))
				}
				return false
			})
		}
		visit(handler, nil)
	}
}

// failsInTheory matches the functions whose error is always nil in practice. The code can then never reach log.Fatal.
var failsInTheory = regexp.MustCompile(`^encoding/json\.Marshal(Indent)?$|^os\.Hostname$|^crypto/rand\.Read$`)

// needsImpossibleError reports whether the code runs fatal only for an error from a function of failsInTheory. path has the
// calls that lead to the function of fatal, which can get the error as an argument.
func needsImpossibleError(fatal *ssa.Call, path []*ssa.Call) (impossible bool) {
	engine.Conditions(fatal, func(branch *ssa.If, holds bool) {
		compare, ok := branch.Cond.(*ssa.BinOp)
		if !ok || !isNilConst(compare.Y) || !isError(compare.X.Type()) || (compare.Op == token.NEQ) != holds {
			return
		}
		err := engine.Origin(compare.X)
		for i := len(path) - 1; i >= 0; i-- {
			param, ok := err.(*ssa.Parameter)
			if !ok {
				break
			}
			at := slices.Index(param.Parent().Params, param)
			if at < 0 || at >= len(path[i].Call.Args) {
				break
			}
			err = engine.Origin(path[i].Call.Args[at])
		}
		if result, ok := err.(*ssa.Extract); ok {
			made, _ := result.Tuple.(*ssa.Call)
			impossible = impossible || made != nil && calleeOf(&made.Call) != nil && failsInTheory.MatchString(calleeOf(&made.Call).FullName())
		}
	})
	return impossible
}

func (c *checker) reportFatalHandler(handler, fn *ssa.Function, path []*ssa.Call, fatal *ssa.Call) {
	evidence := []report.Evidence{{Pos: handler.Pos(), Label: "this function handles a request"}}
	for _, call := range path {
		evidence = append(evidence, report.Evidence{Pos: call.Pos(), Label: "this calls " + call.Call.StaticCallee().Name()})
	}
	evidence = append(evidence, report.Evidence{Pos: fatal.Pos(), Label: "this call ends the process", Kind: report.StepConflict})
	c.emit(fn, report.RuleFatalInHandler, fatal.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"one failed request stops the server for all clients",
		"the request handler "+engine.Frame(handler).RelString(c.pass.Pkg)+" at "+c.at(handler.Pos())+" leads to this call, which ends the process; send an error to the client and return",
		evidence)
}
