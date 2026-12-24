package leaks

import (
	"regexp"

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
		seen := make(map[*ssa.Function]bool)
		var visit func(fn *ssa.Function, from *ssa.Call, depth int)
		visit = func(fn *ssa.Function, from *ssa.Call, depth int) {
			if seen[fn] || depth > maxHandlerCalls {
				return
			}
			seen[fn] = true
			anyInstr(fn, func(instr ssa.Instruction) bool {
				call, ok := instr.(*ssa.Call)
				if !ok {
					return false
				}
				if callee := calleeOf(&call.Call); callee != nil && endsProcess.MatchString(callee.FullName()) || logsFatal(call) {
					c.reportFatalHandler(handler, fn, from, call)
				} else if next := call.Call.StaticCallee(); next != nil && next.Pkg == handler.Pkg {
					first := from
					if first == nil {
						first = call
					}
					visit(next, first, depth+1)
				}
				return false
			})
		}
		visit(handler, nil, 0)
	}
}

func (c *checker) reportFatalHandler(handler, fn *ssa.Function, from, fatal *ssa.Call) {
	evidence := []report.Evidence{{Pos: handler.Pos(), Label: "this function handles a request"}}
	if from != nil {
		evidence = append(evidence, report.Evidence{Pos: from.Pos(), Label: "the handler calls " + fn.Name() + " here"})
	}
	evidence = append(evidence, report.Evidence{Pos: fatal.Pos(), Label: "this call ends the process", Kind: report.StepConflict})
	c.emit(fn, report.RuleFatalInHandler, fatal.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"one failed request stops the server for all clients",
		"the request handler "+engine.Frame(handler).RelString(c.pass.Pkg)+" at "+c.at(handler.Pos())+" leads to this call, which ends the process; send an error to the client and return",
		evidence)
}
