package security

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// monitoringPaths has the first parts of the paths that a server for monitoring has, in small letters.
var monitoringPaths = inspect.Words("- metrics health healthz healthcheck ready readyz readiness live livez liveness debug status stats version ping probe prometheus pprof info vars")

// CheckPublicProfilers reports the servers for clients that also have the profiler of net/http/pprof:
//
//	import _ "net/http/pprof"
//
//	http.HandleFunc("/orders", orders)
//	http.ListenAndServe(":8080", nil)
//
// The import adds the profiler to http.DefaultServeMux. The rule is silent for a server that only has paths for
// monitoring, and for a server that only this computer can use.
func CheckPublicProfilers(c *inspect.Checker) {
	profiler := importOf(c, "net/http/pprof")
	if !profiler.IsValid() {
		return
	}
	var handler, server ssa.CallInstruction
	var root ssa.CallInstruction // the handler for "/", which is often a page with a link to the metrics
	var in *ssa.Function
	metrics := false
	for _, fn := range c.Prog.Funcs {
		if isForTests(c, fn, fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(ssa.CallInstruction)
				if !ok || c.Skip(call.Pos()) {
					continue
				}
				if engine.FuncIs(inspect.CalleeOf(call.Common()), "net/http.Handle", "net/http.HandleFunc") {
					pattern, ok := inspect.StringConst(call.Common().Args[0])
					path := pattern[strings.Index(pattern, "/")+1:]
					first, _, _ := strings.Cut(strings.ToLower(path), "/")
					switch {
					case !ok:
					case path == "":
						root = call
					case slices.Contains(monitoringPaths, first):
						metrics = metrics || first == "metrics"
					case handler == nil:
						handler = call
					}
				} else if server == nil && isPublic(defaultServerAddress(call.Common())) {
					server, in = call, fn
				}
			}
		}
	}
	if handler == nil && !metrics {
		handler = root
	}
	if handler == nil || server == nil {
		return
	}
	c.Emit(in, report.RulePublicProfiler, server.Pos(), engine.Frame(in).RelString(c.Pass.Pkg),
		"each client can use the profiler of this server",
		"the server uses http.DefaultServeMux, and the import of net/http/pprof adds the profiler to it, so each client can read the command line and the memory profile at /debug/pprof/ and make the server slow; give the server its own http.NewServeMux",
		[]report.Evidence{
			{Pos: profiler, Label: "the import adds the profiler here"},
			{Pos: handler.Pos(), Label: "the code adds a handler for clients here"},
			{Pos: server.Pos(), Label: "the server starts with all handlers here", Kind: report.StepConflict},
		})
}

// importOf returns the position at which a file that c examines imports path.
func importOf(c *inspect.Checker, path string) token.Pos {
	for _, file := range c.Pass.Files {
		for _, spec := range file.Imports {
			if strings.Trim(spec.Path.Value, "\"`") == path && !c.Skip(spec.Pos()) {
				return spec.Pos()
			}
		}
	}
	return token.NoPos
}

// defaultServerAddress returns the address of the server that call starts with http.DefaultServeMux, or nil.
func defaultServerAddress(call *ssa.CallCommon) ssa.Value {
	callee := inspect.CalleeOf(call)
	switch {
	case engine.FuncIs(callee, "net/http.ListenAndServe", "net/http.ListenAndServeTLS"):
		if isDefaultMux(call.Args[len(call.Args)-1]) {
			return call.Args[0]
		}
	case engine.FuncIs(callee, "(*net/http.Server).ListenAndServe", "(*net/http.Server).ListenAndServeTLS"):
		made, ok := engine.Origin(call.Args[0]).(*ssa.Alloc)
		if !ok {
			return nil
		}
		var address ssa.Value
		for _, ref := range *made.Referrers() {
			field, ok := ref.(*ssa.FieldAddr)
			if !ok {
				continue
			}
			variable, ok := engine.FieldVar(field)
			if !ok {
				continue
			}
			for _, value := range inspect.StoredIn(field) {
				switch variable.Name() {
				case "Addr":
					address = value
				case "Handler":
					if !isDefaultMux(value) {
						return nil
					}
				}
			}
		}
		return address
	}
	return nil
}

// isDefaultMux reports whether a server with handler uses http.DefaultServeMux.
func isDefaultMux(handler ssa.Value) bool {
	if engine.IsNilConst(handler) {
		return true
	}
	load, ok := inspect.MadeFrom(handler).(*ssa.UnOp)
	if !ok {
		return false
	}
	global, ok := load.X.(*ssa.Global)
	return ok && global.Name() == "DefaultServeMux" && global.Pkg != nil && global.Pkg.Pkg.Path() == "net/http"
}

// isPublic reports whether other computers can connect to address. It is false for the usual port of a profiler.
func isPublic(address ssa.Value) bool {
	for address != nil {
		if text, ok := inspect.StringConst(address); ok {
			return !isProfilerPort(address) && (strings.HasPrefix(text, ":") || strings.HasPrefix(text, "0.0.0.0:") || strings.HasPrefix(text, "[::]:"))
		}
		switch x := inspect.MadeFrom(address).(type) {
		case *ssa.BinOp:
			if isProfilerPort(x.Y) {
				return false
			}
			address = x.X
		case *ssa.Call:
			if inspect.CalleeName(x) != "fmt.Sprintf" || slices.ContainsFunc(inspect.ArgsOf(&x.Call), isProfilerPort) {
				return false
			}
			address = x.Call.Args[0]
		default:
			return false
		}
	}
	return false
}

// isProfilerPort reports whether v is the constant 6060, the usual port of a profiler, or a constant address with it.
func isProfilerPort(v ssa.Value) bool {
	if number, ok := inspect.IntConst(v); ok {
		return number == 6060
	}
	text, _ := inspect.StringConst(v)
	return strings.HasSuffix(text, "6060")
}
