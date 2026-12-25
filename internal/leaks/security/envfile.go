package security

import (
	"go/types"
	"path"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// loadsEnv matches the functions that read files with settings. Without an argument, they read the file .env.
	loadsEnv = inspect.NewFuncSet(map[string]string{"github.com/joho/godotenv": "Load Overload Read"})
	// servesFolder matches the methods that serve the files below a folder. Their last two arguments are the route and the
	// folder.
	servesFolder = inspect.NewFuncSet(map[string]string{
		"(*github.com/gin-gonic/gin.Engine) (*github.com/gin-gonic/gin.RouterGroup)": "Static",
		"(*github.com/labstack/echo/v*.Echo) (*github.com/labstack/echo/v*.Group)":   "Static",
	})
	// listens matches the functions that send all requests to their last or last but one argument.
	listens = inspect.NewFuncSet(map[string]string{"net/http": "ListenAndServe ListenAndServeTLS Serve ServeTLS"})
)

// CheckServedEnvFiles reports a server that serves its working folder, if the program also reads the file .env there:
//
//	godotenv.Load()
//	http.Handle("/app/", http.StripPrefix("/app", http.FileServer(http.Dir("."))))
//
// A client gets the secrets with GET /app/.env.
func CheckServedEnvFiles(c *inspect.Checker) {
	var load *ssa.Call
	file := ""
	c.EachNamedCall(func(_ *ssa.Function, call *ssa.Call, name string) {
		if load == nil && loadsEnv.Has(name) {
			if file = localEnvFile(call); file != "" {
				load = call
			}
		}
	})
	if load == nil {
		return
	}
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		switch {
		case name == "net/http.FileServer":
			if !isWorkingFolder(call.Call.Args[0]) || !servesTop(call, "", 0) {
				return
			}
		case servesFolder.Has(name):
			if !isWorkingFolder(call.Call.Args[len(call.Call.Args)-1]) {
				return
			}
		default:
			return
		}
		c.Emit(fn, report.RuleServedEnvFile, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"the server gives its secrets to each client",
			"the server serves all files of its working folder, and the program reads its settings from the file "+file+" there, so each client can get the secrets in this file; serve a folder that has only public files",
			[]report.Evidence{
				{Pos: load.Pos(), Label: "the program reads the settings here"},
				{Pos: call.Pos(), Label: "the server serves the working folder", Kind: report.StepConflict},
			})
	})
}

// localEnvFile returns the name of the file in the working folder that call, a function of loadsEnv, reads. It returns ""
// if the file is in a different folder, or not known.
func localEnvFile(call *ssa.Call) string {
	files, ok := inspect.VariadicArgs(&call.Call)
	if !ok {
		return ""
	}
	if len(files) == 0 {
		return ".env"
	}
	name, ok := inspect.StringConst(engine.Origin(files[0]))
	if name = path.Clean(name); !ok || strings.Contains(name, "/") {
		return ""
	}
	return name
}

// isWorkingFolder reports whether v is the text or the http.Dir for the working folder.
func isWorkingFolder(v ssa.Value) bool {
	v = inspect.MadeFrom(v)
	if change, ok := v.(*ssa.ChangeType); ok { // http.Dir(folder)
		v = engine.Origin(change.X)
	}
	folder, ok := inspect.StringConst(v)
	return ok && path.Clean(folder) == "."
}

// servesTop reports whether a client can get the files at the top of the folder that handler serves. prefix is the text
// that a call of http.StripPrefix removes from the path of a request before handler gets it.
func servesTop(handler ssa.Value, prefix string, depth int) bool {
	if depth == inspect.MaxTextSteps {
		return false
	}
	for _, ref := range *handler.Referrers() {
		if call := inspect.VariadicCall(ref); call != nil {
			ref = call
		}
		switch x := ref.(type) {
		case *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.ChangeType:
			if servesTop(x.(ssa.Value), prefix, depth+1) {
				return true
			}
		case *ssa.Store: // http.Server{Handler: handler}
			field, ok := x.Addr.(*ssa.FieldAddr)
			if ok && prefix == "" && engine.TypeIs(pointedTo(field.X.Type()), "net/http.Server") {
				return true
			}
		case *ssa.Call:
			if callServesTop(x, handler, prefix, depth) {
				return true
			}
		}
	}
	return false
}

// callServesTop is servesTop for the use of handler as an argument of call.
func callServesTop(call *ssa.Call, handler ssa.Value, prefix string, depth int) bool {
	callee := inspect.CalleeOf(&call.Call)
	if listens.HasFunc(callee) {
		return prefix == ""
	}
	if engine.FuncIs(callee, "net/http.StripPrefix") {
		removed, ok := inspect.StringConst(engine.Origin(call.Call.Args[0]))
		return ok && servesTop(call, removed+prefix, depth+1)
	}
	if engine.FuncIs(callee, "(*github.com/gorilla/mux.Route).Handler") {
		route, ok := engine.Origin(call.Call.Args[0]).(*ssa.Call)
		if !ok || !engine.FuncIs(inspect.CalleeOf(&route.Call), "(*github.com/gorilla/mux.Router).PathPrefix") {
			return false
		}
		start, ok := inspect.StringConst(engine.Origin(route.Call.Args[1]))
		return ok && isTop(start, prefix)
	}
	for _, arg := range call.Call.Args {
		text, ok := inspect.StringConst(engine.Origin(arg))
		if !ok || !strings.Contains(text, "/") {
			continue
		}
		// The route can start with a method or a host, and end with a variable part: "GET /app/{file...}".
		route := text[strings.Index(text, "/"):]
		if i := strings.IndexAny(route, "*{"); i >= 0 {
			route = route[:i]
		}
		return strings.HasSuffix(route, "/") && isTop(route, prefix)
	}
	// Other functions make a new handler from the handler.
	switch call.Type().Underlying().(type) {
	case *types.Interface, *types.Signature:
		return servesTop(call, prefix, depth+1)
	}
	return false
}

// isTop reports whether a request can give the handler the path "/" plus the name of a file. The request goes to route, or
// to a path below it, and a call removes prefix from the path.
func isTop(route, prefix string) bool {
	rest, ok := strings.CutPrefix(route, prefix)
	return ok && strings.Trim(rest, "/") == "" || strings.HasPrefix(prefix, route)
}
