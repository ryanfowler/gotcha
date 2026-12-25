package security

import (
	"go/token"
	"go/types"
	"path"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// loadsEnv matches the functions that read files with settings. Without an argument, they read the file .env.
	loadsEnv = engine.NewFuncSet(map[string]string{"github.com/joho/godotenv": "Load Overload Read"})
	// servesFolder matches the methods that serve the files below a folder. Their first two arguments are the route and the
	// folder.
	servesFolder = engine.NewFuncSet(map[string]string{
		"(*github.com/gin-gonic/gin.Engine) (*github.com/gin-gonic/gin.RouterGroup)":                                   "Static",
		"(*github.com/labstack/echo/v*.Echo) (*github.com/labstack/echo/v*.Group)":                                     "Static",
		"(*github.com/gofiber/fiber/v2.App) (*github.com/gofiber/fiber/v2.Group) (github.com/gofiber/fiber/v2.Router)": "Static",
	})
	// listens matches the functions that start a server with one handler for all requests.
	listens = engine.NewFuncSet(map[string]string{"net/http": "ListenAndServe ListenAndServeTLS Serve ServeTLS"})
	// frameworkListens matches web-framework methods whose first parameter is the listen address.
	frameworkListens = engine.NewFuncSet(map[string]string{
		"(*github.com/gin-gonic/gin.Engine)":  "RunTLS",
		"(*github.com/labstack/echo/v*.Echo)": "Start StartTLS",
		"(*github.com/gofiber/fiber/v*.App)":  "Listen ListenTLS",
	})
)

// localHosts has the names of the same computer.
var localHosts = inspect.Words("localhost 127.0.0.1 [::1]")

// CheckServedEnvFiles reports a server that serves its working folder, if the program also reads the file .env there:
//
//	godotenv.Load()
//	http.Handle("/app/", http.StripPrefix("/app", http.FileServer(http.Dir("."))))
//
// A client gets the secrets with GET /app/.env.
func CheckServedEnvFiles(c *inspect.Checker) {
	var loadPos token.Pos
	file := ""
	c.EachNamedCall(func(_ *ssa.Function, call *ssa.Call, name string) {
		if !loadPos.IsValid() && loadsEnv.Has(name) {
			if file = localEnvFile(call); file != "" {
				loadPos = call.Pos()
			}
		}
	})
	if !loadPos.IsValid() {
		if pos := importOf(c, "github.com/joho/godotenv/autoload"); pos.IsValid() {
			loadPos, file = pos, ".env"
		}
	}
	if !loadPos.IsValid() || listensLocally(c) {
		return
	}
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		switch {
		case name == "net/http.FileServer":
			if !isWorkingFolder(call.Call.Args[0]) || !servesTop(call, "", 0) {
				return
			}
		case servesFolder.Has(name):
			if !isWorkingFolder(argumentOf(call, 1)) {
				return
			}
		default:
			return
		}
		c.Emit(fn, report.RuleServedEnvFile, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"the server gives its secrets to each client",
			"the server serves all files of its working folder, and the program reads its settings from the file "+file+" there, so each client can get the secrets in this file; serve a folder that has only public files",
			[]report.Evidence{
				{Pos: loadPos, Label: "the program reads the settings here"},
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
	for _, file := range files {
		name, ok := inspect.StringConst(engine.Origin(file))
		if name = path.Clean(name); ok && !strings.Contains(name, "/") && name != "." && name != ".." {
			return name
		}
	}
	return ""
}

// listensLocally reports whether the servers of the package get requests only from the same computer.
func listensLocally(c *inspect.Checker) bool {
	local, remote := false, false
	add := func(v ssa.Value) {
		address, ok := inspect.StringConst(engine.Origin(v))
		if ok && slices.ContainsFunc(localHosts, func(host string) bool { return strings.HasPrefix(address, host+":") }) {
			local = true
		} else {
			remote = true
		}
	}
	for _, fn := range c.Prog.Funcs {
		inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case ssa.CallInstruction:
				callee, args := inspect.CalleeOf(x.Common()), x.Common().Args
				switch {
				case engine.FuncIs(callee, "net/http.ListenAndServe", "net/http.ListenAndServeTLS"):
					add(args[0])
				case engine.FuncIs(callee, "net.Listen"):
					add(args[1])
				case engine.FuncIs(callee, "(*github.com/gin-gonic/gin.Engine).Run"):
					if addrs, ok := inspect.VariadicArgs(x.Common()); ok && len(addrs) == 1 {
						add(addrs[0])
					} else {
						remote = true
					}
				case frameworkListens.HasFunc(callee) && len(args) > 1:
					add(args[1])
				}
			case *ssa.Store: // http.Server{Addr: "localhost:80"}
				if addr, ok := x.Addr.(*ssa.FieldAddr); ok && engine.TypeIs(pointedTo(addr.X.Type()), "net/http.Server") {
					if field, ok := engine.FieldVar(addr); ok && field.Name() == "Addr" {
						add(x.Val)
					}
				}
			}
			return false
		})
	}
	return local && !remote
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
			if callServesTop(x, prefix, depth) {
				return true
			}
		}
	}
	return false
}

// callServesTop is servesTop for a call that has the handler as an argument.
func callServesTop(call *ssa.Call, prefix string, depth int) bool {
	callee := inspect.CalleeOf(&call.Call)
	switch {
	case listens.HasFunc(callee):
		return prefix == ""
	case engine.FuncIs(callee, "net/http.StripPrefix"):
		removed, ok := inspect.StringConst(engine.Origin(call.Call.Args[0]))
		return ok && servesTop(call, removed+prefix, depth+1)
	case engine.FuncIs(callee, "(*github.com/gorilla/mux.Route).Handler"):
		route, ok := engine.Origin(call.Call.Args[0]).(*ssa.Call)
		if !ok || !engine.FuncIs(inspect.CalleeOf(&route.Call), "(*github.com/gorilla/mux.Router).PathPrefix") {
			return false
		}
		start, ok := inspect.StringConst(engine.Origin(route.Call.Args[1]))
		return ok && isTop(start, prefix)
	}
	// A function that gives a handler is a middleware.
	_, isFunc := call.Type().Underlying().(*types.Signature)
	if isFunc || inspect.HasMethod(call.Type(), "ServeHTTP") {
		return !hidesDotFiles(call.Call.StaticCallee()) && servesTop(call, prefix, depth+1)
	}
	for _, arg := range call.Call.Args {
		text, ok := inspect.StringConst(engine.Origin(arg))
		route := text[strings.LastIndex(text, " ")+1:] // without the method in "GET /app/"
		if ok && strings.HasPrefix(route, "/") {
			start, ok := startOfRoute(route, engine.FuncIs(callee, "net/http.Handle", "(*net/http.ServeMux).Handle"))
			return ok && isTop(start, prefix)
		}
	}
	return false
}

// startOfRoute returns the fixed start of a route for all paths below a folder. ok is false for other routes. In the
// standard library, such a route ends with a slash or with a part such as {file...}. In other routers, it has a star after a slash, as in /app/* or /app/*file.
func startOfRoute(route string, standard bool) (start string, ok bool) {
	i := strings.IndexAny(route, "*{")
	switch {
	case i < 0:
		return route, standard && strings.HasSuffix(route, "/")
	case standard:
		return route[:i], strings.HasSuffix(route, "...}") && !strings.Contains(route[i:], "/")
	}
	return route[:i], route[i] == '*' && strings.HasSuffix(route[:i], "/")
}

// hidesDotFiles reports whether fn, a middleware, or a function literal in it has a text that starts the name of a hidden
// file. The middleware then probably refuses these files.
func hidesDotFiles(fn *ssa.Function) bool {
	if fn == nil {
		return false
	}
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		return slices.ContainsFunc(instr.Operands(nil), func(operand *ssa.Value) bool {
			text, ok := inspect.StringConst(*operand)
			return ok && (text == "." || strings.HasPrefix(text, "/.") || strings.HasPrefix(text, ".env"))
		})
	}) || slices.ContainsFunc(fn.AnonFuncs, hidesDotFiles)
}

// isTop reports whether a request can give the handler the path "/" plus the name of a file. The request goes to route, or
// to a path below it, and a call removes prefix from the path.
func isTop(route, prefix string) bool {
	rest, ok := strings.CutPrefix(route, prefix)
	return ok && strings.Trim(rest, "/") == "" || strings.HasPrefix(prefix, route)
}
