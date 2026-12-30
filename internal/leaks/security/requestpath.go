package security

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// opensRequestPath matches the functions that use the file of a path. The path is their first text argument.
	opensRequestPath = engine.NewFuncSet(map[string]string{
		"os io/ioutil":                       "Open OpenFile ReadFile WriteFile Create Remove RemoveAll ReadDir Mkdir MkdirAll",
		"(*github.com/gofiber/fiber/v2.Ctx)": "SendFile Download",
	})
	// servesRequestPath matches the functions that use http.ServeFile, which refuses a request if the path of its URL
	// contains two dots between slashes.
	servesRequestPath = engine.NewFuncSet(map[string]string{
		"net/http":                            "ServeFile",
		"(*github.com/gin-gonic/gin.Context)": "File FileAttachment",
	})
	// givesPathValue matches the function that gives a part of the path of the URL. The part can contain a slash, because
	// the router splits the path before it decodes %2F.
	givesPathValue = engine.NewFuncSet(map[string]string{"(*net/http.Request)": "PathValue"})
	// givesPathRest matches the functions that give the rest of the path of the URL if the name of the parameter is *.
	givesPathRest = engine.NewFuncSet(map[string]string{
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)":                         "Param",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Params",
		"github.com/go-chi/chi github.com/go-chi/chi/v5":                                                       "URLParam",
	})
	// keepsPath matches the functions that get a path or a name, but cannot refuse it.
	keepsPath = engine.NewFuncSet(map[string]string{
		"os":                                  "Stat Lstat Rename",
		"(net/http.Header)":                   "Set Add",
		"(*github.com/gin-gonic/gin.Context)": "Header",
		"errors":                              "New",
	})
	// givesRouteText matches the functions that give a parameter of a route. For the route /files/*path, it is the rest of
	// the path of the URL with the slash before it.
	givesRouteText = engine.NewFuncSet(map[string]string{
		"(*github.com/gin-gonic/gin.Context)":          "Param",
		"(github.com/julienschmidt/httprouter.Params)": "ByName",
	})
	examinesStart = engine.NewFuncSet(map[string]string{"strings": "TrimPrefix TrimLeft HasPrefix CutPrefix"})
	joinsPath     = engine.NewFuncSet(map[string]string{"path path/filepath": "Join"})
)

// pathFlow follows a text of a request into the path of a file. It does not know most parameters of a route, because they
// normally cannot contain a slash.
var pathFlow = requestFlow{
	gives: engine.NewFuncSet(map[string]string{
		"(net/url.Values)":                    "Get",
		"(*net/http.Request)":                 "FormValue PostFormValue",
		"(*github.com/gin-gonic/gin.Context)": "Query PostForm DefaultQuery DefaultPostForm GetQuery GetPostForm",
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)":                         "QueryParam FormValue",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Query FormValue",
	}),
	builds: engine.NewFuncSet(map[string]string{
		"strings":            "TrimSpace ToLower ToUpper TrimPrefix TrimLeft",
		"fmt":                "Sprintf",
		"path path/filepath": "Join",
	}),
	uses: func(_ *ssa.Call, name string, _ ssa.Value) bool {
		return opensRequestPath.Has(name) || servesRequestPath.Has(name) || keepsPath.Has(name)
	},
}

// openedPathFlow is pathFlow with the parameters of a route that can contain a slash.
var openedPathFlow = func() requestFlow {
	flow := pathFlow
	flow.givesPart = givesPathPart
	return flow
}()

// givesPathPart reports whether call gives a parameter of a route that can contain a slash.
func givesPathPart(call *ssa.Call) bool {
	callee := engine.CalleeOf(&call.Call)
	if givesPathValue.HasFunc(callee) {
		// The router chi also sets this value, but does not decode it.
		return !slices.ContainsFunc(call.Parent().Pkg.Pkg.Imports(), func(pkg *types.Package) bool {
			return strings.HasPrefix(pkg.Path(), "github.com/go-chi/chi")
		})
	}
	return givesPathRest.HasFunc(callee) && inspect.ConstantKey(call) == "*" || givesRouteText.HasFunc(callee) && expectsSlash(call)
}

// expectsSlash reports whether the code examines or removes a slash at the start of the result of call.
func expectsSlash(call *ssa.Call) bool {
	return slices.ContainsFunc(*call.Referrers(), func(ref ssa.Instruction) bool {
		use, ok := ref.(*ssa.Call)
		return ok && examinesStart.HasFunc(engine.CalleeOf(&use.Call)) && use.Call.Args[0] == ssa.Value(call) && inspect.ConstantKey(use) == "/"
	})
}

// CheckRequestPaths reports the paths that contain a folder and then a text of a request:
//
//	os.Open(filepath.Join(dir, r.FormValue("name")))
//	os.ReadFile("reports/" + c.Query("id") + ".json")
//
// The rule is silent if the code possibly examines the text or the path, also in a function around the handler. It is also silent for a path without a folder,
// because a file manager can open each file on purpose.
func CheckRequestPaths(c *inspect.Checker) {
	reported := make(map[ssa.Value]bool) // the code often uses one path many times
	emit := func(fn *ssa.Function, call *ssa.Call, text placedText) {
		if reported[text.source] {
			return
		}
		reported[text.source] = true
		why, label := "the path contains "+requestTextName(text.source), "the code uses the path here"
		if text.inside {
			callee := engine.CalleeOf(&call.Call).Name()
			why = fmt.Sprintf("%s puts %s into the path at %s", callee, requestTextName(text.source), text.at)
			label = callee + " puts the text into a path"
		}
		c.Emit(fn, report.RuleRequestInPath, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"a client can leave the folder of this path",
			why+", so a client can use ../ to leave the folder; use os.Root, or examine the text with filepath.IsLocal",
			[]report.Evidence{
				{Pos: text.source.Pos(), Label: "the text of the request comes from here"},
				{Pos: call.Pos(), Label: label, Kind: report.StepConflict},
			})
	}
	eachPlaced(c, &pathSink, emit)
	eachPlaced(c, &servedPathSink, emit)
}

var (
	pathSink = textSink{
		place:      facts.InPath,
		flow:       openedPathFlow,
		packages:   []string{"os", "io/ioutil", "github.com/gofiber/fiber"},
		inCall:     textInPathOf(opensRequestPath),
		inArgument: pathArgument,
	}
	servedPathSink = textSink{
		place:      facts.InServedPath,
		flow:       pathFlow,
		packages:   []string{"net/http", "github.com/gin-gonic/gin"},
		inCall:     textInPathOf(servesRequestPath),
		inArgument: pathArgument,
	}
)

// textInPathOf returns the function inCall for a sink with the functions uses, whose first text argument is a path.
func textInPathOf(uses engine.FuncSet) func(*textUses, requestFlow, *ssa.Call, string) []ssa.Value {
	return func(_ *textUses, flow requestFlow, call *ssa.Call, name string) []ssa.Value {
		if !uses.Has(name) {
			return nil
		}
		for _, arg := range call.Call.Args {
			if !inspect.IsString(arg.Type()) {
				continue
			}
			if source := flow.textInFolder(arg, 0); source != nil {
				return []ssa.Value{source}
			}
			return nil
		}
		return nil
	}
}

// pathArgument is the function inArgument for the path of a file.
func pathArgument(flow requestFlow, call *ssa.Call, param int) []ssa.Value {
	path := inspect.ArgumentOf(call, param)
	for i := range engine.CalleeOf(&call.Call).Signature().Params().Len() {
		if i != param && flow.dependsOnRequest(inspect.ArgumentOf(call, i), 0) {
			return nil // the client possibly selects the folder
		}
	}
	if source := flow.textAtStart(path, 0); source != nil && !cleansStart(path) {
		return []ssa.Value{source}
	}
	return nil
}

// textInFolder returns the value that is a text of a request, if the path v has a folder and then this text.
func (f requestFlow) textInFolder(v ssa.Value, depth int) ssa.Value {
	if depth == inspect.MaxTextSteps {
		return nil
	}
	switch x := engine.Origin(v).(type) {
	case *ssa.BinOp:
		if x.Op != token.ADD {
			return nil
		}
		if source := f.textInFolder(x.X, depth+1); source != nil {
			return source
		}
		if endsFolder(x.X) && !f.dependsOnRequest(x.X, depth+1) {
			return f.textAtStart(x.Y, depth+1)
		}
	case *ssa.Call:
		args := inspect.ArgsOf(&x.Call)
		switch name := inspect.CalleeName(x); {
		case joinsPath.Has(name) && len(args) > 0:
			if source := f.textInFolder(args[0], depth+1); source != nil {
				return source
			}
			for len(args) > 1 && isRoot(args[0]) {
				args = args[1:] // filepath.Join("/", name) removes each ../ at the start of the name
			}
			if f.dependsOnRequest(args[0], depth+1) {
				return nil // the client selects the folder
			}
			for _, arg := range args[1:] {
				if source := f.source(arg, depth+1); source != nil && !cleansStart(arg) {
					return source
				}
			}
		case name == "fmt.Sprintf":
			format, _ := inspect.StringConst(args[0])
			if strings.ContainsAny(format, "[*") || strings.HasPrefix(format, "%s/") && len(args) > 1 && isRoot(args[1]) {
				return nil // a different order of the arguments, or a path without a folder
			}
			verbs := inspect.FormatVerbs(format)
			if len(args) > 1 && len(verbs) > 0 && (verbs[0].Start == 0 || verbs[0].Start == 1 && format[0] == '/') && f.dependsOnRequest(args[1], depth+1) {
				return f.textInFolder(args[1], depth+1)
			}
			for i, verb := range verbs {
				if i+1 >= len(args) {
					break
				}
				if verb.Start > 1 && format[verb.Start-1] == '/' {
					if source := f.textAtStart(args[i+1], depth+1); source != nil {
						return source
					}
				}
			}
		}
	}
	return nil
}

// dependsOnRequest reports whether a text of a request can have an effect on v, as in filepath.Dir(r.FormValue("path")).
func (f requestFlow) dependsOnRequest(v ssa.Value, depth int) bool {
	if depth == inspect.MaxTextSteps {
		return false
	}
	v = engine.Origin(v)
	if f.given(v) != nil {
		return true
	}
	switch x := v.(type) {
	case *ssa.BinOp:
		return f.dependsOnRequest(x.X, depth+1) || f.dependsOnRequest(x.Y, depth+1)
	case *ssa.Extract:
		return f.dependsOnRequest(x.Tuple, depth+1)
	case *ssa.Call:
		return slices.ContainsFunc(inspect.ArgsOf(&x.Call), func(arg ssa.Value) bool { return f.dependsOnRequest(arg, depth+1) })
	}
	return false
}

// isRoot reports whether v is a constant path that does not name a folder.
func isRoot(v ssa.Value) bool {
	text, ok := inspect.StringConst(engine.Origin(v))
	return ok && (text == "" || text == "/")
}

// cleansStart reports whether v is a path that filepath.Join made from the root, so that it has no ../ at its start.
func cleansStart(v ssa.Value) bool {
	call, ok := engine.Origin(v).(*ssa.Call)
	if !ok || !joinsPath.HasFunc(engine.CalleeOf(&call.Call)) {
		return false
	}
	args := inspect.ArgsOf(&call.Call)
	if len(args) == 0 {
		return false
	}
	first, _ := inspect.StringConst(args[0])
	return strings.HasPrefix(first, "/")
}

// endsFolder reports whether v is the path of a folder, and ends with a slash.
func endsFolder(v ssa.Value) bool {
	v = engine.Origin(v)
	if text, ok := inspect.StringConst(v); ok {
		return len(text) > 1 && strings.HasSuffix(text, "/")
	}
	sum, ok := v.(*ssa.BinOp)
	if !ok || sum.Op != token.ADD {
		return false
	}
	text, _ := inspect.StringConst(sum.Y)
	return strings.HasSuffix(text, "/")
}

// textAtStart returns the value that is the text of a request, if v starts with this text.
func (f requestFlow) textAtStart(v ssa.Value, depth int) ssa.Value {
	if sum, ok := engine.Origin(v).(*ssa.BinOp); ok && depth < inspect.MaxTextSteps {
		return f.textAtStart(sum.X, depth+1)
	}
	if call, ok := engine.Origin(v).(*ssa.Call); ok && inspect.CalleeName(call) == "fmt.Sprintf" {
		return nil // the text can be at a different position
	}
	return f.source(v, depth)
}
