package security

import (
	"fmt"
	"go/token"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/leaks/textflow"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// opensRequestPath matches the functions that use the file of a path. The path is their first text argument.
	// os.Rename and os.Link have two paths.
	opensRequestPath = engine.NewFuncSet(map[string]string{
		"os io/ioutil":                        "Open OpenFile ReadFile WriteFile Create Remove RemoveAll ReadDir Mkdir MkdirAll Rename Link",
		"(*github.com/gofiber/fiber/v2.Ctx)":  "SendFile Download SaveFile",
		"(*github.com/gin-gonic/gin.Context)": "SaveUploadedFile",
	})
	// servesRequestPath matches the functions that use http.ServeFile, which refuses a request if the path of its URL
	// contains two dots between slashes.
	servesRequestPath = engine.NewFuncSet(map[string]string{
		"net/http":                            "ServeFile",
		"(*github.com/gin-gonic/gin.Context)": "File FileAttachment",
	})
	// keepsPath matches the functions that get a path or a name, but cannot refuse it.
	keepsPath = engine.NewFuncSet(map[string]string{
		"os":                                  "Stat Lstat",
		"(net/http.Header)":                   "Set Add",
		"(*github.com/gin-gonic/gin.Context)": "Header",
		"errors":                              "New",
	})
	joinsPath = engine.NewFuncSet(map[string]string{"path path/filepath": "Join"})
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

// CheckRequestPaths reports the paths that contain a folder and then a text of a request:
//
//	os.Open(filepath.Join(dir, r.FormValue("name")))
//	os.ReadFile("reports/" + c.Query("id") + ".json")
//
// The rule is silent if the code possibly examines the text or the path. It is also silent for a path without a folder,
// because a file manager can open each file on purpose.
func CheckRequestPaths(c *inspect.Checker) {
	type source struct { // the code often uses one path many times
		pos  token.Pos
		path textflow.Path
	}
	reported := make(map[source]bool)
	for _, sink := range []*flowSink{&openedPathSink, &servedPathSink} {
		eachFree(c, sink, func(fn *ssa.Function, call *ssa.Call, origin textflow.Origin, place placedText) bool {
			from := source{origin.Pos(), origin.Path()}
			if !textflow.IsInFolder(place.before) || reported[from] || origin.Part() > facts.RouteRest || origin.Part() == facts.RouteRest && sink == &servedPathSink {
				return true
			}
			reported[from] = true
			why, label := "the path contains "+origin.String(), "the code uses the path here"
			if place.inside {
				callee := engine.CalleeOf(&call.Call).Name()
				why = fmt.Sprintf("%s puts %s into the path at %s", callee, origin, place.at)
				label = callee + " puts the text into a path"
			}
			c.Emit(fn, report.RuleRequestInPath, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"a client can leave the folder of this path",
				why+", so a client can use ../ to leave the folder; use os.Root, or examine the text with filepath.IsLocal",
				[]report.Evidence{
					{Pos: origin.Pos(), Label: "the text of the request comes from here"},
					{Pos: call.Pos(), Label: label, Kind: report.StepConflict},
				})
			return false
		})
	}
}

var (
	openedPathSink = flowSink{facts.InPath, pathsIn(opensRequestPath)}
	servedPathSink = flowSink{facts.InServedPath, pathsIn(servesRequestPath)}
)

// pathsIn returns the function textsIn for the functions uses.
func pathsIn(uses engine.FuncSet) func(*ssa.Call, string) ([]ssa.Value, bool) {
	return func(call *ssa.Call, name string) (paths []ssa.Value, _ bool) {
		if !uses.Has(name) {
			return nil, false
		}
		for _, arg := range call.Call.Args {
			if inspect.IsString(arg.Type()) && (len(paths) == 0 || name == "os.Rename" || name == "os.Link") {
				paths = append(paths, arg)
			}
		}
		return paths, false
	}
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
