package security

import (
	"fmt"
	"go/token"
	"go/types"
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
	// readsRequestPath matches those that only open the file to read.
	readsRequestPath = engine.NewFuncSet(map[string]string{"os io/ioutil": "Open ReadFile ReadDir"})
	// servesRequestPath matches the functions that use http.ServeFile, which refuses a request if the path of its URL
	// contains two dots between slashes.
	servesRequestPath = engine.NewFuncSet(map[string]string{
		"net/http":                            "ServeFile",
		"(*github.com/gin-gonic/gin.Context)": "File FileAttachment",
	})
	joinsPath = engine.NewFuncSet(map[string]string{"path path/filepath": "Join"})
)

// givesAnyText matches the functions that give a text of a request without the parameters of a route, which normally cannot contain
// a slash.
var givesAnyText = engine.NewFuncSet(map[string]string{
	"(net/url.Values)":                    "Get",
	"(*net/http.Request)":                 "FormValue PostFormValue",
	"(*github.com/gin-gonic/gin.Context)": "Query PostForm DefaultQuery DefaultPostForm GetQuery GetPostForm",
	"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)":                         "QueryParam FormValue",
	"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Query FormValue",
})

// CheckRequestPaths reports the paths that contain a folder and then a text of a request:
//
//	os.Open(filepath.Join(dir, r.FormValue("name")))
//	os.Remove("reports/" + c.Query("id") + ".json")
//
// If the end of the path is constant and the code only opens the file to read, as in os.ReadFile("reports/" + c.Query("id") + ".json"),
// a client can only select files with this end. A default run does not report this, because such a file rarely has a secret.
//
// The rule is silent if the code possibly examines the text or the path. It is also silent for a path without a folder,
// because a file manager can open each file on purpose.
func CheckRequestPaths(c *inspect.Checker) {
	// The code often uses one path many times, and calls one function that opens a file from many places.
	type defect struct {
		source token.Pos
		path   textflow.Path
		callee *types.Func
	}
	reported := make(map[defect]bool)
	var later []func() // the findings that a default run does not report
	eachFree(c, pathSinks, func(call *ssa.Call, sink *flowSink, origin textflow.Origin, place placedText) bool {
		from, why, label := defect{source: origin.Pos(), path: origin.Path()}, "the path contains "+origin.String(), "the code uses the path here"
		if place.inside {
			callee := engine.CalleeOf(&call.Call)
			from = defect{callee: callee}
			why = fmt.Sprintf("%s puts %s into the path at %s", callee.Name(), origin, place.at)
			label = callee.Name() + " puts the text into a path"
		}
		// The system refuses files/report-../../name if there is no folder report-.
		if place.before != facts.FolderBefore && place.before != facts.JoinedFolder ||
			origin.Part() > facts.RouteRest || origin.Part() == facts.RouteRest && sink == &servedPathSink {
			return true
		}
		isNarrow := sink == &readPathSink && place.after == facts.EndAfter
		emit := func() {
			if reported[from] {
				return
			}
			reported[from] = true
			finding := c.Emit(call.Parent(), report.RuleRequestInPath, call.Pos(), engine.Frame(call.Parent()).RelString(c.Pass.Pkg),
				"a client can leave the folder of this path",
				why+", so a client can use ../ to leave the folder; use os.Root, or examine the text with filepath.IsLocal",
				[]report.Evidence{
					{Pos: origin.Pos(), Label: "the text of the request comes from here"},
					{Pos: call.Pos(), Label: label, Kind: report.StepConflict},
				})
			if isNarrow {
				finding.LacksSupport("A file with the same end in a different folder has data that the client must not read.")
			}
		}
		if isNarrow {
			later = append(later, emit)
			return true
		}
		emit()
		return false
	})
	for _, emit := range later {
		emit()
	}
}

var (
	readPathSink   = flowSink{facts.InReadPath, pathsIn(readsRequestPath)}
	openedPathSink = flowSink{facts.InPath, pathsIn(opensRequestPath)}
	servedPathSink = flowSink{facts.InServedPath, pathsIn(servesRequestPath)}
	pathSinks      = []*flowSink{&readPathSink, &openedPathSink, &servedPathSink} // the first one that knows a function counts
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
