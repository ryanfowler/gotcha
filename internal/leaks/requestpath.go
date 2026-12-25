package leaks

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// opensRequestPath matches the functions that use the file of a path. The path is their first text argument.
	opensRequestPath = newFuncSet(map[string]string{
		"os io/ioutil":                        "Open OpenFile ReadFile WriteFile Create Remove RemoveAll ReadDir Mkdir MkdirAll",
		"net/http":                            "ServeFile",
		"(*github.com/gin-gonic/gin.Context)": "File FileAttachment",
		"(*github.com/gofiber/fiber/v2.Ctx)":  "SendFile Download",
	})
	// keepsPath matches the functions that get a path or a name, but cannot refuse it.
	keepsPath = newFuncSet(map[string]string{
		"os":                                  "Stat Lstat Rename",
		"(net/http.Header)":                   "Set Add",
		"(*github.com/gin-gonic/gin.Context)": "Header",
		"errors":                              "New",
	})
	joinsPath = newFuncSet(map[string]string{"path path/filepath": "Join"})
)

// pathFlow follows a text of a request into the path of a file. It does not know the parameters of a route, because
// they normally cannot contain a slash.
var pathFlow = requestFlow{
	gives: newFuncSet(map[string]string{
		"(net/url.Values)":                      "Get",
		"(*net/http.Request)":                   "FormValue PostFormValue",
		"(*github.com/gin-gonic/gin.Context)":   "Query PostForm DefaultQuery DefaultPostForm GetQuery GetPostForm",
		"(github.com/labstack/echo/v*.Context)": "QueryParam FormValue",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Query FormValue",
	}),
	builds: newFuncSet(map[string]string{
		"strings":            "TrimSpace ToLower ToUpper",
		"fmt":                "Sprintf",
		"path path/filepath": "Join",
	}),
	uses: func(_ *ssa.Call, name string) bool {
		return opensRequestPath.has(name) || keepsPath.has(name)
	},
}

// checkRequestPaths reports the paths that contain a folder and then a text of a request:
//
//	os.Open(filepath.Join(dir, r.FormValue("name")))
//	os.ReadFile("reports/" + c.Query("id") + ".json")
//
// The rule is silent if the code possibly examines the text or the path. It is also silent for a path without a folder,
// because a file manager can open each file on purpose.
func (c *checker) checkRequestPaths() {
	reported := make(map[ssa.Value]bool) // the code often uses one path many times
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !opensRequestPath.has(name) {
			return
		}
		for _, arg := range call.Call.Args {
			if !isString(arg.Type()) {
				continue
			}
			source := textInFolder(arg, 0)
			if source == nil || reported[source] || pathFlow.examines(source) {
				return
			}
			reported[source] = true
			c.emit(fn, report.RuleRequestInPath, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
				"a client can leave the folder of this path",
				"the path contains "+requestTextName(source)+", so a client can use ../ to leave the folder; use os.Root, or examine the text with filepath.IsLocal",
				[]report.Evidence{
					{Pos: source.Pos(), Label: "the text of the request comes from here"},
					{Pos: call.Pos(), Label: "the code uses the path here", Kind: report.StepConflict},
				})
			return
		}
	})
}

// textInFolder returns the value that is a text of a request, if the path v has a folder and then this text.
func textInFolder(v ssa.Value, depth int) ssa.Value {
	if depth == maxTextSteps {
		return nil
	}
	switch x := engine.Origin(v).(type) {
	case *ssa.BinOp:
		if x.Op != token.ADD {
			return nil
		}
		if source := textInFolder(x.X, depth+1); source != nil {
			return source
		}
		if endsFolder(x.X) && !dependsOnRequest(x.X, depth+1) {
			return textAtStart(x.Y, depth+1)
		}
	case *ssa.Call:
		args := argsOf(&x.Call)
		switch name := calleeName(x); {
		case joinsPath.has(name) && len(args) > 0:
			if source := textInFolder(args[0], depth+1); source != nil {
				return source
			}
			for len(args) > 1 && isRoot(args[0]) {
				args = args[1:] // filepath.Join("/", name) removes each ../ at the start of the name
			}
			if dependsOnRequest(args[0], depth+1) {
				return nil // the client selects the folder
			}
			for _, arg := range args[1:] {
				if source := pathFlow.source(arg, depth+1); source != nil && !cleansStart(arg) {
					return source
				}
			}
		case name == "fmt.Sprintf":
			format, _ := stringConst(args[0])
			if strings.ContainsAny(format, "[*") || strings.HasPrefix(format, "%s/") && len(args) > 1 && isRoot(args[1]) {
				return nil // a different order of the arguments, or a path without a folder
			}
			verbs := formatVerbs(format)
			if len(args) > 1 && len(verbs) > 0 && (verbs[0].start == 0 || verbs[0].start == 1 && format[0] == '/') && dependsOnRequest(args[1], depth+1) {
				return textInFolder(args[1], depth+1)
			}
			for i, verb := range verbs {
				if i+1 >= len(args) {
					break
				}
				if verb.start > 1 && format[verb.start-1] == '/' {
					if source := textAtStart(args[i+1], depth+1); source != nil {
						return source
					}
				}
			}
		}
	}
	return nil
}

// A formatVerb is a verb of a format string, such as %-5d.
type formatVerb struct {
	start, end int // the indexes of the character % and of the character after the verb
	letter     byte
}

// formatVerbs returns the verbs of format, without %%.
func formatVerbs(format string) (verbs []formatVerb) {
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		start := i
		for i++; i < len(format) && format[i] != '%' && !strings.Contains(letters, format[i:i+1]); i++ {
		}
		if i < len(format) && format[i] != '%' {
			verbs = append(verbs, formatVerb{start, i + 1, format[i]})
		}
	}
	return verbs
}

// dependsOnRequest reports whether a text of a request can have an effect on v, as in filepath.Dir(r.FormValue("path")).
func dependsOnRequest(v ssa.Value, depth int) bool {
	if depth == maxTextSteps {
		return false
	}
	switch x := engine.Origin(v).(type) {
	case *ssa.UnOp:
		_, ok := requestFieldOf(x)
		return ok
	case *ssa.BinOp:
		return dependsOnRequest(x.X, depth+1) || dependsOnRequest(x.Y, depth+1)
	case *ssa.Extract:
		return dependsOnRequest(x.Tuple, depth+1)
	case *ssa.Call:
		return pathFlow.gives.has(calleeName(x)) ||
			slices.ContainsFunc(argsOf(&x.Call), func(arg ssa.Value) bool { return dependsOnRequest(arg, depth+1) })
	}
	return false
}

// isRoot reports whether v is a constant path that does not name a folder.
func isRoot(v ssa.Value) bool {
	text, ok := stringConst(engine.Origin(v))
	return ok && (text == "" || text == "/")
}

// cleansStart reports whether v is a path that filepath.Join made from the root, so that it has no ../ at its start.
func cleansStart(v ssa.Value) bool {
	call, ok := engine.Origin(v).(*ssa.Call)
	if !ok || !joinsPath.hasFunc(calleeOf(&call.Call)) {
		return false
	}
	args := argsOf(&call.Call)
	if len(args) == 0 {
		return false
	}
	first, _ := stringConst(args[0])
	return strings.HasPrefix(first, "/")
}

// endsFolder reports whether v is the path of a folder, and ends with a slash.
func endsFolder(v ssa.Value) bool {
	v = engine.Origin(v)
	if text, ok := stringConst(v); ok {
		return len(text) > 1 && strings.HasSuffix(text, "/")
	}
	sum, ok := v.(*ssa.BinOp)
	if !ok || sum.Op != token.ADD {
		return false
	}
	text, _ := stringConst(sum.Y)
	return strings.HasSuffix(text, "/")
}

// textAtStart returns the value that is the text of a request, if v starts with this text.
func textAtStart(v ssa.Value, depth int) ssa.Value {
	if sum, ok := engine.Origin(v).(*ssa.BinOp); ok && depth < maxTextSteps {
		return textAtStart(sum.X, depth+1)
	}
	if call, ok := engine.Origin(v).(*ssa.Call); ok && calleeName(call) == "fmt.Sprintf" {
		return nil // the text can be at a different position
	}
	return pathFlow.source(v, depth)
}
