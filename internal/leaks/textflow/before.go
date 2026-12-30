package textflow

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

var (
	joinsPath  = engine.NewFuncSet(map[string]string{"path path/filepath": "Join"})
	cleansPath = engine.NewFuncSet(map[string]string{"path": "Clean Join", "path/filepath": "Clean Abs Join"})
	cutsText   = engine.NewFuncSet(map[string]string{"strings": "Split SplitN SplitAfter SplitAfterN Cut"})
)

// Before tells what the start of the path at the end of the way is, up to the text. It is unknown if a client can also select this
// start, because a file manager can open each file on purpose.
func (o Origin) Before() facts.TextBefore {
	before := facts.NothingBefore
	for step := o.steps; step != nil; step = step.next {
		before = o.flow.after(step, before)
	}
	return before
}

// after returns the start of the path after step, if it was before.
func (f *Flow) after(step *step, before facts.TextBefore) facts.TextBefore {
	if step.avoid {
		return before // the step does not run
	}
	switch x := step.instr.(type) {
	case *ssa.BinOp:
		if step.joins && step.arg == 1 {
			var first start
			first.add(x.X, 0)
			return Precede(f.beforeEnd(&first), before)
		}
	case *ssa.Slice:
		if x.Low != nil && !inspect.IsConst(x.Low) {
			return facts.NoParent // possibly the part after the last slash
		}
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		switch {
		case step.from != nil:
			if f.StartsWithRequest(x, step.from.Before, func(yield func(int, string) bool) {
				for _, other := range f.of(callee).Results {
					if other.Result == step.from.Result && other.Path == step.from.Path && other.Before <= facts.RootBefore && !yield(other.Param, other.ParamPath) {
						return
					}
				}
			}) {
				return facts.UnknownBefore
			}
			return Precede(step.from.Before, before)
		case joinsPath.HasFunc(callee), engine.FuncIs(callee, "fmt.Sprintf"):
			var first start
			if args := inspect.ArgsOf(&x.Call); joinsPath.HasFunc(callee) {
				first.join(args, step.arg)
			} else {
				first.print(args[0], args[1:], step.arg-1, 0)
			}
			before = Precede(f.beforeEnd(&first), before)
		case cutsText.HasFunc(callee):
			if separator := inspect.ConstantKey(x); separator == "/" || separator == "." {
				return facts.NoParent
			}
		case step.joins:
			before = Precede(facts.UnknownBefore, before)
		}
		if cleansPath.HasFunc(callee) {
			return cleaned(before)
		}
	}
	return before
}

// cleansPath reports whether filepath.Clean or filepath.Join gets the text on its way.
func (o Origin) cleansPath() bool {
	for step := o.steps; step != nil; step = step.next {
		if call, ok := step.instr.(*ssa.Call); ok && cleansPath.HasFunc(engine.CalleeOf(&call.Call)) {
			return true
		}
	}
	return false
}

// IsInFolder reports whether a text with this start leaves a folder if it has enough ../ parts. The system refuses report-../../file,
// if there is no folder report-.
func IsInFolder(before facts.TextBefore) bool {
	return before == facts.FolderBefore || before == facts.JoinedFolder
}

// Precede returns the start of a path whose first part is first, and whose second part has the start second.
func Precede(first, second facts.TextBefore) facts.TextBefore {
	switch {
	case first == facts.NothingBefore || second == facts.NoParent || second == facts.JoinedFolder:
		return second
	case first == facts.NoParent || first == facts.JoinedFolder || second == facts.NothingBefore:
		return first
	case second == facts.RootBefore && first != facts.RootBefore:
		return facts.FolderBefore // the slash ends the name
	case first == facts.FolderBefore && second != facts.FolderBefore, first == facts.FolderNameBefore && second != facts.FolderBefore:
		return facts.FolderNameBefore
	case second == facts.NameBefore && first == facts.UnknownBefore:
		return facts.UnknownBefore
	}
	return second
}

// cleaned returns the start of filepath.Clean(path).
func cleaned(before facts.TextBefore) facts.TextBefore {
	switch before {
	case facts.RootBefore:
		return facts.NoParent
	case facts.NameBefore:
		return facts.NothingBefore // name/../../file
	case facts.FolderBefore, facts.FolderNameBefore:
		return facts.JoinedFolder
	}
	return before
}

// A start is the first part of a path. It has unknownText for each value that is not known.
type start struct {
	text   strings.Builder
	folder ssa.Value // the value at the start, or nil if it is known
}

const unknownText = "?"

// add adds the text v.
func (s *start) add(v ssa.Value, depth int) {
	v = engine.Origin(v)
	if text, ok := inspect.StringConst(v); ok {
		s.text.WriteString(text)
		return
	}
	if depth < inspect.MaxTextSteps {
		switch x := v.(type) {
		case *ssa.BinOp:
			if x.Op == token.ADD {
				s.add(x.X, depth+1)
				s.add(x.Y, depth+1)
				return
			}
		case *ssa.Call:
			if inspect.CalleeName(x) == "fmt.Sprintf" {
				args := inspect.ArgsOf(&x.Call)
				s.print(args[0], args[1:], len(args), depth+1)
				return
			}
		}
	}
	if strings.Trim(s.text.String(), "/") == "" {
		s.folder = v
	}
	s.text.WriteString(unknownText)
}

// print adds the text that fmt.Sprintf writes before the argument with the index end.
func (s *start) print(format ssa.Value, args []ssa.Value, end, depth int) {
	text, ok := inspect.StringConst(format)
	if !ok || strings.ContainsAny(text, "[*") {
		s.text.WriteString(unknownText)
		return
	}
	from := 0
	for i, verb := range inspect.FormatVerbs(text) {
		s.text.WriteString(text[from:verb.Start])
		if i >= min(end, len(args)) {
			return
		}
		s.add(args[i], depth)
		from = verb.End
	}
	s.text.WriteString(text[from:])
}

// join adds the text that filepath.Join writes before the argument with the index end.
func (s *start) join(args []ssa.Value, end int) {
	if end >= len(args) {
		s.text.WriteString(unknownText) // the elements of a list
		return
	}
	for _, arg := range args[:end] {
		if text, ok := inspect.StringConst(engine.Origin(arg)); !ok || text != "" {
			s.add(arg, 0)
			s.text.WriteString("/")
		}
	}
}

// beforeEnd returns the start of a path up to the end of first.
func (f *Flow) beforeEnd(first *start) facts.TextBefore {
	if first.folder != nil && f.selects(first.folder, "", 0) {
		return facts.UnknownBefore
	}
	path := first.text.String()
	switch last := strings.TrimRight(path, "/"); {
	case path == "":
		return facts.NothingBefore
	case last == "":
		return facts.RootBefore
	case last != path:
		return facts.FolderBefore
	case strings.LastIndexByte(path, '/') > 0:
		return facts.FolderNameBefore
	case strings.Contains(path, unknownText):
		return facts.UnknownBefore
	}
	return facts.NameBefore
}

// StartsWithRequest reports whether a client selects the folder of a path that the callee of call makes. before is the start of the path
// in the callee, and params are the parameters, and the places in them, that are possibly the folder.
func (f *Flow) StartsWithRequest(call *ssa.Call, before facts.TextBefore, params func(yield func(param int, path string) bool)) (starts bool) {
	if before == facts.NothingBefore {
		return false
	}
	params(func(param int, path string) bool {
		if arg := inspect.ArgumentOf(call, param); arg != nil {
			starts = f.selects(arg, Path(path), 0)
		}
		return !starts
	})
	return starts
}

// selects reports whether a client can select the folder at path in v.
func (f *Flow) selects(v ssa.Value, path Path, depth int) bool {
	at, _ := v.(ssa.Instruction)
	if slices.ContainsFunc(f.OriginsOf(v, path, at), func(o Origin) bool { return o.Parameter() == NoParameter && o.part != facts.RouteName }) {
		return true
	}
	if part, ok := v.(*ssa.Extract); ok {
		v = part.Tuple
	}
	call, ok := engine.Origin(v).(*ssa.Call)
	if !ok || depth == inspect.MaxTextSteps {
		return false
	}
	// A function of the project possibly looks for the folder in a database. filepath.Dir does not.
	callee := engine.CalleeOf(&call.Call)
	return callee != nil && callee.Pkg() != nil && engine.IsStdlibPkg(callee.Pkg().Path()) &&
		slices.ContainsFunc(inspect.ArgsOf(&call.Call), func(arg ssa.Value) bool { return inspect.IsString(arg.Type()) && f.selects(arg, "", depth+1) })
}

var (
	// givesPathValue matches the function that gives a part of the path of the URL. The part can contain a slash, because
	// the router splits the path before it decodes %2F.
	givesPathValue = engine.NewFuncSet(map[string]string{"(*net/http.Request)": "PathValue"})
	// givesPathRest matches the functions that give the rest of the path of the URL if the name of the parameter is *.
	givesPathRest = engine.NewFuncSet(map[string]string{
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)":                         "Param",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Params",
		"github.com/go-chi/chi github.com/go-chi/chi/v5":                                                       "URLParam",
	})
	// givesRouteText matches the functions that give a parameter of a route. For the route /files/*path, it is the rest of
	// the path of the URL with the slash before it.
	givesRouteText = engine.NewFuncSet(map[string]string{
		"(*github.com/gin-gonic/gin.Context)":          "Param",
		"(github.com/julienschmidt/httprouter.Params)": "ByName",
	})
	examinesStart = engine.NewFuncSet(map[string]string{"strings": "TrimPrefix TrimLeft HasPrefix CutPrefix"})
)

func (o Origin) Part() facts.RequestPart { return o.part }

// partOf returns the part of the request from which the text at path in source comes.
func partOf(source ssa.Value, path Path) facts.RequestPart {
	call, ok := source.(*ssa.Call)
	if !ok {
		if first, _ := path.cut(); first == "URL/" && path != "URL/RawQuery/" || first == "RequestURI/" {
			return facts.URLPath
		}
		return facts.AnyPart
	}
	callee := engine.CalleeOf(&call.Call)
	switch {
	case GivesPathPart(call):
		return facts.RouteRest
	case givesPathValue.HasFunc(callee), givesPathRest.HasFunc(callee), givesRouteText.HasFunc(callee):
		return facts.RouteName
	}
	return facts.AnyPart
}

// GivesPathPart reports whether call gives a parameter of a route that can contain a slash.
func GivesPathPart(call *ssa.Call) bool {
	callee := engine.CalleeOf(&call.Call)
	if givesPathValue.HasFunc(callee) {
		// The router chi also sets this value, but does not decode it.
		return !slices.ContainsFunc(call.Parent().Pkg.Pkg.Imports(), func(pkg *types.Package) bool {
			return strings.HasPrefix(pkg.Path(), "github.com/go-chi/chi")
		})
	}
	return givesRest(call) || givesRouteText.HasFunc(callee) && expectsSlash(call)
}

// givesRest reports whether call gives the parameter * of a route.
func givesRest(call *ssa.Call) bool {
	return givesPathRest.HasFunc(engine.CalleeOf(&call.Call)) && inspect.ConstantKey(call) == "*"
}

// expectsSlash reports whether the code examines or removes a slash at the start of the result of call.
func expectsSlash(call *ssa.Call) bool {
	return slices.ContainsFunc(*call.Referrers(), func(ref ssa.Instruction) bool {
		use, ok := ref.(*ssa.Call)
		return ok && examinesStart.HasFunc(engine.CalleeOf(&use.Call)) && use.Call.Args[0] == ssa.Value(call) && inspect.ConstantKey(use) == "/"
	})
}
