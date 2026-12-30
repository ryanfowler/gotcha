package textflow

import (
	"fmt"
	"go/token"
	"go/types"
	"iter"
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
)

// Before tells what the start of the path at the end of the way is, up to the text. It is unknown if a client can also select this
// start, because a file manager can open each file on purpose.
func (o Origin) Before() facts.TextBefore {
	before := facts.NothingBefore
	for step := o.steps; step != nil; step = step.next {
		if !step.avoid { // the step runs
			before = o.flow.after(step, before)
		}
	}
	return before
}

// After tells what the end of the path at the end of the way is, after the text.
func (o Origin) After() facts.TextAfter {
	after := facts.NothingAfter
	for step := o.steps; step.next != nil; step = step.next { // the last step uses the path
		if !step.avoid { // the step runs
			after = Follow(after, o.flow.adds(step))
		}
	}
	return after
}

// Follow returns the end of a path that has the end second after a part with the end first.
func Follow(first, second facts.TextAfter) facts.TextAfter {
	if second == facts.NothingAfter {
		return first
	}
	return second
}

// adds returns the end that s adds after the text.
func (f *Flow) adds(s *step) facts.TextAfter {
	var all start
	last := 1 // the index of the last operand or argument
	switch x := s.instr.(type) {
	case *ssa.BinOp:
		all.add(x, 0)
	case *ssa.Slice:
		if x.High != nil {
			return facts.UnknownAfter
		}
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		switch {
		case s.from != nil:
			return s.from.After
		case joinsPath.HasFunc(callee), engine.FuncIs(callee, "fmt.Sprintf"):
			last = len(inspect.ArgsOf(&x.Call)) - 1
			all.addCall(x, last+1, 0)
		case !cleansPath.HasFunc(callee) && f.of(callee) == nil: // the step before has the fact
			return facts.UnknownAfter
		}
	}
	path := all.text.String()
	switch {
	case strings.Trim(path[strings.LastIndexByte(path, '?')+1:], "./") != "":
		return facts.EndAfter
	case s.joins && s.arg < last:
		return facts.UnknownAfter
	}
	return facts.NothingAfter
}

// after returns the start of the path after step, if it was before.
func (f *Flow) after(step *step, before facts.TextBefore) facts.TextBefore {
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
			first.addCall(x, step.arg, 0)
			before = Precede(f.beforeEnd(&first), before)
		case slices.Contains([]string{"/", "."}, inspect.ConstantKey(x)) && step.isCut(callee):
			return facts.NoParent
		case step.joins:
			before = Precede(facts.UnknownBefore, before)
		}
		if cleansPath.HasFunc(callee) {
			return cleaned(before)
		}
	}
	return before
}

// isCut reports whether s, a call of callee, gives a part of a text that cannot contain the separator. The part can then only be .., which
// leads to the parent folder and no file. The last part of strings.SplitN, and the second one of strings.Cut, can contain ../ again.
func (s *step) isCut(callee *types.Func) bool {
	switch callee.FullName() {
	case "strings.Cut":
		return s.arg == 0
	case "strings.Split", "strings.SplitAfter":
		return true
	case "strings.SplitN", "strings.SplitAfterN":
		n, ok := inspect.IntConst(s.instr.(*ssa.Call).Call.Args[2])
		return ok && (n < 0 || s.part.isOtherElement(Path(fmt.Sprintf("[%d]/", n-1))))
	}
	return false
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

// Precede returns the start of a path whose first part is first, and whose second part has the start second.
func Precede(first, second facts.TextBefore) facts.TextBefore {
	switch {
	case first == facts.NothingBefore || second == facts.NoParent || second == facts.JoinedFolder || second == facts.FolderBefore:
		return second
	case first == facts.NoParent || first == facts.JoinedFolder || second == facts.NothingBefore:
		return first
	case second == facts.RootBefore && first != facts.RootBefore:
		return facts.FolderBefore // the slash ends the name
	case first == facts.FolderBefore || first == facts.FolderNameBefore:
		return facts.FolderNameBefore
	}
	return second
}

// cleaned returns the start of filepath.Clean(path).
func cleaned(before facts.TextBefore) facts.TextBefore {
	switch before {
	case facts.RootBefore:
		return facts.NoParent
	case facts.FolderBefore, facts.FolderNameBefore:
		return facts.JoinedFolder
	}
	return before
}

// A start is the first part of a path. It has ? for each value that is not known.
type start struct {
	text   strings.Builder
	folder ssa.Value // the value at the start, or nil if it is known
}

// add adds the text v.
func (s *start) add(v ssa.Value, depth int) {
	v = engine.Origin(v)
	if text, ok := inspect.StringConst(v); ok {
		s.text.WriteString(text)
		return
	}
	if sum, ok := v.(*ssa.BinOp); ok && sum.Op == token.ADD && depth < inspect.MaxTextSteps {
		s.add(sum.X, depth+1)
		s.add(sum.Y, depth+1)
		return
	}
	if call, ok := v.(*ssa.Call); ok && inspect.CalleeName(call) == "fmt.Sprintf" && depth < inspect.MaxTextSteps {
		s.addCall(call, len(inspect.ArgsOf(&call.Call)), depth+1)
		return
	}
	if strings.Trim(s.text.String(), "/") == "" {
		s.folder = v
	}
	s.text.WriteString("?")
}

// addCall adds the text that call, of fmt.Sprintf or filepath.Join, writes before the argument with the index end.
func (s *start) addCall(call *ssa.Call, end, depth int) {
	args := inspect.ArgsOf(&call.Call)
	if joinsPath.HasFunc(engine.CalleeOf(&call.Call)) {
		if end > len(args) || len(args) == 0 {
			s.text.WriteString("?") // the elements of a list
			return
		}
		for _, arg := range args[:end] {
			if text, ok := inspect.StringConst(engine.Origin(arg)); !ok || text != "" {
				s.add(arg, depth)
				s.text.WriteString("/")
			}
		}
		return
	}
	format, ok := inspect.StringConst(args[0])
	if !ok || strings.ContainsAny(format, "[*") {
		s.text.WriteString("?")
		return
	}
	from := 0
	for i, verb := range inspect.FormatVerbs(format) {
		s.text.WriteString(format[from:verb.Start])
		if i+1 >= min(end, len(args)) {
			return
		}
		s.add(args[i+1], depth)
		from = verb.End
	}
	s.text.WriteString(format[from:])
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
	}
	return facts.UnknownBefore
}

// StartsWithRequest reports whether a client selects the folder of a path that the callee of call makes. before is the start of the path
// in the callee, and params are the parameters, and the places in them, that are possibly the folder.
func (f *Flow) StartsWithRequest(call *ssa.Call, before facts.TextBefore, params iter.Seq2[int, string]) bool {
	for param, path := range params {
		if arg := inspect.ArgumentOf(call, param); arg != nil && before != facts.NothingBefore && f.selects(arg, Path(path), 0) {
			return true
		}
	}
	return false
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
	switch callee := engine.CalleeOf(&call.Call); {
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
