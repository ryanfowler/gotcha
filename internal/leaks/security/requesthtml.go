package security

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// pageTags has the tags at the start of a text that net/http detects as HTML.
	pageTags   = inspect.Words("!doctype html head script iframe h1 div font table a style title b body br p !--")
	setsHeader = engine.NewFuncSet(map[string]string{
		"(net/http.Header)":                   "Set Add",
		"(*github.com/gin-gonic/gin.Context)": "Header",
	})
	sendsHTML = engine.NewFuncSet(map[string]string{"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)": "HTML"})
	sendsPage = engine.NewFuncSet(map[string]string{"(*github.com/gin-gonic/gin.Context)": "Data"})
)

// htmlFlow follows a text of a request into an HTML page.
var htmlFlow = requestFlow{
	gives:  givesRequestText,
	builds: commandFlow.builds,
	uses: func(_ *ssa.Call, name string, _ ssa.Value) bool {
		return name == "io.WriteString" || name == "(net/http.ResponseWriter).Write" || name == "fmt.Fprintf" || name == "errors.New" || sendsHTML.Has(name) || sendsPage.Has(name) || setsHeader.Has(name)
	},
}

// CheckRequestHTML reports the HTML pages that contain a text of a request:
//
//	fmt.Fprintf(w, "<h1>Hello %s</h1>", r.FormValue("name"))
//	template.HTML(c.Query("text"))
//
// The rule is silent if the code possibly examines the text, and if the response is possibly not an HTML page. It is also
// silent if the code stores a template.HTML, because the author of a page can write HTML on purpose.
func CheckRequestHTML(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if page, isHTML := pageOf(fn, call, name); page != nil {
			checkPage(c, fn, call, page, isHTML)
		}
	})
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			if trusted, ok := instr.(*ssa.ChangeType); ok && trusted.Type().String() == "html/template.HTML" && goesToTemplate(trusted) {
				if source := htmlFlow.source(trusted.X, 0); source != nil && !htmlFlow.examines(source) {
					reportRequestHTML(c, fn, trusted, source, "template.HTML turns off the escape of the text")
				}
			}
			return false
		})
	}
}

// executesTemplate matches the methods that write a page from a template.
var executesTemplate = engine.NewFuncSet(map[string]string{"(*html/template.Template)": "Execute ExecuteTemplate"})

// goesToTemplate reports whether v is the data of a template, or a part of a new map, which is probably this data, or the result of
// a function.
func goesToTemplate(v ssa.Value) bool {
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.MakeInterface:
			return goesToTemplate(x)
		case *ssa.Call:
			return executesTemplate.HasFunc(engine.CalleeOf(&x.Call))
		case *ssa.MapUpdate:
			_, local := engine.Origin(x.Map).(*ssa.MakeMap)
			return local
		case *ssa.Return:
			return true
		}
		return false
	})
}

// pageOf returns the values that call writes one after the other to a client, or nil. isHTML is true if the header of the response
// tells that it is an HTML page.
func pageOf(fn *ssa.Function, call *ssa.Call, name string) (page []ssa.Value, isHTML bool) {
	args := inspect.ArgsOf(&call.Call)
	switch {
	case sendsHTML.Has(name):
		if html := inspect.ArgumentOf(call, 1); html != nil {
			return []ssa.Value{html}, true
		}
		return nil, false
	case sendsPage.Has(name):
		kind, _ := inspect.StringConst(args[2])
		if inspect.StartsWithFold(kind, "text/html") {
			return args[3:4], true
		}
		return nil, false
	case name == "(net/http.ResponseWriter).Write":
		page = args[:1]
	case (name == "io.WriteString" || name == "fmt.Fprint" || name == "fmt.Fprintln" || name == "fmt.Fprintf") && args[0].Type().String() == "net/http.ResponseWriter":
		page = args[1:]
	default:
		return nil, false
	}
	var htmlHeaders map[ssa.Instruction]bool
	var otherHeaders []*ssa.Call
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		header, ok := instr.(*ssa.Call)
		if !ok || !setsHeader.HasFunc(engine.CalleeOf(&header.Call)) {
			return false
		}
		args := inspect.ArgsOf(&header.Call)
		if len(args) < 3 || responseOf(args[0]) == nil {
			return false
		}
		if key, ok := inspect.StringConst(args[1]); ok && !strings.EqualFold(key, "Content-Type") {
			return false
		}
		if !engine.MayPrecede(header, call, nil) {
			return false
		}
		kind, _ := inspect.StringConst(args[2])
		if inspect.StartsWithFold(kind, "text/html") {
			if htmlHeaders == nil {
				htmlHeaders = make(map[ssa.Instruction]bool)
			}
			htmlHeaders[header] = true
			isHTML = true
		} else {
			otherHeaders = append(otherHeaders, header)
		}
		return false
	})
	for _, header := range otherHeaders {
		if engine.Reaches(header, call, func(instr ssa.Instruction) bool { return htmlHeaders[instr] }, nil) {
			return nil, false
		}
	}
	return page, isHTML
}

func checkPage(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, page []ssa.Value, isHTML bool) {
	var sources []ssa.Value
	var text string
	if inspect.CalleeName(call) == "fmt.Fprintf" {
		text = htmlFlow.format(page, &sources, new(int))
	} else {
		var parts strings.Builder
		for _, part := range page {
			if bytes, ok := engine.Origin(part).(*ssa.Convert); ok {
				part = bytes.X
			}
			parts.WriteString(htmlFlow.render(part, &sources))
		}
		text = parts.String()
	}
	if !startsPage(text) && (!isHTML || !hasTag(text)) {
		return
	}
	for _, source := range sources {
		if !htmlFlow.examines(source) {
			reportRequestHTML(c, fn, call, source, "the page contains "+requestTextName(source))
			return
		}
	}
}

// startsPage reports whether a browser reads text as HTML without a header Content-Type, because net/http detects it.
func startsPage(text string) bool {
	text, ok := strings.CutPrefix(strings.TrimLeft(text, " \t\r\n"), "<")
	return ok && slices.ContainsFunc(pageTags, func(tag string) bool {
		rest, ok := inspect.CutPrefixFold(text, tag)
		return ok && rest != "" && (rest[0] == ' ' || rest[0] == '>')
	})
}

// hasTag reports whether text contains the start of a tag of HTML.
func hasTag(text string) bool {
	for i := range len(text) - 1 {
		if text[i] == '<' && (inspect.IsLower(text[i+1]) || inspect.IsUpper(text[i+1]) || text[i+1] == '!') {
			return true
		}
	}
	return false
}

func reportRequestHTML(c *inspect.Checker, fn *ssa.Function, at ssa.Value, source ssa.Value, why string) {
	if isForTests(c, fn, at.Pos()) {
		return
	}
	c.Emit(fn, report.RuleRequestInHTML, at.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"a client can add a script to this page",
		why+", so a link can contain a script that runs in the browser of a different person; use html/template, or html.EscapeString",
		[]report.Evidence{
			{Pos: source.Pos(), Label: "the text of the request comes from here"},
			{Pos: at.Pos(), Label: "the text becomes a part of the page here", Kind: report.StepConflict},
		})
}
