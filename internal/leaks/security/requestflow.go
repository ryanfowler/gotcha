package security

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

var (
	// givesRequestText matches the functions that give a text of a request, which the client selects.
	// The routes of gorilla/mux and chi can have a pattern for the text, such as {id:[0-9]+}, so the rule does not know
	// these packages.
	givesRequestText = engine.NewFuncSet(map[string]string{
		"(net/url.Values)":                    "Get",
		"(*net/http.Request)":                 "FormValue PostFormValue PathValue",
		"(*github.com/gin-gonic/gin.Context)": "Param Query PostForm DefaultQuery DefaultPostForm GetQuery GetPostForm",
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)":                         "Param QueryParam FormValue",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Params Query FormValue",
		"(github.com/julienschmidt/httprouter.Params)":                                                         "ByName",
	})
	parsesAddress = engine.NewFuncSet(map[string]string{"net/url": "Parse ParseRequestURI ParseQuery"})
	// findsRows matches the methods that can search a text in a database, which refuses a text that it does not contain.
	findsRows = engine.NewFuncSet(map[string]string{
		"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)":                                                         "Where First Take Last Find",
		sqlRunners + " (*database/sql.Stmt) (*github.com/jmoiron/sqlx.Stmt) (*github.com/jmoiron/sqlx.NamedStmt)": "Query* Get GetContext Select SelectContext",
	})
)

// A requestFlow describes how a text of a request can become a part of a different text, such as an SQL statement or
// the path of a file.
type requestFlow struct {
	// gives matches the functions that give a text of a request.
	gives engine.FuncSet
	// givesPart reports whether call gives a part of the path of the URL that can have a slash. It can be nil.
	givesPart func(call *ssa.Call) bool
	// builds matches the functions whose result contains their arguments.
	builds engine.FuncSet
	// uses reports whether a call only uses arg, and does not examine it.
	uses func(call *ssa.Call, name string, arg ssa.Value) bool
	// keeps reports whether the callee puts arg at a place where it can do harm, and thus does not examine it. It can be nil.
	keeps func(call *ssa.Call, arg ssa.Value) bool
	// passes reports whether the code only gives list to a program, and does not examine its elements. It can be nil.
	passes func(list ssa.Value) bool
	// parameter, if it is not nil, is the only source: the flow follows this parameter of a function, and not a request.
	parameter *ssa.Parameter
	// at, if it is not nil, is the call that puts the text at the place. Code that runs only after it cannot refuse the text.
	at ssa.Instruction
	// isText, if it is not nil, reports the only sources.
	isText func(v ssa.Value) bool
}

// source returns the value that is the text of a request, if v contains this text without a change that makes it safe.
// The value is a call, or a field that requestFieldOf knows.
func (f requestFlow) source(v ssa.Value, depth int) ssa.Value {
	return f.sourceSeen(v, depth, make(map[*ssa.Phi]bool))
}

// sourceSeen is source. seen has the values with more than one origin that the search already followed.
func (f requestFlow) sourceSeen(v ssa.Value, depth int, seen map[*ssa.Phi]bool) ssa.Value {
	if depth == inspect.MaxTextSteps {
		return nil
	}
	v = engine.Origin(v)
	if !inspect.IsString(v.Type()) {
		return nil
	}
	if given := f.given(v); given != nil {
		return given
	}
	switch x := v.(type) {
	case *ssa.BinOp:
		if x.Op != token.ADD {
			return nil
		}
		if source := f.sourceSeen(x.X, depth+1, seen); source != nil {
			return source
		}
		return f.sourceSeen(x.Y, depth+1, seen)
	case *ssa.Phi:
		if seen[x] {
			return nil
		}
		seen[x] = true
		for _, edge := range x.Edges {
			if source := f.sourceSeen(edge, depth+1, seen); source != nil {
				return source
			}
		}
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		if callee == nil {
			return nil
		}
		if f.builds.HasFunc(callee) {
			args := inspect.ArgsOf(&x.Call)
			switch {
			case engine.FuncIs(callee, "strings.Replace") || engine.FuncIs(callee, "strings.ReplaceAll"):
				args = args[2:3] // the new text; the call possibly makes the first argument safe
			case callee.Pkg().Path() == "strings":
				args = args[:1] // the other arguments are not a part of the result
			}
			for _, arg := range args {
				if source := f.sourceSeen(arg, depth+1, seen); source != nil {
					return source
				}
			}
		}
	}
	return nil
}

// given returns the value that is the text of a request, if v is this text without other parts.
func (f requestFlow) given(v ssa.Value) ssa.Value {
	if f.isText != nil {
		if f.isText(v) {
			return v
		}
		return nil
	}
	if f.parameter != nil {
		if v == ssa.Value(f.parameter) {
			return v
		}
		return nil
	}
	if pair, ok := v.(*ssa.Extract); ok { // the text and whether the request has it
		v = pair.Tuple
	}
	if call, ok := v.(*ssa.Call); ok &&
		(f.gives.HasFunc(engine.CalleeOf(&call.Call)) && !readsParsedText(call) || f.givesPart != nil && f.givesPart(call)) {
		return call
	}
	if _, ok := requestFieldOf(v); ok {
		return v
	}
	return nil
}

// readsParsedText reports whether call gets a parameter from a text that this function parses, such as the address of a
// database, and not from a request:
//
//	params, err := url.ParseQuery(dsn[start:])
//	size := params.Get("cache_size")
func readsParsedText(call *ssa.Call) bool {
	if inspect.CalleeName(call) != "(net/url.Values).Get" {
		return false
	}
	values := engine.Origin(call.Call.Args[0])
	if query, ok := values.(*ssa.Call); ok && inspect.CalleeName(query) == "(*net/url.URL).Query" {
		values = engine.Origin(query.Call.Args[0])
	}
	parsed, ok := values.(*ssa.Extract)
	if !ok {
		return false
	}
	parse, ok := parsed.Tuple.(*ssa.Call)
	return ok && parsesAddress.HasFunc(engine.CalleeOf(&parse.Call))
}

// examines reports whether the code possibly examines the text of source, or of a different call that gives the same
// text, as in strconv.Atoi(c.Param("id")).
func (f requestFlow) examines(source ssa.Value) bool {
	if source == ssa.Value(f.parameter) {
		return f.examinesText(source, 0)
	}
	if field, ok := requestFieldOf(source); ok {
		return f.examinesField(field)
	}
	given := source.(*ssa.Call)
	name, key := inspect.CalleeName(given), constantKey(given)
	return engine.AnyInstr(source.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && engine.CalleeOf(&call.Call) != nil && engine.CalleeOf(&call.Call).FullName() == name && constantKey(call) == key && f.examinesText(call, 0)
	})
}

// requestTextName returns the words for source in a message.
func requestTextName(source ssa.Value) string {
	if load, ok := source.(*ssa.UnOp); ok {
		field, _ := engine.FieldVar(load.X.(*ssa.FieldAddr))
		return "the field " + field.Name() + " of the request"
	}
	return "the text that " + engine.CalleeOf(&source.(*ssa.Call).Call).Name() + " gives"
}

// constantKey returns the first constant text in the arguments of call.
func constantKey(call *ssa.Call) string {
	for _, arg := range call.Call.Args {
		if text, ok := inspect.StringConst(arg); ok {
			return text
		}
	}
	return ""
}

// examinesText reports whether the code can refuse some texts: it compares text, or a text that contains it, with a
// different text that is not empty, or gives it to a function that is not known.
func (f requestFlow) examinesText(text ssa.Value, depth int) bool {
	if depth == inspect.MaxTextSteps {
		return true
	}
	return slices.ContainsFunc(*text.Referrers(), func(ref ssa.Instruction) bool {
		if f.isTooLate(ref) {
			return false
		}
		switch x := ref.(type) {
		case *ssa.DebugRef:
			return false
		case *ssa.Extract:
			return x.Index == 0 && f.examinesText(x, depth+1)
		case *ssa.Convert:
			return f.examinesText(x, depth+1)
		case *ssa.Phi:
			return f.examinesText(x, depth+1)
		case *ssa.ChangeType:
			return x.Type().String() != "html/template.HTML" // code does not examine a text with this type
		case *ssa.MakeInterface:
			// A function that gets the text as an interface normally only formats or writes it. A database can search it.
			return slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
				if call := inspect.VariadicCall(ref); call != nil {
					if name := inspect.CalleeName(call); findsRows.Has(name) && !f.uses(call, name, text) {
						return true
					}
					return f.builds.HasFunc(engine.CalleeOf(&call.Call)) && f.examinesText(call, depth+1)
				}
				return inspect.CanRefuse(ref)
			})
		case *ssa.BinOp:
			if x.Op == token.ADD {
				return f.examinesText(x, depth+1)
			}
			first, _ := inspect.StringConst(x.X)
			second, _ := inspect.StringConst(x.Y)
			return first != "" || second != "" || !inspect.IsConst(x.X) && !inspect.IsConst(x.Y)
		case *ssa.Store:
			if lists := listsWith(x); f.passes != nil && lists != nil {
				return slices.ContainsFunc(lists, func(list *ssa.Slice) bool { return !f.passes(list) })
			}
			call := inspect.VariadicCall(x)
			return call == nil || f.callExamines(call, nil, depth)
		case *ssa.Call:
			return f.callExamines(x, text, depth)
		}
		return true
	})
}

// isTooLate reports whether instr can run only after the call at.
func (f requestFlow) isTooLate(instr ssa.Instruction) bool {
	return f.at != nil && instr != f.at && instr.Parent() == f.at.Parent() && !inspect.CanFollow(instr, f.at)
}

// listsWith returns the slices of the array that gets a text with store. It returns nil if store does not write an element
// of an array.
func listsWith(store *ssa.Store) (lists []*ssa.Slice) {
	if element, ok := store.Addr.(*ssa.IndexAddr); ok {
		if array, ok := element.X.(*ssa.Alloc); ok {
			for _, ref := range *array.Referrers() {
				if slice, ok := ref.(*ssa.Slice); ok {
					lists = append(lists, slice)
				}
			}
		}
	}
	return lists
}

// callExamines reports whether a call that gets a text can examine it. arg is the text, or nil if it is a variadic argument.
func (f requestFlow) callExamines(call *ssa.Call, arg ssa.Value, depth int) bool {
	if _, ok := call.Call.Value.(*ssa.Builtin); ok {
		return false // len
	}
	name := inspect.CalleeName(call)
	if f.builds.Has(name) {
		return f.examinesText(call, depth+1)
	}
	if f.keeps != nil && arg != nil && f.keeps(call, arg) {
		return false
	}
	return name == "" || !f.uses(call, name, arg) && !onlyRecords(call)
}

var (
	// namesLog matches the usual names of functions that write a text to a log.
	namesLog = inspect.NameWords{Contains: inspect.Words("log audit"), Starts: inspect.Words("info debug warn error trace print record")}
	// namesLogin matches the names that namesLog matches only by accident.
	namesLogin = inspect.NameWords{Contains: inspect.Words("login logon logout logic dialog catalog")}
)

// onlyRecords reports whether call gives a text to a function that writes it to a log, and thus does not refuse it.
func onlyRecords(call *ssa.Call) bool {
	callee := engine.CalleeOf(&call.Call)
	return callee != nil && callee.Signature().Results().Len() == 0 && namesLog.Matches(callee.Name()) && !namesLogin.Matches(callee.Name())
}

const (
	// clientText stands for a text of a request in the result of render, and otherText for a different text that is not known.
	clientText = "\x00"
	otherText  = "\x01"
)

// render returns the text of v, with clientText for each text of a request. It adds these texts to
// sources.
func (f requestFlow) render(v ssa.Value, sources *[]ssa.Value) string {
	steps := 0
	return f.renderPart(v, sources, &steps)
}

// maxRenderSteps is the number of values that render examines. Code that adds a text to itself can have very many parts.
const maxRenderSteps = 200

// renderPart is render for a part of the text. steps counts the values of the full text.
func (f requestFlow) renderPart(v ssa.Value, sources *[]ssa.Value, steps *int) string {
	if *steps++; *steps > maxRenderSteps {
		return otherText
	}
	v = engine.Origin(v)
	if text, ok := inspect.StringConst(v); ok {
		return text
	}
	if source := f.given(v); source != nil {
		*sources = append(*sources, source)
		return clientText
	}
	switch x := v.(type) {
	case *ssa.BinOp:
		if x.Op == token.ADD {
			return f.renderPart(x.X, sources, steps) + f.renderPart(x.Y, sources, steps)
		}
	case *ssa.Call:
		if !f.builds.HasFunc(engine.CalleeOf(&x.Call)) {
			return otherText
		}
		args := inspect.ArgsOf(&x.Call)
		switch inspect.CalleeName(x) {
		case "fmt.Sprintf":
			return f.format(args, sources, steps)
		case "strings.Join":
			return f.join(args, sources, steps)
		}
		return f.renderPart(args[0], sources, steps)
	case *ssa.Convert: // from string to []byte
		return f.renderPart(x.X, sources, steps)
	}
	return otherText
}

// join is render for the arguments of strings.Join.
func (f requestFlow) join(args []ssa.Value, sources *[]ssa.Value, steps *int) string {
	list, ok := args[0].(*ssa.Slice)
	separator, isConst := inspect.StringConst(args[1])
	if !ok || !isConst {
		return otherText
	}
	elements := inspect.ElementsOf(list)
	if elements == nil {
		return otherText
	}
	texts := make([]string, len(elements))
	for i, element := range elements {
		texts[i] = f.renderPart(element, sources, steps)
	}
	return strings.Join(texts, separator)
}

// format is render for the arguments of fmt.Sprintf.
func (f requestFlow) format(args []ssa.Value, sources *[]ssa.Value, steps *int) string {
	if len(args) == 0 {
		return otherText
	}
	format, ok := inspect.StringConst(args[0])
	if !ok {
		return f.renderPart(args[0], sources, steps)
	}
	if strings.ContainsAny(format, "[*") {
		return otherText
	}
	var text strings.Builder
	end := 0 // of the last verb
	for i, verb := range inspect.FormatVerbs(format) {
		text.WriteString(strings.ReplaceAll(format[end:verb.Start], "%%", "%"))
		if i+1 < len(args) && verb.Letter != 'x' && verb.Letter != 'X' {
			text.WriteString(f.renderPart(args[i+1], sources, steps))
		} else {
			text.WriteString(otherText)
		}
		end = verb.End
	}
	return text.String() + strings.ReplaceAll(format[end:], "%%", "%")
}
