package textflow

import (
	"fmt"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// A Origin is one way on which a text of a request, or of a parameter, becomes a part of a different text.
type Origin struct {
	flow   *Flow
	source ssa.Value // the call, the variable, or the parameter that has the text
	path   Path      // the place of the text in source
	at     string    // the place that reads the request, if a function that source calls does this
	steps  *step     // from source to the end of the way
}

// NoParameter is the result of [Origin.Parameter] for a text of a request.
const NoParameter = facts.FromRequest

// Parameter returns the index of the parameter that has the text, facts.Receiver, or NoParameter if a client sends the text.
func (o Origin) Parameter() int {
	if param, ok := o.source.(*ssa.Parameter); ok && !isServerRequest(param) {
		return paramIndex(param)
	}
	return NoParameter
}

// Pos returns the position of the code that reads the text from the request.
func (o Origin) Pos() token.Pos {
	switch o.source.(type) {
	case *ssa.Alloc, *ssa.Parameter:
		// The first step fills the variable, or reads a part of the request.
		for step := o.steps; step != nil; step = step.next {
			if _, fills := step.instr.(*ssa.Call); step.instr.Pos().IsValid() && (fills || o.isRequest()) {
				return step.instr.Pos()
			}
		}
	}
	return o.source.Pos()
}

func (o Origin) isRequest() bool { return isServerRequest(o.source) }

// String returns the words for the text in a message.
func (o Origin) String() string {
	call, ok := o.source.(*ssa.Call)
	name, _, _ := strings.Cut(string(o.path), "/")
	switch {
	case ok && o.at != "":
		return fmt.Sprintf("the text of the request that %s reads at %s", engine.CalleeOf(&call.Call).Name(), o.at)
	case ok:
		return "the text that " + engine.CalleeOf(&call.Call).Name() + " gives"
	case o.isRequest():
		return "the text in " + name + " of the request"
	case name == "" || name == "[]" || name == "key":
		return "a text of the request"
	}
	return "the field " + o.lastField() + " of the request"
}

// lastField returns the name of the inner field in the path.
func (o Origin) lastField() (name string) {
	for part := range strings.SplitSeq(string(o.path), "/") {
		if part != "" && textKey(part) {
			name = part
		}
	}
	return name
}

func textKey(part string) bool { return part != "[]" && part != "key" && part != "text" }

// Path returns the place of the text in the source.
func (o Origin) Path() Path { return o.path }

// IsWhole reports whether no step adds other text, so that the client selects all of the text at the end of the way.
func (o Origin) IsWhole() bool {
	for step := o.steps; step != nil; step = step.next {
		if step.joins {
			return false
		}
	}
	return true
}

// A step is an instruction that must run, or must not run, so that a text gets to the end of its way.
type step struct {
	instr ssa.Instruction
	to    *ssa.BasicBlock // the next block, if instr is the end of a block and the way needs this block, or nil
	avoid bool            // the way needs a run without instr after the step before it, because instr replaces the text
	part  int             // the index of the element that instr selects from a list, or -1
	joins bool            // the step possibly adds other text
	next  *step
}

// A Path selects a text in a value: the names of fields, and [] for an element or key for a key, each with a slash
// after it. A pointer has the path of its variable.
type Path string

const (
	elementPath Path = "[]/"
	keyPath     Path = "key/"
	builtPath   Path = "text/" // the text in a strings.Builder or a bytes.Buffer
)

// within returns the rest of path after first. ok is false if path does not start with first.
func (path Path) within(first Path) (rest Path, ok bool) {
	after, ok := strings.CutPrefix(string(path), string(first))
	return Path(after), ok
}

// overlaps reports whether one of the two places contains the other one.
func (path Path) overlaps(other Path) bool {
	return strings.HasPrefix(string(path), string(other)) || strings.HasPrefix(string(other), string(path))
}

// isTooLong reports whether path is longer than those that a search follows. A list whose elements have a pointer to the next element
// has paths without an end.
func (path Path) isTooLong() bool { return strings.Count(string(path), "/") > maxPath }

func fieldPath(t types.Type, i int) Path {
	if pointer, ok := t.Underlying().(*types.Pointer); ok {
		t = pointer.Elem()
	}
	if object, ok := t.Underlying().(*types.Struct); ok {
		return Path(object.Field(i).Name()) + "/"
	}
	return "?/"
}

var (
	// GivesText matches the functions that give a text of a request, which the client selects.
	// The routes of gorilla/mux and chi can have a pattern for the text, such as {id:[0-9]+}, so the rule does not know
	// these packages.
	GivesText = engine.NewFuncSet(map[string]string{
		"(net/url.Values)":                    "Get",
		"(*net/http.Request)":                 "FormValue PostFormValue PathValue",
		"(*github.com/gin-gonic/gin.Context)": "Param Query PostForm DefaultQuery DefaultPostForm GetQuery GetPostForm",
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)":                         "Param QueryParam FormValue",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Params Query FormValue",
		"(github.com/julienschmidt/httprouter.Params)":                                                         "ByName",
	})
	// keepsText matches the functions whose first result contains the text of their first argument.
	keepsText = engine.NewFuncSet(map[string]string{
		"strings": "TrimSpace Trim TrimLeft TrimRight TrimPrefix TrimSuffix ToLower ToUpper Title Clone",
		"net/url": "PathUnescape QueryUnescape",
	})
	// joinsTexts matches the functions whose result contains the texts of all their arguments.
	joinsTexts = engine.NewFuncSet(map[string]string{"fmt": "Sprintf Sprint Sprintln"})
	// splitsText matches the functions that return the parts of their first argument.
	splitsText = engine.NewFuncSet(map[string]string{"strings": "Split SplitN SplitAfter SplitAfterN Fields"})
	// readsBuilt matches the methods that return the text in a builder, and writesBuilt those that add a text to it.
	readsBuilt  = engine.NewFuncSet(map[string]string{"(*strings.Builder) (*bytes.Buffer)": "String Bytes"})
	writesBuilt = engine.NewFuncSet(map[string]string{"(*strings.Builder) (*bytes.Buffer)": "WriteString Write"})
	printsTo    = engine.NewFuncSet(map[string]string{"fmt": "Fprintf Fprint Fprintln", "io": "WriteString"})
	// givesTexts matches the functions that give a list with texts of a request, and givesRequest those that give the request.
	givesTexts   = engine.NewFuncSet(map[string]string{"(*github.com/gin-gonic/gin.Context)": "QueryArray PostFormArray GetQueryArray GetPostFormArray"})
	givesRequest = engine.NewFuncSet(map[string]string{"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)": "Request"})
	// testsPart matches the functions that examine only a part of a text. A client can select the other parts.
	testsPart = engine.NewFuncSet(map[string]string{"strings": "HasPrefix HasSuffix"})
)

// maxPath is the number of parts of a path.
const maxPath = 5

// maxValues is the number of values that one search examines.
const maxValues = 500

// A search follows a text back to its origins.
type search struct {
	flow    *Flow
	seen    map[visit]bool
	origins []Origin
}

type visit struct {
	v    ssa.Value
	path Path
}

// OriginsOf returns the origins of the text at path in v, which the instruction at uses. The code possibly examines them;
// see [Origin.IsFree].
func (f *Flow) OriginsOf(v ssa.Value, path Path, at ssa.Instruction) []Origin {
	s := search{flow: f, seen: make(map[visit]bool)}
	s.follow(v, path, at, &step{instr: at, part: -1})
	return s.origins
}

func (s *search) add(source ssa.Value, path Path, at string, steps *step) {
	s.origins = append(s.origins, Origin{s.flow, source, path, at, steps})
}

// follow finds the origins of the text at path in v. at is the instruction that reads the variable if v is an address, and
// steps are those from v to the end of the way.
func (s *search) follow(v ssa.Value, path Path, at ssa.Instruction, steps *step) {
	place := visit{v, path}
	if v == nil || s.seen[place] || len(s.seen) == maxValues || path.isTooLong() {
		return
	}
	s.seen[place] = true
	engine.Work(v.Parent(), 1)
	if instr, ok := v.(ssa.Instruction); ok {
		steps = &step{instr: instr, part: -1, next: steps}
	}
	if isRequestPart(v, path) {
		s.add(v, path, "", steps)
		return
	}
	switch x := v.(type) {
	case *ssa.Parameter:
		s.variable(x, path, at, steps)
	case *ssa.Alloc:
		s.variable(x, path, at, steps)
	case *ssa.MakeSlice:
		s.variable(x, path, nil, steps)
	case *ssa.MakeMap:
		s.variable(x, path, nil, steps)
	case *ssa.FreeVar:
		if bound, ok := engine.CapturedValue(x); ok {
			if closure := engine.ClosureOf(x.Parent()); closure != nil {
				steps = &step{instr: closure, part: -1, next: steps}
			}
			s.follow(bound, path, nil, steps)
		}
	case *ssa.UnOp:
		if x.Op == token.MUL {
			s.follow(x.X, path, x, steps)
		}
	case *ssa.FieldAddr:
		s.follow(x.X, fieldPath(x.X.Type(), x.Field)+path, at, steps)
	case *ssa.Field:
		s.follow(x.X, fieldPath(x.X.Type(), x.Field)+path, at, steps)
	case *ssa.IndexAddr:
		s.element(x.X, x.Index, path, at, steps)
	case *ssa.Index:
		s.element(x.X, x.Index, path, at, steps)
	case *ssa.Lookup:
		s.element(x.X, x.Index, path, x, steps)
	case *ssa.Slice:
		if !isCounter(x.Low) && !isCounter(x.High) {
			s.follow(x.X, path, at, steps)
		}
	case *ssa.Phi:
		if changesInLoop(x) {
			return
		}
		for i, edge := range x.Edges {
			pred := x.Block().Preds[i]
			s.follow(edge, path, at, &step{instr: pred.Instrs[len(pred.Instrs)-1], to: x.Block(), part: -1, next: steps})
		}
	case *ssa.Convert:
		if holdsText(x.X.Type()) {
			s.follow(x.X, path, at, steps)
		}
	case *ssa.ChangeType:
		s.follow(x.X, path, at, steps)
	case *ssa.MakeInterface:
		s.follow(x.X, path, at, steps)
	case *ssa.ChangeInterface:
		s.follow(x.X, path, at, steps)
	case *ssa.TypeAssert:
		s.follow(x.X, path, at, steps)
	case *ssa.BinOp:
		if x.Op == token.ADD && path == "" {
			steps.joins = true
			s.follow(x.X, "", at, steps)
			s.follow(x.Y, "", at, steps)
		}
	case *ssa.Extract:
		s.result(x, path, at, steps)
	case *ssa.Call:
		s.call(x, 0, path, steps)
	}
}

// quotes has the characters that end a text in a different language. strings.Join(strings.Split(s, "'"), "”") corrects a text.
const quotes = "'\"`"

// isCounter reports whether the index i gets its value in a loop, as in code that copies a text part by part to replace some characters.
func isCounter(i ssa.Value) bool {
	_, ok := i.(*ssa.Phi)
	return ok
}

// changesInLoop reports whether a loop gives the text x to a function that possibly corrects it, and continues with the result, as in
// for _, c := range bad { text = strings.ReplaceAll(text, c, "") }.
func changesInLoop(x *ssa.Phi) bool {
	return slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool {
		if part, ok := edge.(*ssa.Extract); ok {
			edge = part.Tuple
		}
		call, ok := edge.(*ssa.Call)
		if !ok || !slices.Contains(inspect.ArgsOf(&call.Call), ssa.Value(x)) {
			return false
		}
		callee := engine.CalleeOf(&call.Call)
		return !keepsText.HasFunc(callee) && !joinsTexts.HasFunc(callee) && !inspect.IsBuiltin(&call.Call, "append")
	})
}

// element continues at the element of list with the given index.
func (s *search) element(list, index ssa.Value, path Path, at ssa.Instruction, steps *step) {
	if inspect.IsString(list.Type()) {
		return // a byte
	}
	if number, ok := inspect.IntConst(index); ok {
		steps.part = int(number)
	}
	s.follow(list, elementPath+path, at, steps)
}

// result continues at one of the results of a call or of a different instruction.
func (s *search) result(x *ssa.Extract, path Path, at ssa.Instruction, steps *step) {
	switch tuple := x.Tuple.(type) {
	case *ssa.Call:
		s.call(tuple, x.Index, path, &step{instr: tuple, part: -1, next: steps})
	case *ssa.Next:
		loop, ok := tuple.Iter.(*ssa.Range)
		switch {
		case !ok || tuple.IsString:
		case x.Index == 1:
			s.follow(loop.X, keyPath+path, loop, steps)
		case x.Index == 2:
			s.follow(loop.X, elementPath+path, loop, steps)
		}
	case *ssa.Lookup:
		if x.Index == 0 {
			s.element(tuple.X, tuple.Index, path, tuple, steps)
		}
	case *ssa.TypeAssert:
		if x.Index == 0 {
			s.follow(tuple.X, path, at, steps)
		}
	}
}

// call continues at the arguments from which call makes the text at path in the result with the given index.
func (s *search) call(call *ssa.Call, result int, path Path, steps *step) {
	if givesClientText(call, result, path) {
		s.add(call, path, "", steps)
		return
	}
	args := call.Call.Args
	if inspect.IsBuiltin(&call.Call, "append") {
		for _, list := range args {
			s.follow(list, path, call, steps)
		}
		return
	}
	callee := engine.CalleeOf(&call.Call)
	switch {
	case callee == nil:
	case engine.FuncIs(callee, "strings.Cut") && result < 2:
		s.follow(args[0], path, call, steps)
	case result == 0 && keepsText.HasFunc(callee):
		s.follow(args[0], path, call, steps)
	case joinsTexts.HasFunc(callee):
		steps.joins = true
		s.printed(call, inspect.ArgsOf(&call.Call), steps)
	case splitsText.HasFunc(callee):
		if path == elementPath && !strings.ContainsAny(inspect.ConstantKey(call), quotes) {
			s.follow(args[0], "", call, steps)
		}
	case engine.FuncIs(callee, "strings.Join"):
		steps.joins = true
		s.follow(args[0], elementPath, call, steps)
		s.follow(args[1], "", call, steps)
	case readsBuilt.HasFunc(callee):
		steps.joins = true
		s.follow(args[0], builtPath, call, steps)
	case engine.FuncIs(callee, "(*net/http.Request).WithContext"):
		s.follow(args[0], path, call, steps)
	default:
		fact := s.flow.of(callee)
		if fact == nil {
			return
		}
		for _, from := range fact.Results {
			rest, ok := path.within(Path(from.Path))
			if !ok || from.Result != result {
				continue
			}
			steps := &step{instr: call, part: -1, joins: !from.Whole, next: steps}
			if from.Param == facts.FromRequest {
				if takesTextAt(resultType(callee, result), path) {
					s.add(call, path, from.At, steps)
				}
			} else if arg := inspect.ArgumentOf(call, from.Param); arg != nil {
				s.follow(arg, Path(from.ParamPath)+rest, call, steps)
			}
		}
	}
}

// printed continues at the arguments that a function of fmt writes as a text.
func (s *search) printed(at ssa.Instruction, args []ssa.Value, steps *step) {
	if len(args) == 0 {
		return
	}
	format, _ := inspect.StringConst(args[0])
	verbs := inspect.FormatVerbs(format)
	for i, arg := range args {
		if i > 0 && i <= len(verbs) && (verbs[i-1].Letter == 'x' || verbs[i-1].Letter == 'X') || printsItself(arg.Type()) {
			continue
		}
		path := Path("")
		if !holdsText(arg.Type()) {
			if !inspect.IsTextList(arg.Type()) {
				continue
			}
			path = elementPath
		}
		s.follow(arg, path, at, steps)
	}
}

// printsItself reports whether a method of the values of type t gives the text that fmt writes.
func printsItself(t types.Type) bool {
	return inspect.HasMethod(t, "String") || inspect.HasMethod(t, "Error")
}

// holdsText reports whether t is a text, or the bytes or the runes of a text.
func holdsText(t types.Type) bool {
	if list, ok := t.Underlying().(*types.Slice); ok {
		return inspect.IsBasic(list.Elem(), types.IsInteger)
	}
	return inspect.IsString(t)
}

func resultType(fn *types.Func, i int) types.Type { return fn.Signature().Results().At(i).Type() }

// A write is an instruction that changes the text at a place in a variable.
type write struct {
	instr ssa.Instruction
	from  ssa.Value // the new value, or nil if a request fills the variable
	path  Path      // the place of the text in from
	all   bool      // the instruction surely replaces the text
	other bool      // other code possibly changes the text
}

// variable continues at the values that the text at path in variable can have when the instruction at reads it. at is nil if
// the order is not known. variable is an address, or a slice or a map.
func (s *search) variable(variable ssa.Value, path Path, at ssa.Instruction, steps *step) {
	writes := s.flow.writesTo(variable, path, 0)
	if at != nil && at.Parent() != variable.Parent() {
		at = nil
	}
	replaces := func(from ssa.Instruction) func(ssa.Instruction) bool {
		return func(instr ssa.Instruction) bool {
			return instr != from && slices.ContainsFunc(writes, func(w write) bool { return w.instr == instr && (w.all || w.other) })
		}
	}
	// after returns steps with each instruction that can replace the text between from and at. ok is false if no run comes from
	// from to at with the text.
	after := func(from ssa.Instruction) (all *step, ok bool) {
		all = steps
		if at == nil {
			return all, true
		}
		stops := replaces(from)
		if from != at && !engine.Reaches(from, at, stops, nil) {
			return nil, false
		}
		for _, w := range writes {
			if stops(w.instr) && inspect.CanFollow(from, w.instr) && inspect.CanFollow(w.instr, at) {
				all = &step{instr: w.instr, avoid: true, part: -1, next: all}
			}
		}
		return all, true
	}
	if param, ok := variable.(*ssa.Parameter); ok {
		if first := param.Parent().Blocks[0].Instrs[0]; at == nil || !slices.ContainsFunc(writes, func(w write) bool { return w.instr == first }) {
			if steps, ok := after(first); ok {
				s.add(param, path, "", steps)
			}
		}
	}
	for _, w := range writes {
		if w.other {
			continue
		}
		steps, ok := after(w.instr)
		if !ok {
			continue
		}
		steps = &step{instr: w.instr, part: -1, next: steps}
		if w.from != nil {
			s.follow(w.from, w.path, w.instr, steps)
		} else if takesTextAt(variable.Type(), path) {
			s.add(variable, path, "", steps)
		}
	}
}

// writesTo returns the instructions of the function that change the text at path in the variable with the given address.
func (f *Flow) writesTo(addr ssa.Value, path Path, depth int) (writes []write) {
	if addr.Referrers() == nil || depth == inspect.MaxTextSteps {
		return nil
	}
	for _, ref := range *addr.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr == addr && !engine.IsSelfStore(x) {
				writes = append(writes, write{instr: x, from: x.Val, path: path, all: true})
			}
		case *ssa.FieldAddr:
			if rest, ok := path.within(fieldPath(x.X.Type(), x.Field)); ok && x.X == addr {
				writes = append(writes, f.writesTo(x, rest, depth+1)...)
			}
		case *ssa.IndexAddr:
			if rest, ok := path.within(elementPath); ok && x.X == addr {
				for _, w := range f.writesTo(x, rest, depth+1) {
					w.all = false // the element can be a different one
					writes = append(writes, w)
				}
			}
		case *ssa.MapUpdate:
			if rest, ok := path.within(keyPath); ok && x.Map == addr {
				writes = append(writes, write{instr: x, from: x.Key, path: rest})
			} else if rest, ok := path.within(elementPath); ok && x.Map == addr {
				writes = append(writes, write{instr: x, from: x.Value, path: rest})
			}
		case *ssa.MakeInterface:
			for _, use := range *x.Referrers() {
				if call, ok := use.(*ssa.Call); ok {
					writes = append(writes, f.writesOf(call, x, addr, path)...)
				}
			}
		case *ssa.Call:
			writes = append(writes, f.writesOf(x, addr, addr, path)...)
		}
	}
	return writes
}

// writesOf returns the changes by call, which gets the address addr as arg.
func (f *Flow) writesOf(call *ssa.Call, arg, addr ssa.Value, path Path) (writes []write) {
	callee := engine.CalleeOf(&call.Call)
	if path == builtPath {
		texts := call.Call.Args
		switch {
		case writesBuilt.HasFunc(callee):
			return []write{{instr: call, from: texts[1]}}
		case printsTo.HasFunc(callee) && texts[0] == arg:
			for _, text := range inspect.ArgsOf(&call.Call)[1:] {
				if holdsText(text.Type()) && !printsItself(text.Type()) {
					writes = append(writes, write{instr: call, from: text})
				}
			}
		}
		return writes
	}
	if _, ok := addr.Type().Underlying().(*types.Pointer); !ok {
		return nil // a function rarely changes the elements of a list
	}
	if inspect.FillsFromRequest(call) || f.fills(call, arg) {
		return []write{{instr: call}}
	}
	if callee == nil || callee.Pkg() == nil || !strings.Contains(callee.Pkg().Path(), ".") && callee.Pkg() != f.pass.Pkg || inspect.IsLogCall(call) {
		return nil // the standard library does not change a struct of the program without a decoder
	}
	if fn := call.Call.StaticCallee(); fn != nil && callee.Pkg() == f.pass.Pkg && len(fn.Blocks) > 0 && !storesInField(fn, path) {
		return nil
	}
	return []write{{instr: call, other: true}}
}

// fills reports whether the callee of call fills arg from a request.
func (f *Flow) fills(call *ssa.Call, arg ssa.Value) bool {
	fact := f.of(engine.CalleeOf(&call.Call))
	return fact != nil && slices.ContainsFunc(fact.Fills, func(param int) bool { return inspect.ArgumentOf(call, param) == arg })
}

// storesInField reports whether fn stores a value in a field with the name at the start of path, or gives its address to other code.
func storesInField(fn *ssa.Function, path Path) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		field, ok := instr.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		if _, ok := path.within(fieldPath(field.X.Type(), field.Field)); !ok {
			return false
		}
		return slices.ContainsFunc(*field.Referrers(), func(ref ssa.Instruction) bool {
			_, stores := ref.(*ssa.Store)
			_, isCall := ref.(ssa.CallInstruction)
			return stores || isCall
		})
	})
}

// isRequestPart reports whether the text at path in v is a part of a request to this server that the code does not read with a call.
func isRequestPart(v ssa.Value, path Path) bool {
	if path == "" || !isServerRequest(v) {
		return false
	}
	first, rest, _ := strings.Cut(string(path), "/")
	switch first {
	case "Form", "PostForm", "Header":
		return Path(rest) == keyPath || Path(rest) == elementPath+elementPath
	case "URL":
		return rest == "Path/" || rest == "RawQuery/" || rest == "RawPath/"
	case "RequestURI":
		return true
	}
	return false
}

// isServerRequest reports whether v is a request to this server, and not one that the code itself makes for a different server.
func isServerRequest(v ssa.Value) bool {
	if !engine.TypeIs(v.Type(), "*net/http.Request") {
		return false
	}
	switch x := v.(type) {
	case *ssa.Parameter, *ssa.FreeVar:
		return true
	case *ssa.UnOp:
		field, ok := x.X.(*ssa.FieldAddr)
		return ok && !engine.TypeIs(field.X.Type(), "*net/http.Response")
	case *ssa.Call:
		return givesRequest.HasFunc(engine.CalleeOf(&x.Call))
	}
	return false
}

// partOfRequest reports whether v is the field name of a request to this server.
func partOfRequest(v ssa.Value, name string) bool {
	load, ok := engine.Origin(v).(*ssa.UnOp)
	if !ok {
		return false
	}
	field, ok := load.X.(*ssa.FieldAddr)
	return ok && fieldPath(field.X.Type(), field.Field) == Path(name)+"/" && isServerRequest(engine.Origin(field.X))
}

// givesClientText reports whether the result of call with the given index has a text of a request at path.
func givesClientText(call *ssa.Call, result int, path Path) bool {
	callee := engine.CalleeOf(&call.Call)
	switch {
	case callee == nil || result > 0:
		return false
	case path == "":
		return GivesText.HasFunc(callee) && !inspect.ReadsParsedText(call) || inspect.GivesBody(call) || inspect.ReadsBody(call) ||
			engine.FuncIs(callee, "(net/http.Header).Get") && partOfRequest(call.Call.Args[0], "Header")
	case path == elementPath:
		return givesTexts.HasFunc(callee) || engine.FuncIs(callee, "(net/http.Header).Values") && partOfRequest(call.Call.Args[0], "Header")
	case path == keyPath || path == elementPath+elementPath:
		return engine.FuncIs(callee, "(*net/url.URL).Query") && partOfRequest(call.Call.Args[0], "URL")
	}
	return path == "Value/" && engine.FuncIs(callee, "(*net/http.Request).Cookie")
}

// takesTextAt reports whether a request can select each text at path in a value with the type t.
func takesTextAt(t types.Type, path Path) bool {
	for {
		if inspect.HasMethod(t, "UnmarshalJSON") || inspect.HasMethod(t, "UnmarshalText") || inspect.ReadsOwnJSON(t) {
			return false
		}
		if path == "" {
			return holdsText(t) || types.IsInterface(t)
		}
		if pointer, ok := t.Underlying().(*types.Pointer); ok {
			t = pointer.Elem()
			continue
		}
		first, rest, _ := strings.Cut(string(path), "/")
		path = Path(rest)
		switch x := t.Underlying().(type) {
		case *types.Slice:
			t = x.Elem()
		case *types.Array:
			t = x.Elem()
		case *types.Map:
			if t = x.Elem(); first == "key" {
				t = x.Key()
			}
		case *types.Interface:
			return true // a value of a map such as map[string]any
		case *types.Struct:
			i := slices.IndexFunc(slices.Collect(x.Fields()), func(field *types.Var) bool { return field.Name() == first })
			if i < 0 || !x.Field(i).Exported() || !TakesAnyText(reflect.StructTag(x.Tag(i))) {
				return false
			}
			t = x.Field(i).Type()
		default:
			return false
		}
	}
}
