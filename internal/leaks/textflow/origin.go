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
	inHost bool      // the way is for HostsOf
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
	case o.lastField() == "":
		return "a text of the request"
	}
	return "the field " + o.lastField() + " of the request"
}

// lastField returns the name of the inner field in the path.
func (o Origin) lastField() (name string) {
	for part := range strings.SplitSeq(string(o.path), "/") {
		if part != "" && part[0] != '[' && part != "key" && part != "text" {
			name = part
		}
	}
	return name
}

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
	part  Path            // the place of the text in the result, if instr is a call
	joins bool            // the step possibly adds other text
	inner bool            // the text is possibly not at the start of the result, or after a scheme such as https://
	next  *step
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
		"strings": "TrimSpace Trim TrimLeft TrimRight TrimPrefix TrimSuffix CutPrefix CutSuffix ToLower ToUpper Title Clone",
		"net/url": "PathUnescape QueryUnescape JoinPath",
	})
	// parsesURL matches the functions that parse their first argument, a URL, and givesHost the methods whose result starts with the
	// host of a URL or its scheme.
	parsesURL = engine.NewFuncSet(map[string]string{"net/url": "Parse ParseRequestURI"})
	givesHost = engine.NewFuncSet(map[string]string{"(*net/url.URL)": "String Hostname"})
	// joinsTexts matches the functions whose result contains the texts of all their arguments.
	joinsTexts = engine.NewFuncSet(map[string]string{"fmt": "Sprintf Sprint Sprintln"})
	// splitsText matches the functions that return the parts of their first argument.
	splitsText = engine.NewFuncSet(map[string]string{"strings": "Split SplitN SplitAfter SplitAfterN Fields"})
	// readsBuilt matches the methods that return the text in a builder, and writesBuilt those that add a text to it.
	readsBuilt  = engine.NewFuncSet(map[string]string{"(*strings.Builder) (*bytes.Buffer)": "String Bytes"})
	writesBuilt = engine.NewFuncSet(map[string]string{"(*strings.Builder) (*bytes.Buffer)": "WriteString Write"})
	clearsBuilt = engine.NewFuncSet(map[string]string{"(*strings.Builder) (*bytes.Buffer)": "Reset"})
	printsTo    = engine.NewFuncSet(map[string]string{"fmt": "Fprintf Fprint Fprintln", "io": "WriteString"})
	// givesTexts matches the functions that give a list with texts of a request, and givesRequest those that give the request.
	givesTexts   = engine.NewFuncSet(map[string]string{"(*github.com/gin-gonic/gin.Context)": "QueryArray PostFormArray GetQueryArray GetPostFormArray"})
	givesRequest = engine.NewFuncSet(map[string]string{"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)": "Request"})
	// testsPart matches the functions that examine only a part of a text. A client can select the other parts.
	testsPart = engine.NewFuncSet(map[string]string{"strings": "HasPrefix HasSuffix"})
	// cutsPart matches the functions whose second result is that of HasPrefix or HasSuffix.
	cutsPart = engine.NewFuncSet(map[string]string{"strings": "CutPrefix CutSuffix"})
)

// maxValues is the number of values that one search examines.
const maxValues = 500

// A search follows a text back to its origins.
type search struct {
	flow    *Flow
	seen    map[visit]bool
	origins []Origin
	exact   bool // the search ignores the changes that are only a guess
}

type visit struct {
	v    ssa.Value
	path Path
}

// OriginsOf returns the origins of the text at path in v, which the instruction at uses. The code possibly examines them;
// see [Origin.IsFree].
func (f *Flow) OriginsOf(v ssa.Value, path Path, at ssa.Instruction) []Origin {
	return f.search(v, path, at).origins
}

// HostsOf returns the origins of the texts at the start of v, or after the scheme of the URL in v, so that they select its host.
// [Origin.IsFree] then ignores a condition about a different part of the URL. It is not free if the code permits only some hosts.
func (f *Flow) HostsOf(v ssa.Value, path Path, at ssa.Instruction) (hosts []Origin) {
	for _, origin := range f.OriginsOf(v, path, at) {
		if origin.inHost = true; origin.startsHost() {
			hosts = append(hosts, origin)
		}
	}
	return hosts
}

func (o Origin) startsHost() bool {
	joined := false
	for step := o.steps; step != nil; step = step.next {
		joined = joined || step.joins
		if call, ok := step.instr.(*ssa.Call); ok && parsesURL.HasFunc(engine.CalleeOf(&call.Call)) {
			joined = false // the text can have the end of the host, as in https://evil.example/.example.com
		} else if step.inner || ok && joined && givesHost.HasFunc(engine.CalleeOf(&call.Call)) {
			return false
		}
	}
	return true
}

// isChanged reports whether a function on the way possibly gives only a part of the text, such as the host of a URL.
func (o Origin) isChanged() bool {
	for step := o.steps; step != nil; step = step.next {
		if call, ok := step.instr.(*ssa.Call); ok && call != o.source && !keepsText.HasFunc(engine.CalleeOf(&call.Call)) {
			return true
		}
	}
	return false
}

func (f *Flow) search(v ssa.Value, path Path, at ssa.Instruction) search {
	return f.searchFrom(search{flow: f}, v, path, at)
}

func (f *Flow) searchFrom(s search, v ssa.Value, path Path, at ssa.Instruction) search {
	s.seen = make(map[visit]bool)
	s.follow(v, path, at, &step{instr: at})
	return s
}

func (s *search) add(source ssa.Value, path Path, at string, steps *step) {
	s.origins = append(s.origins, Origin{flow: s.flow, source: source, path: path, at: at, steps: steps})
}

// follow finds the origins of the text at path in v. at is the instruction that reads the variable if v is an address, and
// steps are those from v to the end of the way.
func (s *search) follow(v ssa.Value, path Path, at ssa.Instruction, steps *step) {
	place := visit{v, path}
	if v == nil || path == nowhere || s.seen[place] || len(s.seen) == maxValues || path.isTooLong() {
		return
	}
	s.seen[place] = true
	engine.Work(v.Parent(), 1)
	if instr, ok := v.(ssa.Instruction); ok {
		steps = &step{instr: instr, next: steps}
	}
	if isRequestPart(v, path) {
		s.add(v, path, "", steps)
		return
	}
	if start := startOf(v); start != nil {
		var ok bool
		if steps, ok = s.written(v, path, start, at, steps); !ok {
			return
		}
	}
	switch x := v.(type) {
	case *ssa.Parameter:
		if isServerRequest(x) && (path == hostPath || path == "URL/"+hostPath) {
			steps = &step{instr: steps.instr, inner: true, next: steps} // normally the host of this server
		}
		s.add(x, path, "", steps)
	case *ssa.FreeVar:
		if bound, ok := engine.CapturedValue(x); ok {
			if closure := engine.ClosureOf(x.Parent()); closure != nil {
				steps = &step{instr: closure, next: steps}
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
			s.follow(x.X, path.inPartOf(x.Low), at, steps)
		}
	case *ssa.Phi:
		if changesInLoop(x) {
			return
		}
		for i, edge := range x.Edges {
			pred := x.Block().Preds[i]
			s.follow(edge, path, at, &step{instr: pred.Instrs[len(pred.Instrs)-1], to: x.Block(), next: steps})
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
			s.join(x.X, "", at, steps, false)
			s.join(x.Y, "", at, steps, !startsURL(known(x.X, maxAdditions)))
		}
	case *ssa.Extract:
		s.result(x, path, at, steps)
	case *ssa.Call:
		s.call(x, 0, path, steps)
	}
}

// join is follow for a text that the next step puts into a longer text. inner is true if other text is possibly before it.
func (s *search) join(v ssa.Value, path Path, at ssa.Instruction, steps *step, inner bool) {
	s.follow(v, path, at, &step{instr: steps.instr, to: steps.to, part: steps.part, joins: true, inner: inner, next: steps.next})
}

// maxAdditions limits the work of known, because each line such as s = s + s makes the text two times as long.
const maxAdditions = 8

// known returns the text of v, with a ? for each part that is not known. If v has more than depth additions in each other, the text
// has a slash for the others, so startsURL refuses it.
func known(v ssa.Value, depth int) string {
	switch x := v.(type) {
	case *ssa.BinOp:
		if depth == 0 {
			return "/"
		}
		return known(x.X, depth-1) + known(x.Y, depth-1)
	case *ssa.Phi: // only constants, because a loop can give a value to itself
		if !slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return !inspect.IsConst(edge) }) {
			return known(slices.MinFunc(x.Edges, func(a, b ssa.Value) int { return len(known(a, 0)) - len(known(b, 0)) }), 0)
		}
	}
	if text, ok := inspect.StringConst(v); ok {
		return text
	}
	return "?"
}

// startsURL reports whether a host can follow text, a result of known: text is empty, or only a scheme such as https://.
func startsURL(text string) bool {
	scheme, ok := strings.CutSuffix(text, "://")
	return text == "" || ok && scheme != "" && !strings.ContainsAny(strings.TrimSuffix(scheme, "?"), "/?")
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
	s.follow(list, elementAt(index)+path, at, steps)
}

// result continues at one of the results of a call or of a different instruction.
func (s *search) result(x *ssa.Extract, path Path, at ssa.Instruction, steps *step) {
	switch tuple := x.Tuple.(type) {
	case *ssa.Call:
		s.call(tuple, x.Index, path, &step{instr: tuple, next: steps})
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
	steps.part = path
	args := call.Call.Args
	if inspect.IsBuiltin(&call.Call, "append") {
		inList, inAdded := path.inAppend(args[0])
		s.follow(args[0], inList, call, steps)
		s.follow(args[1], inAdded, call, steps)
		return
	}
	callee := engine.CalleeOf(&call.Call)
	switch {
	case callee == nil:
	case engine.FuncIs(callee, "strings.Cut") && result < 2:
		s.follow(args[0], path, call, steps)
	case result == 0 && keepsText.HasFunc(callee):
		s.follow(args[0], path, call, steps)
	case parsesURL.HasFunc(callee):
		if result == 0 && path == hostPath {
			s.follow(args[0], "", call, steps)
		}
	case givesHost.HasFunc(callee):
		s.follow(args[0], hostPath, call, steps)
	case joinsTexts.HasFunc(callee):
		s.printed(call, inspect.ArgsOf(&call.Call), steps)
	case splitsText.HasFunc(callee):
		if path.is(elementPath) && !strings.ContainsAny(inspect.ConstantKey(call), quotes) {
			s.follow(args[0], "", call, steps)
		}
	case engine.FuncIs(callee, "strings.Join"):
		s.join(args[0], elementPath, call, steps, true)
		s.join(args[1], "", call, steps, true)
	case readsBuilt.HasFunc(callee):
		s.join(args[0], builtPath, call, steps, true)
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
			steps := &step{instr: call, joins: !from.Whole, inner: !from.Starts, next: steps}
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
	before, end := "", 0 // the text before arg, and the end of its part in format
	for i, arg := range args {
		if i > 0 && i <= len(verbs) {
			before, end = before+format[end:verbs[i-1].Start], verbs[i-1].End
		}
		inner := !startsURL(before) || strings.Contains(format, "%[")
		if i > 0 || len(verbs) == 0 {
			before += known(arg, maxAdditions)
		}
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
		s.join(arg, path, at, steps, inner)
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
	guess bool      // only the name of a field tells that the instruction changes the text
}

// startOf returns the instruction after which the code can change the text in v without a new value for v, or nil. This is so for a
// variable, for the object of a parameter, for a list or a map, and for a URL.
func startOf(v ssa.Value) ssa.Instruction {
	switch x := v.(type) {
	case *ssa.Parameter:
		return x.Parent().Blocks[0].Instrs[0]
	case *ssa.Alloc:
		return x
	case ssa.Instruction:
		if isList(v.Type()) || engine.TypeIs(v.Type(), "*net/url.URL") {
			return x
		}
	}
	return nil
}

func isList(t types.Type) bool {
	switch t.Underlying().(type) {
	case *types.Slice, *types.Map:
		return true
	}
	return false
}

// written continues at the texts that the function writes to path in v before the instruction at reads it. at is nil if the order is
// not known. v is an address, or a list or a map. written returns the steps for the text that is there at start. ok is false if at
// never reads this text.
func (s *search) written(v ssa.Value, path Path, start, at ssa.Instruction, steps *step) (first *step, ok bool) {
	writes := s.flow.writesTo(v, path, 0)
	if s.exact {
		writes = slices.DeleteFunc(writes, func(w write) bool { return w.guess })
	}
	if len(writes) == 0 {
		return steps, true
	}
	if at != nil && at.Parent() != v.Parent() {
		at = nil
	}
	var overwrites map[ssa.Instruction]bool
	for _, w := range writes {
		if w.all || w.other {
			if overwrites == nil {
				overwrites = make(map[ssa.Instruction]bool)
			}
			overwrites[w.instr] = true
		}
	}
	// after returns steps with each instruction that can replace the text between from and at. ok is false if no run comes from
	// from to at with the text.
	after := func(from ssa.Instruction) (all *step, ok bool) {
		all = steps
		if at == nil {
			return all, true
		}
		if from != at && !engine.MayPrecede(from, at, nil) {
			return nil, false
		}
		if len(overwrites) == 0 {
			return all, true
		}
		stops := func(instr ssa.Instruction) bool { return instr != from && overwrites[instr] }
		if from != at && !engine.Reaches(from, at, stops, nil) {
			return nil, false
		}
		for _, w := range writes {
			if stops(w.instr) && inspect.CanFollow(from, w.instr) && inspect.CanFollow(w.instr, at) {
				all = &step{instr: w.instr, avoid: true, next: all}
			}
		}
		return all, true
	}
	for _, w := range writes {
		if w.other {
			continue
		}
		steps, ok := after(w.instr)
		if !ok {
			continue
		}
		steps = &step{instr: w.instr, next: steps}
		switch {
		case w.from == nil:
			if takesTextAt(v.Type(), path) {
				s.add(v, path, "", steps)
			}
		case isList(w.from.Type()):
			s.follow(w.from, w.path, nil, steps) // the code can change the elements after the write
		default:
			s.follow(w.from, w.path, w.instr, steps)
		}
	}
	if overwrites[start] {
		return steps, at == nil
	}
	return after(start)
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
			if rest, ok := path.within(elementAt(x.Index)); ok && x.X == addr {
				for _, w := range f.writesTo(x, rest, depth+1) {
					w.all = w.all && path.isAt(x.Index)
					writes = append(writes, w)
				}
			}
		case *ssa.MapUpdate:
			if rest, ok := path.within(keyPath); ok && x.Map == addr {
				writes = append(writes, write{instr: x, from: x.Key, path: rest})
			} else if rest, ok := path.within(elementAt(x.Key)); ok && x.Map == addr {
				writes = append(writes, write{instr: x, from: x.Value, path: rest, all: path.isAt(x.Key)})
			}
		case *ssa.UnOp:
			if x.Op == token.MUL && isList(x.Type()) {
				writes = append(writes, f.writesTo(x, path, depth+1)...)
			}
		case *ssa.MakeInterface:
			for _, use := range *x.Referrers() {
				if call, ok := use.(*ssa.Call); ok {
					writes = append(writes, f.writesOf(call, x, addr, path, depth)...)
				}
			}
		case *ssa.Call:
			writes = append(writes, f.writesOf(x, addr, addr, path, depth)...)
		}
	}
	return writes
}

// writesOf returns the changes by call, which gets the address addr as arg.
func (f *Flow) writesOf(call *ssa.Call, arg, addr ssa.Value, path Path, depth int) (writes []write) {
	callee := engine.CalleeOf(&call.Call)
	if path == builtPath {
		texts := call.Call.Args
		switch {
		case writesBuilt.HasFunc(callee):
			return []write{{instr: call, from: texts[1]}}
		case clearsBuilt.HasFunc(callee), engine.FuncIs(callee, "(*bytes.Buffer).Truncate") && isZero(texts[1]):
			return []write{{instr: call, other: true}}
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
	if callee == nil || callee.Pkg() == nil || !strings.Contains(callee.Pkg().Path(), ".") && callee.Pkg() != f.pass.Pkg {
		return nil // the standard library does not change a struct of the program without a decoder
	}
	fn := call.Call.StaticCallee()
	isOwn := fn != nil && callee.Pkg() == f.pass.Pkg && len(fn.Blocks) > 0
	if !isOwn && inspect.IsLogCall(call) {
		return nil
	}
	if !slices.Contains(call.Call.Args, arg) {
		return []write{{instr: call, other: true}} // arg is the receiver of a method of an interface
	}
	var guess []write
	for i, other := range call.Call.Args { // more than one parameter can get arg
		switch {
		case other != arg:
		case isOwn:
			if writes := f.writesIn(call, fn, i, path); len(writes) > 0 {
				return writes
			}
			if path == "" && len(f.writesTo(fn.Params[i], "", depth+1)) > 0 || path != "" && storesInField(fn, path) {
				guess = []write{{instr: call, other: true, guess: true}} // a different parameter can show the change
			}
		case slices.ContainsFunc(f.partsOf(callee, i), func(part string) bool { return path.overlaps(Path(part)) }):
			return []write{{instr: call, other: true}}
		}
	}
	return guess
}

// writesIn returns the changes of the text at path in the argument of call with the index i, if fn, the function that call runs, replaces
// this text in each run. It returns nil if a client can select the text so that fn does not change it, or stores another text of a request.
func (f *Flow) writesIn(call *ssa.Call, fn *ssa.Function, i int, path Path) (writes []write) {
	for _, from := range f.replacementsOf(fn, i, path) {
		if from.param < 0 {
			return []write{{instr: call, other: true}}
		}
		writes = append(writes, write{instr: call, from: call.Call.Args[from.param], path: from.path, all: true})
	}
	return writes
}

// A replacement is the place of the text that a function stores: the index of a parameter and the path in it. param is -1 for a text that
// comes from no parameter without a check.
type replacement struct {
	param int
	path  Path
}

// replacementsOf returns the texts that fn stores at path in the parameter with the index i in place of the old text. It returns nil if the
// old text can stay there.
func (f *Flow) replacementsOf(fn *ssa.Function, i int, path Path) []replacement {
	search := f.replaced[path]
	if search == nil {
		search = new(inspect.LoopSearch[[]replacement])
		f.replaced[path] = search
	}
	return search.Of(fn.Params[i], nil, func() []replacement { return f.findReplacements(fn, i, path) })
}

// findReplacements is replacementsOf without the results that are known.
func (f *Flow) findReplacements(fn *ssa.Function, i int, path Path) (all []replacement) {
	param := fn.Params[i]
	changes := slices.ContainsFunc(f.writesTo(param, path, 0), func(w write) bool { return !w.guess })
	if !changes {
		return nil
	}
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover {
			continue
		}
		found := f.searchFrom(search{flow: f, exact: true}, param, path, ret)
		if len(found.seen) == maxValues {
			return nil // not known
		}
		for _, origin := range found.origins {
			if !origin.IsFree() {
				continue // the function possibly corrects the text
			}
			from := slices.IndexFunc(fn.Params, func(p *ssa.Parameter) bool { return origin.source == ssa.Value(p) })
			if from < 0 || origin.isRequest() || from == i && origin.path.overlaps(path) {
				return nil
			}
			all = append(all, replacement{from, origin.path})
		}
	}
	if all == nil {
		all = []replacement{{param: -1}}
	}
	return all
}

func isZero(v ssa.Value) bool {
	number, ok := inspect.IntConst(v)
	return ok && number == 0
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
		return Path(rest) == keyPath || Path(rest).is(elementPath+elementPath)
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
	case path.is(elementPath):
		return givesTexts.HasFunc(callee) || engine.FuncIs(callee, "(net/http.Header).Values") && partOfRequest(call.Call.Args[0], "Header")
	case path == keyPath || path.is(elementPath+elementPath):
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
