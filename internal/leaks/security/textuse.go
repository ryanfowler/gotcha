package security

import (
	"go/types"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/leaks/textflow"
)

// TextAnalyzer finds the functions that put a text parameter at a place where it can do harm, and do not examine it:
//
//	func (s *Store) Find(name string) { s.db.Query("SELECT * FROM users WHERE name = '" + name + "'") }
//
// It exports a fact for each of them, so that the rules also know the functions of other packages.
var TextAnalyzer = &analysis.Analyzer{
	Name:       "gotchatexts",
	Doc:        "finds the functions that put a text parameter into an SQL statement, a path, or a command",
	Requires:   []*analysis.Analyzer{engine.Analyzer, textflow.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.TextUses), new(facts.RunsArguments)},
	ResultType: reflect.TypeFor[*textUses](),
	Run: func(pass *analysis.Pass) (any, error) {
		t := &textUses{pass: pass, flow: pass.ResultOf[textflow.Analyzer].(*textflow.Flow), known: make(map[*types.Func]*facts.TextUses), runners: make(map[*types.Func]*facts.RunsArguments)}
		prog := pass.ResultOf[engine.Analyzer].(*engine.Program)
		t.limits = findLimits(pass, prog)
		t.find(prog.Funcs)
		for fn, fact := range t.known {
			if fn.Pkg() == pass.Pkg {
				pass.ExportObjectFact(fn, fact)
			}
		}
		for fn, fact := range t.runners {
			if fn.Pkg() == pass.Pkg {
				pass.ExportObjectFact(fn, fact)
			}
		}
		return t, nil
	},
}

// A textSink describes how a text gets to a place where it can do harm.
type textSink struct {
	place facts.TextPlace
	flow  requestFlow
	// packages has the paths of the packages with the functions that inCall knows. A path can have a version at its end.
	packages []string
	// full has the places for a full text. inCall also knows the functions that put a parameter there.
	full []facts.TextPlace
	// runsArguments is true if inCall also knows the functions that start a program with the arguments in a parameter.
	runsArguments bool
	// examines reports whether the program of a command line refuses most texts. It can be nil.
	examines func(line commandLine) bool
	// inCall returns the texts of a request that call puts at the place.
	inCall func(t *textUses, flow requestFlow, call *ssa.Call, name string) []ssa.Value
	// inArgument returns the texts of a request that get to the place if the callee puts its parameter there.
	inArgument func(flow requestFlow, call *ssa.Call, param int) []ssa.Value
}

// textSinks has the sink for each place.
var textSinks = []textSink{pathSink, servedPathSink, commandSink, fullCommandSink, gitOptionSink, sshOptionSink, mailHeaderSink, mailSink}

// textUses tells where functions put their text parameters.
type textUses struct {
	pass    *analysis.Pass
	flow    *textflow.Flow                       // a check needs a Fork, because the checks run at the same time
	known   map[*types.Func]*facts.TextUses      // the functions of this package
	runners map[*types.Func]*facts.RunsArguments // the functions of this package that start a program
	limits  map[any]bool                         // see findLimits
}

// A placedText is a text of a request at a place where it can do harm.
type placedText struct {
	source ssa.Value
	at     string // the file and the line of the place
	inside bool   // the callee puts the text there
	whole  bool   // no other text is at the place; only eachOrigin knows this
}

// placed returns the texts of a request, or of the parameter of flow, that call puts at the place of sink. The code
// possibly examines them.
func (t *textUses) placed(sink *textSink, flow requestFlow, call *ssa.Call) (texts []placedText) {
	callee := engine.CalleeOf(&call.Call)
	if callee == nil || callee.Pkg() == nil || !takesText(callee.Signature()) && !takesAny(callee.Signature()) &&
		!(sink.runsArguments && hasParameter(callee.Signature(), inspect.IsTextList)) {
		return nil
	}
	fact := t.of(callee)
	place := placedText{at: inspect.ShortPosition(t.pass.Fset.Position(call.Pos()))}
	if fact != nil {
		for _, use := range fact.Uses {
			if slices.Contains(sink.full, use.Place) {
				place = placedText{at: use.At, inside: true}
			}
		}
	}
	if sink.runsArguments {
		if fact := t.runs(callee); fact != nil {
			place = placedText{at: fact.At, inside: true}
		}
	}
	if place.inside || slices.ContainsFunc(sink.packages, func(path string) bool { return strings.HasPrefix(callee.Pkg().Path(), path) }) {
		for _, source := range sink.inCall(t, flow, call, callee.FullName()) {
			texts = append(texts, placedText{source: source, at: place.at, inside: place.inside})
		}
	}
	if fact == nil || sink.inArgument == nil {
		return texts
	}
	for _, use := range fact.Uses {
		if use.Place == sink.place && inspect.ArgumentOf(call, use.Param) != nil {
			for _, source := range sink.inArgument(flow, call, use.Param) {
				texts = append(texts, placedText{source: source, at: use.At, inside: true})
			}
		}
	}
	return texts
}

// eachPlaced calls visit for the first text of a request that a call puts at the place of sink without a check.
func eachPlaced(c *inspect.Checker, sink *textSink, visit func(fn *ssa.Function, call *ssa.Call, text placedText)) {
	t := c.Pass.ResultOf[TextAnalyzer].(*textUses)
	flow := t.flowOf(sink)
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, _ string) {
		flow.at = call
		for _, text := range t.placed(sink, flow, call) {
			if !flow.examines(text.source) && !isForTests(c, fn, call.Pos()) {
				visit(fn, call, text)
				return
			}
		}
	})
}

// flowOf returns the flow of sink, which also knows the functions with a fact.
func (t *textUses) flowOf(sink *textSink) requestFlow {
	flow := sink.flow
	flow.keeps = func(call *ssa.Call, arg ssa.Value) bool { return t.keeps(sink, call, arg) }
	if sink.runsArguments {
		flow.passes = func(list ssa.Value) bool { return t.onlyPasses(list, sink.examines, make(map[ssa.Value]bool)) }
	}
	return flow
}

// A flowSink describes how a text gets to a place where it can do harm, for the search of textflow.
type flowSink struct {
	place facts.TextPlace
	// origins returns the origins of a text that the rule needs.
	origins func(flow *textflow.Flow, text ssa.Value, path textflow.Path, at ssa.Instruction) []textflow.Origin
	// textOf returns the text that call puts at the place, or nil. whole is true if the call adds no other text.
	textOf func(t *textUses, call *ssa.Call, name string) (text ssa.Value, whole bool)
}

// eachOrigin calls visit for each text that call puts at the place of sink and that a client can select, or that has a
// parameter of the function as its origin. visit returns false to stop.
func (t *textUses) eachOrigin(sink *flowSink, flow *textflow.Flow, call *ssa.Call, visit func(origin textflow.Origin, place placedText) bool) {
	callee := engine.CalleeOf(&call.Call)
	if callee == nil || sink.place == facts.InHost && t.limits[call.Parent()] {
		return
	}
	examine := func(v ssa.Value, path textflow.Path, place placedText) bool {
		for _, origin := range sink.origins(flow, v, path, call) {
			place := place
			place.whole = place.whole && origin.IsWhole()
			if origin.IsFree() && !visit(origin, place) {
				return false
			}
		}
		return true
	}
	if text, whole := sink.textOf(t, call, callee.FullName()); text != nil {
		examine(text, "", placedText{whole: whole, at: inspect.ShortPosition(t.pass.Fset.Position(call.Pos()))})
		return
	}
	if fact := t.of(callee); fact != nil {
		for _, use := range fact.Uses {
			if arg := inspect.ArgumentOf(call, use.Param); use.Place == sink.place && arg != nil && !examine(arg, textflow.Path(use.Path), placedText{at: use.At, inside: true, whole: use.Whole}) {
				return
			}
		}
	}
}

// addOrigins adds the texts in the parameters of fn that fn puts at the place of sink. It reports whether it found a new one.
func (t *textUses) addOrigins(sink *flowSink, fn *ssa.Function) (found bool) {
	object, ok := fn.Object().(*types.Func)
	if !ok || len(fn.Params) == 0 {
		return false
	}
	object = object.Origin()
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if call, ok := instr.(*ssa.Call); ok {
			t.eachOrigin(sink, t.flow, call, func(origin textflow.Origin, place placedText) bool {
				if param := origin.Parameter(); param != textflow.NoParameter {
					if use, known := t.known[object].Find(param, string(origin.Path()), sink.place); !known || use.Whole && !place.whole {
						t.add(object, facts.TextUse{Param: param, Path: string(origin.Path()), Place: sink.place, At: place.at, Whole: place.whole})
						found = true
					}
				}
				return true
			})
		}
		return false
	})
	return found
}

// find fills known and runners for funcs. A function can call a function that comes later, so the search continues until
// it finds no new use.
func (t *textUses) find(funcs []*ssa.Function) {
	methods := implementedMethods(t.pass.Pkg, takesText)
	for found := true; found; {
		found = false
		for _, method := range methods {
			if t.addInterface(method) {
				found = true
			}
		}
		for _, fn := range funcs {
			if hasParameter(fn.Signature, inspect.IsTextList) && t.addRunner(fn) {
				found = true
			}
			if t.addOrigins(&sqlSink, fn) || t.addOrigins(&hostSink, fn) {
				found = true
			}
			if !takesText(fn.Signature) {
				continue
			}
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if call, ok := instr.(*ssa.Call); ok && t.addFrom(fn, call) {
						found = true
					}
				}
			}
		}
	}
}

// addFrom adds the parameters of fn that call puts at the place of a sink. It reports whether it found a new use.
func (t *textUses) addFrom(fn *ssa.Function, call *ssa.Call) (found bool) {
	obj, ok := fn.Object().(*types.Func)
	if !ok {
		return false
	}
	obj = obj.Origin()
	for i, param := range fn.Params {
		i -= len(fn.Params) - fn.Signature.Params().Len() // without the receiver
		if i < 0 || !inspect.IsString(param.Type()) {
			continue
		}
		for s := range textSinks {
			sink := &textSinks[s]
			if _, ok := t.known[obj].Find(i, "", sink.place); ok {
				continue
			}
			flow := t.flowOf(sink)
			flow.parameter, flow.at = param, call
			if texts := t.placed(sink, flow, call); len(texts) > 0 && !flow.examines(param) {
				t.add(obj, facts.TextUse{Param: i, Place: sink.place, At: texts[0].at})
				found = true
			}
		}
	}
	return found
}

// An implementedMethod is a method of an interface of this package, with the methods of the types of this package that
// implement it. These types are often not exported, so other packages cannot find them.
type implementedMethod struct {
	method *types.Func
	by     []*types.Func
}

// implementedMethods returns the methods of the interfaces of pkg that have an implementation, and a signature for which
// match is true.
func implementedMethods(pkg *types.Package, match func(*types.Signature) bool) (methods []implementedMethod) {
	type matchedIface struct {
		iface   *types.Interface
		methods []*types.Func
	}
	var interfaces []matchedIface
	var pointers []*types.Pointer
	for _, name := range pkg.Scope().Names() {
		object, ok := pkg.Scope().Lookup(name).(*types.TypeName)
		if !ok || object.IsAlias() {
			continue
		}
		if named, ok := object.Type().(*types.Named); !ok || named.TypeParams().Len() > 0 {
			continue
		}
		if iface, ok := object.Type().Underlying().(*types.Interface); ok {
			var matched []*types.Func
			for method := range iface.ExplicitMethods() {
				if match(method.Signature()) {
					matched = append(matched, method)
				}
			}
			if len(matched) > 0 {
				interfaces = append(interfaces, matchedIface{iface: iface, methods: matched})
			}
		} else {
			pointers = append(pointers, types.NewPointer(object.Type()))
		}
	}
	if len(interfaces) == 0 || len(pointers) == 0 {
		return nil
	}
	byMethod := make(map[string][]*types.Pointer)
	for _, ptr := range pointers {
		mset := types.NewMethodSet(ptr)
		for i := range mset.Len() {
			name := mset.At(i).Obj().Name()
			byMethod[name] = append(byMethod[name], ptr)
		}
	}
	for _, entry := range interfaces {
		cands := byMethod[entry.methods[0].Name()]
		for i := range entry.iface.NumMethods() {
			if list := byMethod[entry.iface.Method(i).Name()]; len(list) < len(cands) {
				cands = list
				if len(cands) == 0 {
					break
				}
			}
		}
		if len(cands) == 0 {
			continue
		}
		var implementations []*types.Pointer
		for _, ptr := range cands {
			if types.Implements(ptr, entry.iface) {
				implementations = append(implementations, ptr)
			}
		}
		if len(implementations) == 0 {
			continue
		}
		for _, method := range entry.methods {
			found := implementedMethod{method: method}
			for _, pointer := range implementations {
				object, _, _ := types.LookupFieldOrMethod(pointer, true, method.Pkg(), method.Name())
				if implementation, ok := object.(*types.Func); ok && implementation != method {
					found.by = append(found.by, implementation)
				}
			}
			if len(found.by) > 0 {
				methods = append(methods, found)
			}
		}
	}
	return methods
}

// addInterface adds the uses that each implementation of m has. It reports whether it found a new one.
func (t *textUses) addInterface(m implementedMethod) (found bool) {
	first := t.of(m.by[0])
	if first == nil {
		return false
	}
	for _, use := range first.Uses {
		lacks := func(fn *types.Func) bool {
			_, ok := t.of(fn).Find(use.Param, use.Path, use.Place)
			return !ok
		}
		if lacks(m.method) && !slices.ContainsFunc(m.by, lacks) {
			t.add(m.method, use)
			found = true
		}
	}
	return found
}

// add adds use to the fact for fn. It replaces a use of the same text at the same place.
func (t *textUses) add(fn *types.Func, use facts.TextUse) {
	if t.known[fn] == nil {
		t.known[fn] = new(facts.TextUses)
	}
	uses := slices.DeleteFunc(slices.Clone(t.known[fn].Uses), func(known facts.TextUse) bool {
		return known.Param == use.Param && known.Path == use.Path && known.Place == use.Place
	})
	t.known[fn].Uses = append(uses, use)
}

// of returns the fact for fn, or nil. It is also nil for the functions in runsRemotely, which the sinks know.
func (t *textUses) of(fn *types.Func) *facts.TextUses {
	if fn == nil || runsRemotely.HasFunc(fn) {
		return nil
	}
	fn = fn.Origin()
	if fact := t.known[fn]; fact != nil || fn.Pkg() == nil || fn.Pkg() == t.pass.Pkg {
		return fact
	}
	if fact := new(facts.TextUses); t.pass.ImportObjectFact(fn, fact) {
		return fact
	}
	return nil
}

// keeps reports whether the callee puts arg at the place of a sink. It is false if the callee also gets arg as a
// parameter without a fact, because it can examine this parameter. A program such as git refuses most texts, so an option of
// a program is only such a place if sink is also about options.
func (t *textUses) keeps(sink *textSink, call *ssa.Call, arg ssa.Value) bool {
	callee := engine.CalleeOf(&call.Call)
	fact := t.of(callee)
	if fact == nil {
		return false
	}
	places, args := 0, 0
	for i := range callee.Signature().Params().Len() {
		if inspect.ArgumentOf(call, i) != arg {
			continue
		}
		args++
		if slices.ContainsFunc(fact.Uses, func(use facts.TextUse) bool {
			return use.Param == i && use.Path == "" && (sink.examines != nil || use.Place != facts.AsGitOption && use.Place != facts.AsSSHOption)
		}) {
			places++
		}
	}
	return args > 0 && places == args
}

// takesText reports whether a function has a text parameter.
func takesText(signature *types.Signature) bool {
	return hasParameter(signature, inspect.IsString)
}

// takesAny reports whether a function has a parameter with an interface type, or a slice of them.
func takesAny(signature *types.Signature) bool {
	return hasParameter(signature, func(t types.Type) bool {
		if slice, ok := t.(*types.Slice); ok {
			t = slice.Elem()
		}
		return types.IsInterface(t)
	})
}

func hasParameter(signature *types.Signature, match func(types.Type) bool) bool {
	for param := range signature.Params().Variables() {
		if match(param.Type()) {
			return true
		}
	}
	return false
}
