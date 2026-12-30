// Package textflow answers one question for the rules about injections: can a client select this text?
//
// [Flow.OriginsOf] follows a text back to the places from which it comes: a part of a request, or a parameter of the function. It follows
// variables, fields, lists, maps, builders, closures, and the results of other functions, also of other packages.
// [Origin.IsFree] then tells whether the code possibly refuses the text on this way. A check counts only if it decides whether a step of
// the way runs.
package textflow

import (
	"fmt"
	"go/types"
	"reflect"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// Analyzer finds the functions that return a text of a request or of a parameter, or fill a parameter from a request:
//
//	func name(r *http.Request) (string, error) { return r.FormValue("name"), nil }
//	func decode(r *http.Request, v any) error  { return json.NewDecoder(r.Body).Decode(v) }
//
// It exports a fact for each of them.
var Analyzer = &analysis.Analyzer{
	Name:       "gotchatextflow",
	Doc:        "finds the functions that return a text of a request or of a parameter",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.TextFlow)},
	ResultType: reflect.TypeFor[*Flow](),
	Run: func(pass *analysis.Pass) (any, error) {
		f := &Flow{pass: pass, known: make(map[*types.Func]*facts.TextFlow), decisions: make(map[*ssa.BasicBlock][]decision), examined: make(map[string]bool)}
		if engine.IsStdlibPkg(pass.Pkg.Path()) || f.isLibrary() && !slices.ContainsFunc(pass.Pkg.Imports(), func(pkg *types.Package) bool { return pkg.Path() == "net/http" }) {
			return f, nil
		}
		funcs := pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs
		for _, fn := range funcs {
			f.examineAround(fn)
		}
		funcs = slices.DeleteFunc(slices.Clone(funcs), func(fn *ssa.Function) bool {
			object, ok := fn.Object().(*types.Func)
			return !ok || object.Pkg() != pass.Pkg || !carriesText(object.Signature())
		})
		engine.Repeat(funcs, f.update)
		for fn, fact := range f.known {
			pass.ExportObjectFact(fn, fact)
		}
		return f, nil
	},
}

// A Flow follows the texts in the functions of a package. It is the result of [Analyzer]. It is not safe for use by more than
// one goroutine; see [Flow.Fork].
type Flow struct {
	pass      *analysis.Pass                  // of Analyzer, because it has the facts
	known     map[*types.Func]*facts.TextFlow // the functions of this package
	decisions map[*ssa.BasicBlock][]decision
	examined  map[string]bool // the results of requestText for the texts that code around a handler examines
}

// requestText returns the name of the function that gives a text of a request, and the name of the text.
func requestText(call *ssa.Call) string {
	return inspect.CalleeName(call) + " " + inspect.ConstantKey(call)
}

// IsExaminedAround reports whether v is a text of a request that the code around a handler examines before the handler runs.
func (f *Flow) IsExaminedAround(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	return ok && f.examined[requestText(call)]
}

// examineAround adds the texts for which a condition in fn, the function around a handler, decides whether the handler runs.
func (f *Flow) examineAround(fn *ssa.Function) {
	var next, texts []*ssa.Call
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if call, ok := instr.(*ssa.Call); ok && callsHandler(call) {
			next = append(next, call)
		} else if ok && GivesText.HasFunc(engine.CalleeOf(&call.Call)) && inspect.ConstantKey(call) != "" {
			texts = append(texts, call)
		}
		return false
	})
	for _, handler := range next {
		// Another call of the same handler, as in if isLarge(text) { next(buffer, r) } else { next(w, r) }, also gives it the text.
		again := make(map[*ssa.BasicBlock]bool)
		for _, other := range next {
			again[other.Block()] = again[other.Block()] || isSameText(other.Call.Value, handler.Call.Value)
		}
		decisions := slices.DeleteFunc(f.allDecisionsOf(handler.Block()), func(d decision) bool {
			other := d.branch.Block().Succs[0]
			if d.holds {
				other = d.branch.Block().Succs[1]
			}
			return !endsWithout(other, again)
		})
		for _, text := range texts {
			c := newCheck(Origin{flow: f, source: text}, handler)
			if slices.ContainsFunc(decisions, func(d decision) bool { return c.limits(d.branch.Cond, d.holds) }) {
				f.examined[requestText(text)] = true
			}
		}
	}
}

// endsWithout reports whether a run from b can come to the end of the function without the blocks for which avoided is true.
func endsWithout(b *ssa.BasicBlock, avoided map[*ssa.BasicBlock]bool) bool {
	seen := map[*ssa.BasicBlock]bool{}
	for work := []*ssa.BasicBlock{b}; len(work) > 0; {
		if b, work = work[0], work[1:]; !avoided[b] && !seen[b] {
			if seen[b] = true; len(b.Succs) == 0 {
				return true
			}
			work = append(work, b.Succs...)
		}
	}
	return false
}

// callsNext matches the methods with which a handler starts the next one.
var callsNext = engine.NewFuncSet(map[string]string{
	"(*github.com/gin-gonic/gin.Context) (*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Next",
})

// callsHandler reports whether call starts a handler: a function value with the type of a handler, the method of an http.Handler, or the
// next handler of a framework.
func callsHandler(call *ssa.Call) bool {
	callee := engine.CalleeOf(&call.Call)
	return (callee == nil || callee.Name() == "ServeHTTP") && inspect.IsHandlerType(call.Call.Signature()) || callsNext.HasFunc(callee)
}

// Fork returns a flow with the same facts for a different goroutine.
func (f *Flow) Fork() *Flow {
	return &Flow{f.pass, f.known, make(map[*ssa.BasicBlock][]decision), f.examined}
}

// of returns the fact for fn, or nil.
func (f *Flow) of(fn *types.Func) *facts.TextFlow {
	if fn == nil || fn.Pkg() == nil {
		return nil
	}
	fn = fn.Origin()
	if fn.Pkg() == f.pass.Pkg {
		return f.known[fn]
	}
	if fact := new(facts.TextFlow); f.pass.ImportObjectFact(fn, fact) {
		return fact
	}
	return nil
}

// isLibrary reports whether the package is not a part of the project. The analysis then has only the facts about texts of a request. A
// function of a library that returns a text of its parameter possibly corrects it, as strings.Replace does, which returns the
// same text if the old and the new part are equal.
func (f *Flow) isLibrary() bool { return f.pass.Module != nil && f.pass.Module.Version != "" }

// carriesText reports whether a function can give a text to its caller: in a result, or in a parameter such as v any.
func carriesText(signature *types.Signature) bool {
	for param := range signature.Params().Variables() {
		if types.IsInterface(param.Type()) && !inspect.IsError(param.Type()) {
			return true
		}
	}
	return slices.ContainsFunc(slices.Collect(signature.Results().Variables()), func(result *types.Var) bool { return len(textsIn(result.Type())) > 0 })
}

// maxFields is the number of fields of a result that the analysis examines.
const maxFields = 40

// textsIn returns the places of texts in a value with the type t. It does not know the places in a field of a field.
func textsIn(t types.Type) (paths []Path) {
	switch {
	case holdsText(t):
		return []Path{""}
	case inspect.IsTextList(t):
		return []Path{elementPath}
	}
	if pointer, ok := t.Underlying().(*types.Pointer); ok {
		t = pointer.Elem()
	}
	if _, ok := t.(*types.TypeParam); ok {
		return []Path{""} // the full value
	}
	object, ok := t.Underlying().(*types.Struct)
	if !ok || object.NumFields() > maxFields {
		return nil
	}
	for i := range object.NumFields() {
		switch field := object.Field(i).Type(); {
		case holdsText(field):
			paths = append(paths, fieldPath(t, i))
		case inspect.IsTextList(field):
			paths = append(paths, fieldPath(t, i)+elementPath)
		}
	}
	return paths
}

// update examines fn, and reports whether it found a new part of the fact for it.
func (f *Flow) update(fn *ssa.Function) (changed bool) {
	object := fn.Object().(*types.Func)
	fact := f.known[object]
	if fact == nil {
		fact = new(facts.TextFlow)
	}
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Return:
			for i, result := range x.Results {
				paths := textsIn(object.Signature().Results().At(i).Type())
				if length, exact := lengthOf(result, make(map[*ssa.Phi]int64)); exact && length < maxFields && slices.Equal(paths, []Path{elementPath}) {
					paths = nil
					for i := range length {
						paths = append(paths, Path(fmt.Sprintf("[%d]/", i)))
					}
				}
				for _, path := range paths {
					changed = f.addResults(fact, x, i, result, path) || changed
				}
			}
		case *ssa.Call:
			for _, param := range f.filledBy(x) {
				if i := paramIndex(param); i >= 0 && !slices.Contains(fact.Fills, i) {
					fact.Fills = append(fact.Fills, i)
					changed = true
				}
			}
		}
		return false
	})
	if changed {
		f.known[object] = fact
	}
	return changed
}

// filledBy returns the parameters of the function of call that call fills from a request.
func (f *Flow) filledBy(call *ssa.Call) (params []*ssa.Parameter) {
	fills := inspect.FillsFromRequest(call)
	fact := f.of(engine.CalleeOf(&call.Call))
	if !fills && (fact == nil || len(fact.Fills) == 0) {
		return nil
	}
	for i, arg := range call.Call.Args {
		if param, ok := inspect.MadeFrom(arg).(*ssa.Parameter); ok && types.IsInterface(param.Type()) &&
			(fills && i > 0 || !fills && slices.ContainsFunc(fact.Fills, func(j int) bool { return inspect.ArgumentOf(call, j) == arg })) {
			params = append(params, param)
		}
	}
	return params
}

// addResults adds the origins of the text at path in result, which ret returns, to fact. It reports whether one of them is new.
func (f *Flow) addResults(fact *facts.TextFlow, ret *ssa.Return, i int, result ssa.Value, path Path) (changed bool) {
	for _, origin := range f.OriginsOf(result, path, ret) {
		from := facts.TextResult{Result: i, Path: string(path), Param: origin.Parameter(), Whole: origin.IsWhole()}
		if param, ok := origin.source.(*ssa.Parameter); ok && param.Parent() != ret.Parent() {
			continue
		}
		if from.Param != NoParameter && f.isLibrary() {
			continue
		}
		if from.Param != NoParameter {
			from.ParamPath = string(origin.path)
		} else if from.At = origin.at; from.At == "" {
			from.At = inspect.ShortPosition(f.pass.Fset.Position(origin.Pos()))
		}
		i := slices.IndexFunc(fact.Results, func(known facts.TextResult) bool {
			known.At = from.At
			return known == from
		})
		// The fact has the first of the places that read the request, so that it does not depend on the order of the search.
		if i >= 0 && fact.Results[i].At <= from.At || !origin.IsFree() {
			continue
		}
		if changed = true; i < 0 {
			fact.Results = append(fact.Results, from)
		} else {
			fact.Results[i].At = from.At
		}
	}
	return changed
}

// paramIndex returns the index of param without the receiver, or facts.Receiver.
func paramIndex(param *ssa.Parameter) int {
	fn := param.Parent()
	return slices.Index(fn.Params, param) - (len(fn.Params) - fn.Signature.Params().Len())
}
