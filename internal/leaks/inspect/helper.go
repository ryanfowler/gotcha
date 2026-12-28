package inspect

import (
	"go/token"
	"go/types"
	"reflect"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// HelperAnalyzer finds the functions of a package that get something for their callers. It
// exports a fact for each of them, so that the leaks module also knows the helpers of other
// packages.
var HelperAnalyzer = &analysis.Analyzer{
	Name:       "gotchahelpers",
	Doc:        "finds the functions that give a resource or an HTTP response to their caller",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.Helper)},
	ResultType: reflect.TypeFor[Helpers](),
	Run: func(pass *analysis.Pass) (any, error) {
		c := NewChecker(pass, Config{})
		for _, fn := range c.Prog.Funcs {
			if h := c.HelperOf(fn); h != nil && fn.Object().(*types.Func).Origin() == fn.Object() {
				pass.ExportObjectFact(fn.Object(), h.fact())
			}
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if call, ok := instr.(*ssa.Call); ok && call.Call.StaticCallee() != nil {
						c.HelperOf(call.Call.StaticCallee())
					}
				}
			}
		}
		return c.Helpers, nil
	},
}

// Helpers holds the result of the search for each function that a package has or calls.
// The value is nil for a function that is not a helper.
type Helpers map[*ssa.Function]*helper

// helper is a function that gets something and gives it to its caller, who must then
// release it:
//
//	func openConfig(dir string) (*os.File, error) {
//		return os.Open(filepath.Join(dir, "config"))
//	}
type helper struct {
	resource *Resource // nil for an HTTP response
	pos      token.Pos // where the function gets it, or token.NoPos for another package
	found    int       // see facts.Helper
	nothing  bool      // see facts.Helper
	// connects tells about the connection of the HTTP response. It is nil if the code shows nothing, and for another package.
	connects *helperConnection
	context  int // see facts.Helper
}

// The values of facts.Helper.Context that are no parameters.
const (
	contextNone    = 0
	contextUnknown = -1
)

func (h *helper) fact() *facts.Helper {
	fact := &facts.Helper{Found: h.found, Nothing: h.nothing, Context: h.context}
	if h.resource != nil {
		fact.Resource = h.resource.Name
	}
	return fact
}

// HelperOf returns what fn is a helper for, or nil. Each return of fn must give nil or
// something that fn got, and fn must not keep it or release it before.
func (c *Checker) HelperOf(fn *ssa.Function) *helper {
	if h, ok := c.Helpers[fn]; ok || c.HelpersFound {
		return h
	}
	c.Helpers[fn] = nil // for a function that calls itself
	var h *helper
	if obj, ok := fn.Object().(*types.Func); !ok {
		// A function literal has no name for the message.
	} else if obj.Pkg() == c.Pass.Pkg {
		h = c.findHelper(fn)
	} else if fact := new(facts.Helper); c.Pass.ImportObjectFact(obj.Origin(), fact) {
		if r, ok := resourceNamed[fact.Resource]; ok {
			h = &helper{resource: r, found: fact.Found, nothing: fact.Nothing, context: fact.Context}
		}
	}
	c.Helpers[fn] = h
	return h
}

// resourceNamed maps the name of each kind of resource to it, and "" to nil for an HTTP
// response.
var resourceNamed = func() map[string]*Resource {
	named := map[string]*Resource{"": nil, OpenReader.Name: OpenReader}
	for r := range Acquirers.Values() {
		named[r.Name] = r
	}
	return named
}()

func (c *Checker) findHelper(fn *ssa.Function) *helper {
	if len(fn.Blocks) == 0 {
		return nil
	}
	results := fn.Signature.Results()
	if results.Len() < 2 || !IsError(results.At(results.Len()-1).Type()) {
		return nil
	}
	sources, ok := returnedCalls(fn)
	if !ok {
		return nil
	}
	var found *helper
	for _, call := range sources {
		h := c.passedOn(fn, call)
		if h == nil || found != nil && found.resource != h.resource {
			return nil
		}
		if found == nil {
			found = h
			continue
		}
		found.connects = found.connects.or(h.connects)
		found.nothing = found.nothing || h.nothing
		if found.context != h.context {
			found.context = contextUnknown
			if found.connects != nil && !slices.Contains(found.connects.doubts, doubtContext) {
				found.connects.doubts = append(slices.Clip(found.connects.doubts), doubtContext)
			}
		}
	}
	if found == nil {
		return nil
	}
	if r := found.resource; r != nil && (r == statement || !slices.ContainsFunc(r.Releases, func(name string) bool {
		m, _, _ := types.LookupFieldOrMethod(results.At(0).Type(), false, nil, name)
		_, ok := m.(*types.Func)
		return ok
	})) {
		return nil // the close of the database closes the statement, or the caller cannot release the value
	}
	found.found = foundResult(fn)
	found.nothing = found.found == 0 && (found.nothing || returnsNothing(fn))
	return found
}

// foundResult returns the index of a bool result that is false at each return of nil
// without an error, or 0:
//
//	func (c *cache) open(key string) (f *os.File, ok bool, err error)
func foundResult(fn *ssa.Function) int {
	results := fn.Signature.Results()
	for i := 1; i < results.Len()-1; i++ {
		if IsBasic(results.At(i).Type(), types.IsBoolean) && !slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
			ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			if !ok || b == fn.Recover {
				return false
			}
			holds, known := BoolConstVal(engine.ReturnedValue(ret, i))
			return !known || holds == engine.IsNilConst(engine.ReturnedValue(ret, 0))
		}) {
			return i
		}
	}
	return 0
}

// returnsNothing reports whether a return of fn surely gives no error, and gives nil as its first result or as a choice of it.
func returnsNothing(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover || !engine.IsNilConst(engine.ReturnedValue(ret, len(ret.Results)-1)) {
			return false
		}
		first := engine.ReturnedValue(ret, 0)
		choice, ok := first.(*ssa.Phi)
		return engine.IsNilConst(first) || ok && slices.ContainsFunc(choice.Edges, engine.IsNilConst)
	})
}

// CanGetNothing reports whether a, in the function fn, possibly gives nil without an error in each run that has the leak:
//
//	f, err := c.OpenLog() // gives nil, nil if c.LogPath is empty
//	...
//	if c.LogPath != "" {
//		defer f.Close()
//	}
//
// The code shows no such relation if it has no condition apart from tests of errors, and gives no constant to the call. A test of the value for
// nil shows that some run gets one.
func (c *Checker) CanGetNothing(fn *ssa.Function, a *Acquisition) bool {
	callee := a.Call.Call.StaticCallee()
	if callee == nil || a.Value != nil && len(NilCheckEdges(a.Value, true)) > 0 {
		return false
	}
	if h := c.HelperOf(callee); h == nil || !h.nothing {
		return false
	}
	isConst := func(arg ssa.Value) bool { _, ok := arg.(*ssa.Const); return ok }
	return slices.ContainsFunc(a.Call.Call.Args, isConst) || engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		branch, ok := instr.(*ssa.If)
		if !ok {
			return false
		}
		compare, ok := branch.Cond.(*ssa.BinOp)
		return !ok || !IsError(compare.X.Type())
	})
}

// NotFoundEdges returns the edges after which the helper that call calls gave nothing.
func (c *Checker) NotFoundEdges(call *ssa.Call) []Edge {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return nil
	}
	h := c.HelperOf(callee)
	if h == nil || h.found == 0 {
		return nil
	}
	var edges []Edge
	for _, ref := range *call.Referrers() {
		if ext, ok := ref.(*ssa.Extract); ok && ext.Index == h.found {
			for _, v := range LoadsOf(ext) {
				edges = append(edges, BoolEdges(v, false)...)
			}
		}
	}
	return edges
}

// returnedCalls returns the calls whose first result is the first result of fn. It
// returns false if fn can return another value that is not nil.
func returnedCalls(fn *ssa.Function) (calls []*ssa.Call, ok bool) {
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value) bool
	visit = func(v ssa.Value) bool {
		if seen[v] {
			return true
		}
		seen[v] = true
		switch x := v.(type) {
		case *ssa.Const:
			return x.IsNil()
		case *ssa.MakeInterface:
			return visit(x.X)
		case *ssa.ChangeInterface:
			return visit(x.X)
		case *ssa.Phi:
			for _, e := range x.Edges {
				if !visit(e) {
					return false
				}
			}
			return true
		case *ssa.Extract:
			call, ok := x.Tuple.(*ssa.Call)
			if !ok || x.Index != 0 {
				return false
			}
			calls = append(calls, call)
			return true
		}
		return false
	}
	for _, b := range fn.Blocks {
		if b == fn.Recover {
			continue
		}
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && !visit(engine.ReturnedValue(ret, 0)) {
			return nil, false
		}
	}
	return calls, true
}

// passedOn returns what fn gets with call and only gives to its caller. It returns nil if fn keeps the value, or releases it on a path to a
// return of the value.
func (c *Checker) passedOn(fn *ssa.Function, call *ssa.Call) *helper {
	a := Acquired(call)
	if a.Value == nil {
		return nil
	}
	h := &helper{pos: call.Pos()}
	if callee := call.Call.StaticCallee(); callee != nil {
		inner := c.HelperOf(callee)
		h.nothing = inner != nil && inner.nothing
	}
	if c.GivesResponse(call) {
		InspectHTTPResp(fn, a.Value, &a)
		h.connects = c.connectionIn(&a)
	} else {
		if h.resource = c.ResourceFrom(&call.Call); h.resource == nil {
			return nil
		}
		c.InspectResource(fn, &a, h.resource)
		c.InspectContext(&a, h.resource)
	}
	if a.given != nil {
		h.context = slices.Index(fn.Params, a.given) + 1
	} else if len(a.Assumes) > 0 || a.givenMore {
		h.context = contextUnknown
	}
	if a.Ended || a.HasUnknowns() || !a.HasTransfers() || slices.ContainsFunc(a.Releases, func(release ownedAction) bool {
		if _, ok := release.Instr.(*ssa.Defer); ok {
			return true
		}
		return slices.ContainsFunc(a.Transfers, func(ret ownedAction) bool {
			return engine.Reaches(release.Instr, ret.Instr, Never, nil)
		})
	}) {
		return nil
	}
	return h
}

// Acquired returns the acquisition that call makes, with its value and its error.
func Acquired(call *ssa.Call) Acquisition {
	a := Acquisition{Call: call}
	if _, several := call.Type().(*types.Tuple); !several {
		a.Value = call
		a.Unused = len(*call.Referrers()) == 0
		return a
	}
	a.Unused = true
	for _, ref := range *call.Referrers() {
		ext, ok := ref.(*ssa.Extract)
		switch {
		case !ok:
		case ext.Index == 0:
			a.Value = ext
			a.Unused = len(*ext.Referrers()) == 0
		case ext.Index == call.Type().(*types.Tuple).Len()-1:
			a.Err = ext
		}
	}
	return a
}

// HelperPos returns the position where the helper that call calls gets its value, or
// token.NoPos if call does not call one, or if it is in a different package.
func (c *Checker) HelperPos(call *ssa.Call) token.Pos {
	if fn := call.Call.StaticCallee(); fn != nil {
		if h := c.HelperOf(fn); h != nil {
			return h.pos
		}
	}
	return token.NoPos
}

func IsError(t types.Type) bool {
	return types.Identical(t, types.Universe.Lookup("error").Type())
}
