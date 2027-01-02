package outcome

import (
	"compress/flate"
	"go/constant"
	"go/token"
	"go/types"
	"net/http"
	"net/url"
	"path"
	"reflect"
	"slices"
	"strings"
	"time"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// This file finds the calls whose error is always nil: the code of the function, or its arguments, exclude each error.
//
//	n, err := buf.WriteString("a")
//	data, err := json.Marshal(map[string]int{"a": 1})
//	srv, err := server.New(handler, server.WithName("a")) // fails only if an option fails, and WithName gives one that never fails
//	u, err := url.Parse("https://example.com") // gotcha calls url.Parse with this text
//	reply, err := convert(&message) // fails only for nil
//
// The answer "no" of CanFail and CouldFail is different: it means that the search does not find a failure.

// MayFail tells if the call can give an error. The answer is Possible if a run gets to the call and the call then fails, Impossible if its
// error is always nil or if it has none, and Unclear in all other cases.
func (r *Results) MayFail(call *ssa.Call) Possibility {
	switch {
	case !givesError(call.Call.Signature()) || r.NeverFails(&call.Call):
		return Impossible
	case r.CouldFail(call):
		return Possible
	}
	return Unclear
}

// NeverFails reports whether the error of the call is always nil. It is faster than MayFail.
func (r *Results) NeverFails(call *ssa.CallCommon) bool { return r.never.callNeverFails(call, nil) }

// ImpossibleEdges returns the steps that fn never takes, because they need the error of a call that never fails:
//
//	if _, err := rand.Read(key); err != nil {
//		return err // crypto/rand stops the program instead
//	}
func (r *Results) ImpossibleEdges(fn *ssa.Function) [][2]*ssa.BasicBlock {
	return r.never.impossibleEdges(fn, nil)
}

// NeedsImpossibleError reports whether instr runs only after the error of a call that never fails.
func (r *Results) NeedsImpossibleError(instr ssa.Instruction) bool {
	needs := false
	engine.VisitConditions(instr, func(branch *ssa.If, holds bool) bool {
		test, isFirst, ok := nilTest(branch)
		needs = ok && holds != isFirst && r.never.isErrorOfSuccess(valueAt(test.err), nil)
		return !needs
	})
	return needs
}

// neverFailing has the answers for each function that a package has or calls. They do not change after examine.
type neverFailing struct {
	pass  *analysis.Pass
	never map[*ssa.Function]*facts.NeverFails // nil for a function that possibly gives an error
	gives map[*ssa.Function]bool              // the result of the function is a function that never gives an error
}

func (f *neverFailing) examine(pass *analysis.Pass, funcs []*ssa.Function) {
	f.pass, f.never, f.gives = pass, make(map[*ssa.Function]*facts.NeverFails), make(map[*ssa.Function]bool)
	for _, fn := range funcs {
		never, gives := f.neverFails(fn), f.givesNeverFailing(fn)
		if obj, ok := fn.Object().(*types.Func); ok && fn.Synthetic == "" && obj.Origin() == obj && obj.Pkg() == pass.Pkg {
			if never != nil {
				pass.ExportObjectFact(obj, never)
			}
			if gives {
				pass.ExportObjectFact(obj, new(facts.GivesNeverFailing))
			}
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			if call, ok := instr.(ssa.CallInstruction); ok {
				f.callNeverFails(call.Common(), nil) // the rules run at the same time, and only read the answers
			}
			return false
		})
	}
}

// neverFails returns the fact that the last result of fn is an error that is always nil, or nil. A function that never returns has no such
// result.
func (f *neverFailing) neverFails(fn *ssa.Function) *facts.NeverFails {
	if never, ok := f.never[fn]; ok {
		return never
	}
	f.never[fn] = nil // for a function that calls itself
	if results := fn.Signature.Results(); results.Len() == 0 || !isError(results.At(results.Len()-1).Type()) {
		return nil
	}
	known := new(facts.NeverFails)
	if never, isForeign := f.imported(fn, known); isForeign {
		if never {
			f.never[fn] = known
		}
		return f.never[fn]
	}
	if len(fn.Blocks) == 0 {
		return nil
	}
	given := &givenFunctions{fn: fn}
	gives := f.givesNil(fn, given)
	if !gives && given.asksObject {
		given = &givenFunctions{fn: fn, assumesObjects: true}
		gives = f.givesNil(fn, given)
	}
	if gives {
		known.Unless, known.Objects = given.params, given.objects
		f.never[fn] = known
	}
	return f.never[fn]
}

// nilParameter returns the parameter that branch compares with nil, and the index of the step that the function takes if it is nil.
func nilParameter(branch *ssa.If) (param *ssa.Parameter, ifNil int) {
	cond, holds := engine.PeelNot(branch.Cond, true)
	test, ok := cond.(*ssa.BinOp)
	if !ok || test.Op != token.EQL && test.Op != token.NEQ || !engine.IsNilConst(test.Y) {
		return nil, 0
	}
	param, _ = test.X.(*ssa.Parameter)
	if holds != (test.Op == token.EQL) {
		ifNil = 1
	}
	return param, ifNil
}

// givesNil reports whether each return of fn gives a nil error. given gets the conditions for this.
func (f *neverFailing) givesNil(fn *ssa.Function, given *givenFunctions) bool {
	// A recovered panic continues at the block Recover, which no other block leads to.
	work := []*ssa.BasicBlock{fn.Blocks[0]}
	if fn.Recover != nil {
		work = append(work, fn.Recover)
	}
	impossible := f.impossibleEdges(fn, given)
	seen := make(map[*ssa.BasicBlock]bool)
	returns := false
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[b] {
			continue
		}
		seen[b] = true
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok {
			if last := len(ret.Results) - 1; !keepsResult(ret, last) || !f.isNil(engine.ReturnedValue(ret, last), given) {
				return false
			}
			returns = returns || b != fn.Recover
		}
		for _, succ := range b.Succs {
			if !engine.Excluded(succ) && !slices.Contains(impossible, [2]*ssa.BasicBlock{b, succ}) {
				work = append(work, succ)
			}
		}
	}
	return returns
}

// keepsResult reports whether no deferred call can change the result i of ret, also one that gets its address.
func keepsResult(ret *ssa.Return, i int) bool {
	load, ok := ret.Results[i].(*ssa.UnOp)
	if !ok {
		return true
	}
	variable, ok := load.X.(*ssa.Alloc)
	return ok && ownVariable(variable)
}

// ownVariable reports whether only the function that declares the variable changes it.
func ownVariable(variable *ssa.Alloc) bool {
	return !slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.Store:
			return x.Addr != variable
		case *ssa.MakeClosure:
			return !engine.OnlyReads(x, variable)
		}
		return !engine.OnlyLoads(ref)
	})
}

// isNil reports whether the error err is always nil: it is the constant nil, the error of a function that never fails,
// or a variable that gets no other value. For given, see callNeverFails.
func (f *neverFailing) isNil(err ssa.Value, given *givenFunctions) bool {
	if engine.IsNilConst(err) {
		return true
	}
	if load, ok := err.(*ssa.UnOp); ok {
		variable, ok := load.X.(*ssa.Alloc)
		return ok && ownVariable(variable) && !slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			return ok && !engine.IsNilConst(store.Val) && !f.isErrorOfSuccess(store.Val, given)
		})
	}
	return f.isErrorOfSuccess(err, given)
}

// isErrorOfSuccess reports whether v is the error of a call that never fails.
func (f *neverFailing) isErrorOfSuccess(v ssa.Value, given *givenFunctions) bool {
	call, ok := v.(*ssa.Call)
	if x, isExtract := v.(*ssa.Extract); isExtract && x.Index == x.Tuple.Type().(*types.Tuple).Len()-1 {
		call, ok = x.Tuple.(*ssa.Call)
	}
	return ok && f.callNeverFails(&call.Call, given)
}

// impossibleEdges is Results.ImpossibleEdges. For given, see callNeverFails.
func (f *neverFailing) impossibleEdges(fn *ssa.Function, given *givenFunctions) (edges [][2]*ssa.BasicBlock) {
	for _, b := range fn.Blocks {
		if len(b.Instrs) == 0 {
			continue
		}
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		if failed := f.failedStep(branch, given); failed >= 0 {
			edges = append(edges, [2]*ssa.BasicBlock{b, b.Succs[failed]})
		}
		if param, ifNil := nilParameter(branch); param != nil && given.isObject(param) {
			edges = append(edges, [2]*ssa.BasicBlock{b, b.Succs[ifNil]})
		}
	}
	return edges
}

// failedStep returns the index of the step after branch that needs the error of a call that never fails, or -1.
func (f *neverFailing) failedStep(branch *ssa.If, given *givenFunctions) int {
	test, isFirst, ok := nilTest(branch)
	switch {
	case !ok || !f.isErrorOfSuccess(valueAt(test.err), given):
		return -1
	case isFirst:
		return 1
	}
	return 0
}

// valueAt returns the value that a load of a local variable surely gives, or v.
func valueAt(v ssa.Value) ssa.Value {
	if last := engine.LastValue(v); last != v {
		return last
	}
	load, ok := v.(*ssa.UnOp)
	if !ok {
		return v
	}
	variable, ok := load.X.(*ssa.Alloc)
	if !ok || !ownVariable(variable) {
		return v
	}
	var stores []*ssa.Store
	for _, ref := range *variable.Referrers() {
		if store, ok := ref.(*ssa.Store); ok {
			stores = append(stores, store)
		}
	}
	for _, store := range stores {
		if engine.Dominates(store, load) && !slices.ContainsFunc(stores, func(other *ssa.Store) bool {
			return other != store && engine.MayPrecede(store, other, nil) && engine.MayPrecede(other, load, store)
		}) {
			return store.Val
		}
	}
	return v
}

// imported reads the fact about a function of a different package. isForeign is false for a function of this package.
func (f *neverFailing) imported(fn *ssa.Function, fact analysis.Fact) (known, isForeign bool) {
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj.Pkg() == f.pass.Pkg {
		return false, false
	}
	return obj.Pkg() != nil && f.pass.ImportObjectFact(obj.Origin(), fact), true
}

// callNeverFails reports whether the error of the call is always nil. If given is not nil, the call is in the function given.fn. The answer
// is then for the case that the functions that given.fn gets never fail, and given.params gets their parameters.
func (f *neverFailing) callNeverFails(call *ssa.CallCommon, given *givenFunctions) bool {
	callee := call.StaticCallee()
	if callee == nil {
		return !call.IsInvoke() && givesError(call.Signature()) && given.has(call.Value)
	}
	if engine.SSAFuncIs(callee, "encoding/json.Marshal", "encoding/json.MarshalIndent") {
		value, ok := call.Args[0].(*ssa.MakeInterface)
		return ok && alwaysEncodes(value.X.Type(), nil)
	}
	if isLevel, ok := compressionLevel(call); ok {
		return isLevel
	}
	if acceptsConstants(call) || splitsTCPAddress(call) {
		return true
	}
	never := f.neverFails(callee)
	return never != nil && !slices.ContainsFunc(never.Unless, func(i int) bool { return i >= len(call.Args) || !f.isNeverFailing(call.Args[i], given) }) &&
		!slices.ContainsFunc(never.Objects, func(i int) bool {
			return i >= len(call.Args) || !isAddress(call.Args[i]) && !given.isObject(call.Args[i])
		})
}

// isAddress reports whether v is the address of a variable or of a new object, also in an interface. It is then not nil.
func isAddress(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Alloc, *ssa.Global, *ssa.FieldAddr, *ssa.IndexAddr:
		return true
	case *ssa.MakeInterface:
		return isAddress(x.X)
	}
	return false
}

// compressionLevel reports whether the constant that the call gives as compression level is one. The level alone decides if the call fails. ok is
// false for a different call, and for a level that is not a constant.
func compressionLevel(call *ssa.CallCommon) (isLevel, ok bool) {
	if !engine.SSAFuncIs(call.StaticCallee(), "compress/flate.NewWriter", "compress/gzip.NewWriterLevel", "compress/zlib.NewWriterLevel") {
		return false, false
	}
	level, ok := call.Args[1].(*ssa.Const)
	return ok && level.Int64() >= flate.HuffmanOnly && level.Int64() <= flate.BestCompression, ok
}

// funcName is the name of a function that is not a method.
type funcName struct{ pkg, name string }

// readsTexts has the functions of the standard library whose error depends only on their texts. Each one calls the function with
// these texts. It must not use the network or a file.
var readsTexts = map[funcName]func(texts []string) error{
	{"net/url", "Parse"}:                  func(texts []string) error { _, err := url.Parse(texts[0]); return err },
	{"net/url", "ParseRequestURI"}:        func(texts []string) error { _, err := url.ParseRequestURI(texts[0]); return err },
	{"net/http", "NewRequest"}:            func(texts []string) error { _, err := http.NewRequest(texts[0], texts[1], nil); return err },
	{"net/http", "NewRequestWithContext"}: func(texts []string) error { _, err := http.NewRequest(texts[0], texts[1], nil); return err },
	{"time", "ParseDuration"}:             func(texts []string) error { _, err := time.ParseDuration(texts[0]); return err },
}

// patterns has the functions of the standard library whose only error is path.ErrBadPattern, with the index of the pattern. Their documentation
// tells that they ignore the errors of the file system.
var patterns = map[funcName]int{{"io/fs", "Glob"}: 1, {"path", "Match"}: 0, {"path/filepath", "Glob"}: 0, {"path/filepath", "Match"}: 0}

// acceptsConstants reports whether all texts that the call gives to a function of readsTexts are constants, and the function gives
// no error for them. For a function of patterns, only the pattern counts.
func acceptsConstants(call *ssa.CallCommon) bool {
	callee := call.StaticCallee()
	if callee.Pkg == nil || callee.Signature.Recv() != nil {
		return false
	}
	name := funcName{callee.Pkg.Pkg.Path(), callee.Name()}
	if i, ok := patterns[name]; ok {
		pattern, ok := constantString(valueAt(call.Args[i]))
		_, err := path.Match(pattern, "") // it examines the complete pattern
		return ok && err == nil
	}
	read := readsTexts[name]
	if read == nil {
		return false
	}
	var texts []string
	for _, arg := range call.Args {
		if basic, ok := arg.Type().Underlying().(*types.Basic); !ok || basic.Info()&types.IsString == 0 {
			if engine.TypeIs(arg.Type(), "context.Context") && possiblyNilHere(arg) {
				return false
			}
			continue // the body or the context of a request
		}
		text, ok := valueAt(arg).(*ssa.Const)
		if !ok {
			return false
		}
		texts = append(texts, constant.StringVal(text.Value))
	}
	return read(texts) == nil
}

// possiblyNilHere reports whether the function of the context ctx shows a way on which it is nil: http.NewRequestWithContext then fails.
// A context from a parameter, a field, or a call is not nil, because the documentation of the package context forbids this.
func possiblyNilHere(ctx ssa.Value) bool {
	values := []ssa.Value{ctx}
	for i := 0; i < len(values); i++ { // values grows
		if engine.IsNilConst(values[i]) {
			return true
		}
		if phi, ok := values[i].(*ssa.Phi); ok {
			for _, edge := range phi.Edges {
				if !slices.Contains(values, edge) {
					values = append(values, edge)
				}
			}
		}
	}
	return false
}

// splitsTCPAddress reports whether the call splits the text of the address of a TCP listener, which always has a host and a port:
//
//	host, port, err := net.SplitHostPort(listener.Addr().String())
func splitsTCPAddress(call *ssa.CallCommon) bool {
	if !engine.SSAFuncIs(call.StaticCallee(), "net.SplitHostPort", "github.com/go-openapi/swag.SplitHostPort",
		"github.com/go-openapi/swag/netutils.SplitHostPort") {
		return false
	}
	text, ok := valueAt(call.Args[0]).(*ssa.Call)
	return ok && text.Call.IsInvoke() && text.Call.Method.Name() == "String" && isTCPAddress(text.Call.Value)
}

// isTCPAddress reports whether v is the address of a listener that net.Listen made for a constant TCP network. It is then a *net.TCPAddr.
func isTCPAddress(v ssa.Value) bool {
	addr, ok := valueAt(v).(*ssa.Call)
	if !ok || !addr.Call.IsInvoke() || addr.Call.Method.FullName() != "(net.Listener).Addr" {
		return false
	}
	listener, ok := valueAt(addr.Call.Value).(*ssa.Extract)
	if !ok {
		return false
	}
	listen, ok := listener.Tuple.(*ssa.Call)
	if !ok || !engine.SSAFuncIs(listen.Call.StaticCallee(), "net.Listen") {
		return false
	}
	network, ok := constantString(valueAt(listen.Call.Args[0]))
	return ok && strings.HasPrefix(network, "tcp")
}

// isNeverFailing reports whether v is a function that never gives an error, or a slice of such functions.
func (f *neverFailing) isNeverFailing(v ssa.Value, given *givenFunctions) bool {
	switch x := v.(type) {
	case *ssa.ChangeType:
		return f.isNeverFailing(x.X, given)
	case *ssa.Const:
		return true // an empty slice; a call of a nil function panics
	case *ssa.Function:
		never := f.neverFails(x)
		return never != nil && len(never.Unless)+len(never.Objects) == 0
	case *ssa.MakeClosure:
		return f.isNeverFailing(x.Fn, given)
	case *ssa.Call:
		return x.Call.StaticCallee() != nil && f.givesNeverFailing(x.Call.StaticCallee())
	case *ssa.Slice:
		array, ok := x.X.(*ssa.Alloc)
		return ok && array.Comment == "varargs" && !slices.ContainsFunc(elementsOf(array), func(v ssa.Value) bool { return !f.isNeverFailing(v, given) })
	case *ssa.Parameter:
		return given.has(x)
	}
	return false
}

// givesNeverFailing reports whether the only result of fn is a function that never gives an error.
func (f *neverFailing) givesNeverFailing(fn *ssa.Function) bool {
	if gives, ok := f.gives[fn]; ok {
		return gives
	}
	f.gives[fn] = false // for a function that calls itself
	if fn.Signature.Results().Len() != 1 {
		return false
	}
	if sig, ok := fn.Signature.Results().At(0).Type().Underlying().(*types.Signature); !ok || !givesError(sig) {
		return false
	}
	if known, isForeign := f.imported(fn, new(facts.GivesNeverFailing)); isForeign {
		f.gives[fn] = known
		return known
	}
	returns := false
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover {
			continue
		}
		if !keepsResult(ret, 0) || !f.isNeverFailing(engine.ReturnedValue(ret, 0), nil) {
			return false
		}
		returns = true
	}
	f.gives[fn] = returns
	return returns
}

// givenFunctions has the parameters of fn with functions whose errors fn examines, and those that must not be nil.
type givenFunctions struct {
	fn     *ssa.Function
	params []int
	// assumesObjects permits the condition that a parameter is not nil. objects has the parameters with this condition. asksObject tells
	// that such a condition is of use.
	assumesObjects, asksObject bool
	objects                    []int
}

// isObject reports whether g permits the condition that v, a parameter, is not nil. It adds the parameter to g.
func (g *givenFunctions) isObject(v ssa.Value) bool {
	if g == nil {
		return false
	}
	i := slices.IndexFunc(g.fn.Params, func(p *ssa.Parameter) bool { return p == v })
	g.asksObject = g.asksObject || i >= 0
	if !g.assumesObjects {
		return false
	}
	if i >= 0 && !slices.Contains(g.objects, i) {
		g.objects = append(g.objects, i)
	}
	return i >= 0
}

// has reports whether v is a function that fn gets in a parameter, or in a slice that fn only reads. It adds the parameter to g.
func (g *givenFunctions) has(v ssa.Value) bool {
	if g == nil {
		return false
	}
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		element, ok := load.X.(*ssa.IndexAddr)
		if !ok {
			return false
		}
		if _, isSlice := element.X.Type().Underlying().(*types.Slice); !isSlice {
			return false
		}
		v = element.X
	}
	param, ok := v.(*ssa.Parameter)
	i := slices.IndexFunc(g.fn.Params, func(p *ssa.Parameter) bool { return p == param })
	if !ok || i < 0 {
		return false
	}
	if _, isSlice := param.Type().Underlying().(*types.Slice); isSlice && !g.onlyReads(param) {
		return false
	}
	if !slices.Contains(g.params, i) {
		g.params = append(g.params, i)
	}
	return true
}

// onlyReads reports whether fn does not change the elements of the slice.
func (g *givenFunctions) onlyReads(slice *ssa.Parameter) bool {
	return !slices.ContainsFunc(*slice.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef:
			return false
		case *ssa.IndexAddr:
			return slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool { return !engine.OnlyLoads(ref) })
		case *ssa.Call:
			builtin, ok := x.Call.Value.(*ssa.Builtin)
			return !ok || builtin.Name() != "len"
		}
		return true
	})
}

// alwaysEncodes reports whether encoding/json can encode each value of the type t. It cannot encode each number with a fraction (NaN), each
// value with its own method, such as a time.Time after the year 9999, or a value that contains itself. in has the types around t.
func alwaysEncodes(t types.Type, in []types.Type) bool {
	if slices.ContainsFunc(in, func(outer types.Type) bool { return types.Identical(outer, t) }) {
		return false
	}
	in = append(slices.Clip(in), t)
	for _, method := range []string{"MarshalJSON", "MarshalText"} {
		if found, _, _ := types.LookupFieldOrMethod(t, true, nil, method); found != nil {
			return false
		}
	}
	if engine.TypeIs(t, "encoding/json.Number") {
		return false // the text of a number can be wrong
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Info()&(types.IsBoolean|types.IsInteger|types.IsString) != 0
	case *types.Pointer:
		return alwaysEncodes(u.Elem(), in)
	case *types.Slice:
		return alwaysEncodes(u.Elem(), in)
	case *types.Array:
		return alwaysEncodes(u.Elem(), in)
	case *types.Map:
		key, ok := u.Key().Underlying().(*types.Basic)
		return ok && key.Info()&(types.IsInteger|types.IsString) != 0 && alwaysEncodes(u.Key(), in) && alwaysEncodes(u.Elem(), in)
	case *types.Struct:
		for i := range u.NumFields() {
			field := u.Field(i)
			if name := reflect.StructTag(u.Tag(i)).Get("json"); name == "-" || !field.Exported() && !field.Embedded() {
				continue // not in the text
			}
			if !alwaysEncodes(field.Type(), in) {
				return false
			}
		}
		return true
	}
	return false
}
