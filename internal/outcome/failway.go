package outcome

import (
	"go/token"
	"go/types"
	"io"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// This file looks for the runs in which a function fails, under conditions about its parameters.

// view is a function with what is known about its arguments.
type view struct {
	f *failures
	// fn is the function. It is nil if nobody knows the arguments of the function, see ask: a parameter is then an unknown value, and asks has
	// no answer for it.
	fn *ssa.Function
	// allows reports whether the arguments fulfil a condition about the parameters of the function.
	allows func(need facts.FailureNeed) bool
	depth  int
	// outer reports whether no other view started this one. active has the calls that the view examines as new questions; see gives.
	outer  bool
	active []*ssa.CallCommon
	call   *ssa.CallCommon // the call that examineCall examines
	// known has the earlier answers of canFail. An answer also depends on the depth.
	known map[callAt]bool
	// knows tells whether an argument fulfils a condition, if the way to the call shows it, or is nil. See success.go.
	knows   func(v ssa.Value, need facts.FailureNeed) answer
	refused map[*ssa.CallCommon]bool // the calls that cannot succeed; see refused.go
	exact   bool                     // the search for a success knows the conditions on the way; see success.go
	// fields has the values of fields for which valueSucceeds looks at this time.
	fields []ssa.Value
	// called has the answers of an exact canSucceed for the current question and the current fields. It is nil between two questions.
	called map[callAt]bool
	// wider has the answers of a view that allows more, or is nil. A call that cannot fail there cannot fail here.
	wider map[callAt]bool
	// differences has the earlier answers of functionDiffers, also those of the views that this one starts.
	differences map[*ssa.Function][]difference
	// sources has the calls through which the search came to the function, if it knows the sources of the values, or is nil; see possible.go.
	sources *sources
	at      *ssa.Call          // the call that callFails examines, or nil
	failing map[*ssa.Call]bool // the earlier answers of callFails, for a view with sources
	// passed has the results of the branches before the call that have a relation to it. It is only for a view with sources.
	passed map[*ssa.If]bool
}

type callAt struct {
	call  *ssa.CallCommon
	depth int
}

// place is a value, or a field of an object that a function gets.
type place struct {
	base  ssa.Value
	field string
}

// ask returns the view of a function whose arguments nobody knows. An unknown reader or writer can fail,
// but a function or an error that the function gets possibly never does.
func (f *failures) ask() *view {
	v := &view{f: f, outer: true, exact: f.isComplete()}
	v.allows = func(need facts.FailureNeed) bool {
		return need.Kind != facts.NeedsEqual && need.Kind != facts.NeedsData
	}
	return v
}

// asks reports whether the argument for the parameter p fulfils the condition. The view must have a function. p can also be a parameter of the
// function around a function literal: the condition then has the index -1 for the first parameter, -2 for the second one, and so on.
func (w *view) asks(need facts.FailureNeed, p *ssa.Parameter) bool {
	need.Param = slices.Index(p.Parent().Params, p)
	if p.Parent() != w.fn {
		if p.Parent() != w.fn.Parent() {
			return false
		}
		need.Param = -1 - need.Param
	}
	return w.allows(need)
}

// argument returns the value for the parameter with the index of a condition of fn, or nil if args does not have it.
func argument(index int, fn *ssa.Function, args []ssa.Value) ssa.Value {
	if index < 0 {
		if fn.Parent() == nil {
			return nil
		}
		return fn.Parent().Params[-1-index]
	}
	if index >= len(args) {
		return nil
	}
	return args[index]
}

// canFail reports whether the call can give an error.
func (w *view) canFail(call *ssa.CallCommon) bool {
	if !givesError(call.Signature()) || w.depth >= maxObjectDepth {
		return false
	}
	at := callAt{call, w.depth}
	if can, ok := w.wider[at]; ok && !can {
		return false
	}
	can, ok := w.known[at]
	if !ok {
		w.depth++
		can = w.examineCall(call)
		w.depth--
		if w.known == nil {
			w.known = make(map[callAt]bool)
		}
		w.known[at] = can
	}
	return can
}

// gives reports whether call, a call of the standard library that gives an object, can give an error. The object then works with something
// outside of the program. The function around the call examines the error, thus this is a new question with its own depth:
//
//	resp, err := client.Get(url)
//	data, err := io.ReadAll(resp.Body)
func (w *view) gives(call *ssa.CallCommon) bool {
	if !w.outer || slices.Contains(w.active, call) {
		return w.canFail(call)
	}
	depth, active := w.depth, w.active
	defer func() { w.depth, w.active = depth, active }()
	w.depth, w.active = 0, append(slices.Clip(active), call)
	return w.canFail(call)
}

// examineCall is canFail for a call that the view does not know.
func (w *view) examineCall(call *ssa.CallCommon) bool {
	defer func(outer *ssa.CallCommon) { w.call = outer }(w.call)
	w.call = call
	if call.IsInvoke() {
		return w.methodCanFail(call)
	}
	if callee := call.StaticCallee(); callee != nil {
		return !scansRow(call) && !movesInFile(call) && !writesLittle(call) && w.anyWay(callee, call.Args...)
	}
	if _, ok := call.Value.(*ssa.Builtin); ok {
		return false
	}
	return w.fails(call.Value, "", "")
}

// scansRow reports whether call converts the values of a row for variables. A failure of the connection does not make it fail: Next already
// has the values. It fails only for a value that does not fit, such as NULL for a string, and the code does not show the columns of the database.
func scansRow(call *ssa.CallCommon) bool {
	return engine.SSAFuncIs(call.StaticCallee(), "(*database/sql.Rows).Scan")
}

// movesInFile reports whether call counts the new position in a file from the start or from the current position. This fails only for a file
// without a position, such as a pipe, or for a negative position, and the code does not show such a file. For io.SeekEnd, the file system must
// tell the size, and a file system of a network can fail.
func movesInFile(call *ssa.CallCommon) bool {
	if !engine.SSAFuncIs(call.StaticCallee(), "(*os.File).Seek") {
		return false
	}
	whence, ok := call.Args[2].(*ssa.Const)
	return ok && whence.Int64() != io.SeekEnd
}

// writesLittle reports whether call gives only constant texts, or one value of a fixed size, to a bufio.Writer. This fails only if the buffer is
// already full, and the code does not show this. A failure of the target surely gives an error to the later call of Flush.
func writesLittle(call *ssa.CallCommon) bool {
	callee := call.StaticCallee()
	if len(call.Args) < 2 || !engine.TypeIs(unboxed(call.Args[0]).Type(), "*bufio.Writer") {
		return false
	}
	isLittle := func(v ssa.Value) bool {
		if data, ok := v.(*ssa.Convert); ok {
			v = data.X
		}
		_, isConst := unboxed(v).(*ssa.Const)
		return isConst
	}
	switch {
	case engine.SSAFuncIs(callee, "(*bufio.Writer).WriteByte", "(*bufio.Writer).WriteRune"):
		return true
	case engine.SSAFuncIs(callee, "encoding/binary.Write"):
		_, isSlice := unboxed(call.Args[len(call.Args)-1]).Type().Underlying().(*types.Slice)
		return !isSlice
	case engine.SSAFuncIs(callee, "(*bufio.Writer).Write", "(*bufio.Writer).WriteString", "io.WriteString"):
		return isLittle(call.Args[1])
	case engine.SSAFuncIs(callee, "fmt.Fprint", "fmt.Fprintf", "fmt.Fprintln"):
		list, ok := call.Args[len(call.Args)-1].(*ssa.Slice)
		return every(call.Args[1:len(call.Args)-1], isLittle) && (!ok || every(variadicOf(list), isLittle))
	}
	return false
}

// unboxed returns the value in the interface v, or v.
func unboxed(v ssa.Value) ssa.Value {
	if boxed, ok := v.(*ssa.MakeInterface); ok {
		return boxed.X
	}
	return v
}

// anyWay reports whether the arguments fulfil the conditions of one of the ways of fn. It asks for all of them: updateWays collects the
// answers. An argument that is nil is not known, and is possibly not outside of the program.
func (w *view) anyWay(fn *ssa.Function, args ...ssa.Value) bool {
	if fn == nil {
		return false
	}
	found := false
	ways := w.f.waysOf(fn)
	for _, way := range ways {
		if !slices.ContainsFunc(way.Needs, func(need facts.FailureNeed) bool {
			arg := argument(need.Param, fn, args)
			if arg == nil {
				return need.Kind == facts.NeedsFailure || need.Kind == facts.NeedsEqual || need.Kind == facts.NeedsData
			}
			if need.Kind == facts.NeedsUnknown && need.Field == "" && fromStandard(fn) {
				if isFilled(arg, w.f.r.standard()) {
					return false
				}
				if object := w.f.objectOf(arg); object != nil {
					method := usesMethod(ways, need.Param, object.Methods)
					return method != "" && !slices.Contains(object.Failing, method)
				}
			}
			return !w.fulfils(arg, need)
		}) {
			found = true
		}
	}
	return found
}

// isFilled reports whether v is an empty variable or buffer of the function. A function of the standard library gets it for its results.
// standard tells that the function belongs to the library, which also has such buffers in its objects.
func isFilled(v ssa.Value, standard bool) bool {
	switch x := v.(type) {
	case *ssa.MakeSlice:
		return standard || isEmpty(x)
	case *ssa.MakeInterface:
		return isFilled(x.X, standard)
	case *ssa.Alloc:
		return isEmpty(x)
	case *ssa.Slice:
		if array, ok := x.X.(*ssa.Alloc); ok && array.Comment == "varargs" {
			return every(elementsOf(array), func(v ssa.Value) bool { return isFilled(v, standard) })
		}
		if _, isArray := x.X.(*ssa.FieldAddr); isArray {
			return standard
		}
		return isFilled(x.X, standard) && (standard || isEmpty(x))
	}
	return false
}

// isEmpty reports whether the function assigns nothing to the variable or the slice v, or to a part of it.
func isEmpty(v ssa.Value) bool {
	return every(*v.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.Store:
			return x.Addr != v
		case *ssa.FieldAddr:
			return isEmpty(x)
		case *ssa.IndexAddr:
			return isEmpty(x)
		case *ssa.Slice:
			return x.X != v || isEmpty(x)
		case *ssa.Call:
			builtin, ok := x.Call.Value.(*ssa.Builtin)
			return !ok || builtin.Name() != "copy" || x.Call.Args[0] != v
		}
		return true
	})
}

// fulfils reports whether the argument v fulfils the condition need of a called function.
func (w *view) fulfils(v ssa.Value, need facts.FailureNeed) bool {
	return w.surelyFulfils(v, need) || w.sources != nil && w.at != nil && w.sources.isPossible(v, need, w.at)
}

func (w *view) surelyFulfils(v ssa.Value, need facts.FailureNeed) bool {
	switch need.Kind {
	case facts.NeedsFailure:
		return w.fails(v, need.Field, need.Method)
	case facts.NeedsSuccess:
		return w.argumentSucceeds(v, need.Method)
	case facts.NeedsUnknown:
		return w.unknown(v, need.Field, make(map[ssa.Value]bool))
	case facts.NeedsData:
		return w.isData(v)
	}
	if k, ok := v.(*ssa.Const); ok {
		return (constantText(k) == need.Value) == (need.Kind == facts.NeedsEqual)
	}
	if p := parameterAt(placeOf(v)); p != nil && w.fn != nil {
		return w.asks(need, p)
	}
	if need.Value == noValue {
		if need.Kind == facts.NeedsEqual {
			return engine.IsNilConst(engine.Origin(v))
		}
		return w.isObject(v, make(map[ssa.Value]bool)) || w.unknown(v, "", make(map[ssa.Value]bool))
	}
	// An unknown value is possibly a different one, but the code does not show that it is equal.
	return need.Kind == facts.NeedsOther && w.unknown(v, "", make(map[ssa.Value]bool))
}

// isObject reports whether the code shows that v is not nil, and not an empty slice or map.
func (w *view) isObject(v ssa.Value, seen map[ssa.Value]bool) bool {
	v = unchanged(v)
	if seen[v] {
		return true // the other values tell
	}
	seen[v] = true
	if w.isOutside(v) {
		return true
	}
	is := func(v ssa.Value) bool { return w.isObject(v, seen) }
	switch x := v.(type) {
	case *ssa.Const:
		return !x.IsNil()
	case *ssa.Alloc:
		array, ok := x.Type().(*types.Pointer).Elem().Underlying().(*types.Array)
		return !ok || array.Len() > 0
	case *ssa.Global, *ssa.FieldAddr, *ssa.IndexAddr, *ssa.Function, *ssa.MakeClosure, *ssa.MakeInterface, *ssa.MakeChan:
		return true
	case *ssa.MakeMap:
		return slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool { _, ok := ref.(*ssa.MapUpdate); return ok })
	case *ssa.Slice:
		return is(x.X)
	case *ssa.Phi:
		return every(x.Edges, is)
	case *ssa.Call:
		return w.givesValue(x, 0, is)
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		return ok && w.givesValue(call, x.Index, is)
	case *ssa.UnOp:
		if variable, ok := x.X.(*ssa.Global); ok && x.Op == token.MUL {
			if values := w.f.globals[place{base: variable}]; len(values) > 0 {
				return every(values, func(v ssa.Value) bool { return v != nil && is(v) })
			}
			return variable.Pkg != w.f.r.prog.SSA.Pkg && engine.IsStdlibPkg(variable.Pkg.Pkg.Path())
		}
	}
	return false
}

// givesValue reports whether is is true for the result with the index of each return statement of the called function. A function of the
// standard library gives an object if it succeeds.
func (w *view) givesValue(call *ssa.Call, index int, is func(ssa.Value) bool) bool {
	callee := call.Call.StaticCallee()
	if callee == nil || len(callee.Blocks) == 0 {
		return fromStandard(callee)
	}
	return every(callee.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		return !ok || b == callee.Recover || engine.Excluded(b) || is(engine.ReturnedValue(ret, index))
	})
}

func constantText(k *ssa.Const) string {
	if k.Value == nil {
		return noValue
	}
	return k.Value.ExactString()
}

const noValue = "nil" // the text of the constant nil

// methodCanFail is canFail for a method of an interface.
func (w *view) methodCanFail(call *ssa.CallCommon) bool {
	if convertsData(call.Method) {
		return false
	}
	if call.Method.Name() == "Err" && types.TypeString(call.Value.Type(), nil) == "context.Context" {
		return w.canEnd(call.Value, 0)
	}
	if _, ok := types.Unalias(call.Value.Type()).(*types.TypeParam); ok {
		return false
	}
	if boxed, ok := unchanged(call.Value).(*ssa.MakeInterface); ok {
		return w.anyWay(methodOf(boxed, call.Method.Name()), append([]ssa.Value{boxed.X}, call.Args...)...)
	}
	if callees, known := w.f.methodsOf(call); known {
		// Each of the objects must fail, because the search does not know which one the call gets.
		if len(callees) == 0 || slices.ContainsFunc(callees, func(fn *ssa.Function) bool { return len(w.f.waysOf(fn)) == 0 }) {
			return false
		}
	}
	return w.fails(call.Value, "", call.Method.Name())
}

// methodsOf returns the methods that call, a call of an interface method, can invoke. known is false if the package does not show all the
// objects.
func (f *failures) methodsOf(call *ssa.CallCommon) (methods []*ssa.Function, known bool) {
	users := call.Value.Referrers()
	if users == nil {
		return nil, false // a constant
	}
	for _, ref := range *users {
		if site, ok := ref.(ssa.CallInstruction); ok && site.Common() == call && f.r.prog.KnowsCallees(site) {
			return f.r.prog.Callees(site), true
		}
	}
	return nil, false
}

// concreteFails reports whether the method with the name of the value in boxed can fail.
func (w *view) concreteFails(boxed *ssa.MakeInterface, name string) bool {
	return w.anyWay(methodOf(boxed, name), boxed.X)
}

// methodOf returns the method with the name of the concrete value in boxed, or nil.
func methodOf(boxed *ssa.MakeInterface, name string) *ssa.Function {
	return methodOfType(boxed.Parent().Package(), boxed.X.Type(), name)
}

// methodOfType returns the method of the concrete type t that the code of pkg calls with the name, or nil.
func methodOfType(pkg *ssa.Package, t types.Type, name string) *ssa.Function {
	if _, ok := types.Unalias(t).(*types.TypeParam); ok || pkg == nil || types.IsInterface(t) {
		return nil
	}
	sel := pkg.Prog.MethodSets.MethodSet(t).Lookup(pkg.Pkg, name)
	if sel == nil {
		return nil
	}
	return pkg.Prog.MethodValue(sel)
}

// failingMethods returns the methods that can give an error of the concrete value in boxed.
func (f *failures) failingMethods(boxed *ssa.MakeInterface) []*ssa.Function {
	iface, ok := boxed.Type().Underlying().(*types.Interface)
	if !ok {
		return nil
	}
	var methods []*ssa.Function
	for method := range iface.Methods() {
		if givesError(method.Signature()) {
			if fn := methodOf(boxed, method.Name()); fn != nil {
				methods = append(methods, fn)
			}
		}
	}
	return methods
}

// placeOf returns the object that v is a part of, and the first field on the way to v.
func placeOf(v ssa.Value) place {
	at := place{base: v}
	for range engine.MaxSteps {
		switch x := at.base.(type) {
		case *ssa.UnOp:
			if x.Op != token.MUL {
				return at
			}
			if value, ok := engine.SoleValue(x.X); ok {
				at.base = value
				continue
			}
			at.base = x.X
		case *ssa.FieldAddr:
			at.base = x.X
			if variable, ok := engine.FieldVar(x); ok {
				at.field = variable.Name()
			}
		case *ssa.Field:
			at.base = x.X
			at.field = x.X.Type().Underlying().(*types.Struct).Field(x.Field).Name()
		case *ssa.IndexAddr:
			at.base = x.X
		case *ssa.Index:
			at.base = x.X
		case *ssa.Slice:
			at.base = x.X
		case *ssa.TypeAssert:
			at.base = x.X
		case *ssa.Extract:
			if test, ok := x.Tuple.(*ssa.TypeAssert); ok {
				at.base = test.X
				continue
			}
			return at
		case *ssa.ChangeInterface:
			at.base = x.X
		case *ssa.ChangeType:
			at.base = x.X
		case *ssa.Convert:
			at.base = x.X
		case *ssa.Alloc:
			p := parameterIn(x)
			if p == nil {
				return at
			}
			at.base = p
		case *ssa.FreeVar:
			value, ok := engine.CapturedValue(x)
			if !ok {
				return at
			}
			at.base = value
		default:
			return at
		}
	}
	return at
}

// parameterIn returns the parameter that the function keeps in variable, or nil if the variable gets a different value.
func parameterIn(variable *ssa.Alloc) *ssa.Parameter {
	var found *ssa.Parameter
	for _, ref := range *variable.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == variable {
			p, ok := store.Val.(*ssa.Parameter)
			if !ok || found != nil {
				return nil
			}
			found = p
		}
	}
	return found
}

// fails reports whether the object v, or its field, works with something outside of the program and can thus give an error. For a
// function, it reports whether the function can fail, and for an error, whether it is not nil. method is the method that must fail,
// or empty if the search does not know it.
func (w *view) fails(v ssa.Value, field, method string) bool {
	if w.depth >= maxObjectDepth {
		return false
	}
	w.depth++
	defer func() { w.depth-- }()
	switch v.Type().Underlying().(type) {
	case *types.Signature:
		return w.functionFails(engine.Origin(v))
	case *types.Basic:
		return false
	}
	if boxed, ok := unchanged(v).(*ssa.MakeInterface); ok {
		if field == "" && method != "" {
			return w.concreteFails(boxed, method)
		}
		return w.fails(boxed.X, field, method)
	}
	if field == "" && !types.IsInterface(v.Type()) && w.isStream(v) {
		return w.streamFails(v, method)
	}
	if w.isOutside(v) {
		return true
	}
	at := placeOf(v)
	own := at.field // the field of the package variable that holds v
	if at.field == "" {
		at.field = field
	} else if field != "" {
		method = ""
	}
	if isError(v.Type()) {
		return w.isFailure(v)
	}
	isInterface := types.IsInterface(v.Type())
	switch x := at.base.(type) {
	case *ssa.Parameter:
		if values := assignedTo(x, at.field); at.field != "" && len(values) > 0 {
			// The function sets the field, as (*gzip.Reader).Reset does.
			return every(values, func(value ssa.Value) bool { return w.fails(value, "", method) })
		}
		if w.fn != nil {
			return w.asks(facts.FailureNeed{Kind: facts.NeedsFailure, Field: at.field, Method: method}, x)
		}
		return true
	case *ssa.Call:
		// The package possibly replaced the field, as in resp.Body = io.NopCloser(bytes.NewReader(data)).
		return !w.f.isReassigned(x.Type(), at.field) && w.madeByCall(x, 0, field == "" && isInterface, at.field, method)
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok && !w.f.isReassigned(x.Type(), at.field) {
			return w.madeByCall(call, x.Index, field == "" && isInterface, at.field, method)
		}
	case *ssa.Phi:
		return !slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return edge != v && !w.fails(edge, at.field, method) })
	case *ssa.Alloc:
		if load, ok := v.(*ssa.UnOp); ok && isInterface && load.X == x {
			return false
		}
		return w.madeHere(x, at.field, method)
	case *ssa.Global:
		return w.variableFails(x, v, own, field, method)
	}
	return false
}

// variableFails is fails for a value v that comes from a package variable, or from its field own. The code must show each value that the
// package assigns.
func (w *view) variableFails(variable *ssa.Global, v ssa.Value, own, field, method string) bool {
	if w.f.r.standard() && isOneOf(v.Type(), clientTypes) {
		return true // such as http.DefaultClient for http.Get
	}
	path, rest := own, field
	if own == "" {
		path, rest = field, ""
	}
	if w.f.isReassigned(variable.Type().(*types.Pointer).Elem(), path) {
		return false
	}
	found := false
	fails := func(value ssa.Value, field string) bool {
		if value != nil && engine.IsNilConst(value) {
			return true
		}
		found = true
		return value != nil && w.fails(value, field, method)
	}
	if path != "" && !every(w.f.globals[place{variable, path}], func(value ssa.Value) bool { return fails(value, rest) }) {
		return false
	}
	set := found
	for _, value := range w.f.globals[place{base: variable}] {
		if object, ok := value.(*ssa.Alloc); ok && set && len(assignedTo(object, path)) == 0 {
			continue // a later assignment sets the field
		}
		if path != "" && rest != "" || !fails(value, path) {
			return false
		}
	}
	return found || variable.Pkg != w.f.r.prog.SSA.Pkg && isOneOf(v.Type(), clientTypes) // such as http.DefaultClient
}

// unchanged returns the value of v before the changes of its interface type.
func unchanged(v ssa.Value) ssa.Value {
	for {
		v = engine.Origin(v)
		change, ok := v.(*ssa.ChangeInterface)
		if !ok {
			return v
		}
		v = change.X
	}
}

// functionFails is fails for the function value v.
func (w *view) functionFails(v ssa.Value) bool {
	if p, ok := v.(*ssa.Parameter); ok {
		return w.fn != nil && w.asks(facts.FailureNeed{Kind: facts.NeedsFailure}, p)
	}
	if load, ok := v.(*ssa.UnOp); ok {
		variable, ok := load.X.(*ssa.Global)
		values := w.f.globals[place{base: variable}]
		return ok && len(values) > 0 && every(values, func(v ssa.Value) bool { return v != nil && w.functionFails(v) })
	}
	return w.anyWay(engine.FuncValue(v))
}

// isFailure reports whether the error v is the error of a call that can fail.
func (w *view) isFailure(v ssa.Value) bool {
	switch x := engine.LastValue(v).(type) {
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		return ok && x.Index == call.Call.Signature().Results().Len()-1 && w.canFail(&call.Call)
	case *ssa.Call:
		return newError(x) || w.canFail(&x.Call)
	case *ssa.MakeInterface:
		return true
	case *ssa.Parameter:
		return w.fn != nil && w.asks(facts.FailureNeed{Kind: facts.NeedsFailure}, x)
	case *ssa.UnOp:
		variable, ok := x.X.(*ssa.Global)
		return ok && x.Op == token.MUL && !w.f.r.standard() && w.f.hasError(variable)
	}
	return false
}

var streamMethods = []string{"Read", "Write"}

// isStream reports whether v is a reader or a writer.
func (w *view) isStream(v ssa.Value) bool {
	return slices.ContainsFunc(streamMethods, func(name string) bool {
		obj, _, _ := types.LookupFieldOrMethod(v.Type(), true, nil, name)
		_, ok := obj.(*types.Func)
		return ok
	})
}

// streamFails reports whether the method of the concrete value v can fail. If the method is not known, each of Read and Write must.
func (w *view) streamFails(v ssa.Value, method string) bool {
	names := streamMethods
	if method != "" {
		names = []string{method}
	}
	prog, found := w.f.r.prog.SSA.Pkg.Prog, false
	for _, name := range names {
		if sel := prog.MethodSets.MethodSet(v.Type()).Lookup(w.f.r.prog.SSA.Pkg.Pkg, name); sel != nil {
			if !w.anyWay(prog.MethodValue(sel), v) {
				return false
			}
			found = true
		}
	}
	return found
}

// outsideTypes are the types of the standard library whose objects always work with a file, the network, or a different process.
var outsideTypes = []string{
	"os.File", "os.Root", "os.Process", "os/exec.Cmd", "net.TCPConn", "net.UDPConn", "net.UnixConn", "net.IPConn",
	"net.TCPListener", "net.UnixListener", "database/sql.DB", "database/sql.Conn", "database/sql.Tx", "database/sql.Stmt", "database/sql.Rows", "database/sql.Row",
}

// clientTypes are the types whose objects do this if their fields do not tell something else, such as a transport of the program.
var clientTypes = []string{
	"net.Dialer", "net.ListenConfig", "net.Resolver", "crypto/tls.Dialer", "net/http.Client", "net/http.Transport", "net/http.Server",
}

// isOutside reports whether v is an object of one of the outsideTypes that a function of the library gave to the program. The methods also
// give an error if it is nil.
func (w *view) isOutside(v ssa.Value) bool {
	return !w.f.r.standard() && isOneOf(v.Type(), outsideTypes)
}

// isOneOf reports whether t, or the type that t points to, is one of the types with the names.
func isOneOf(t types.Type, names []string) bool {
	if pointer, ok := t.Underlying().(*types.Pointer); ok {
		t = pointer.Elem()
	}
	return slices.ContainsFunc(names, func(name string) bool { return engine.TypeIs(types.Unalias(t), name) })
}

// madeByCall reports whether the result with the index of a call is an object that works with something outside of the program. The code
// of a function with source tells this. The result of a function of the standard library works with the readers and the writers that
// the function gets, as that of bufio.NewWriter. Another function possibly uses only one of them, so each of them must be outside.
func (w *view) madeByCall(call *ssa.Call, index int, isInterface bool, field, method string) bool {
	common := &call.Call
	callee := common.StaticCallee()
	if callee != nil && len(callee.Blocks) > 0 {
		inner := &view{f: w.f, fn: callee, depth: w.depth, allows: func(need facts.FailureNeed) bool {
			arg := argument(need.Param, callee, common.Args)
			return arg != nil && w.fulfils(arg, need)
		}}
		returns := false
		for _, b := range callee.Blocks {
			ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			if !ok || b == callee.Recover || engine.Excluded(b) {
				continue
			}
			value := engine.ReturnedValue(ret, index)
			if engine.IsNilConst(value) {
				continue
			}
			if !inner.fails(value, field, method) {
				return false
			}
			returns = true
		}
		return returns
	}
	if fromStandard(callee) && w.gives(common) || common.IsInvoke() && w.canFail(common) {
		return true // such as net.Dial
	}
	if common.IsInvoke() {
		return w.givesStream(common.Value)
	}
	return fromStandard(callee) && slices.ContainsFunc(common.Args, w.givesStream)
}

// givesStream reports whether an object that gets v works with something outside of the program.
func (w *view) givesStream(v ssa.Value) bool {
	if slice, ok := v.(*ssa.Slice); ok { // variadic arguments
		if array, ok := slice.X.(*ssa.Alloc); ok {
			return slices.ContainsFunc(elementsOf(array), w.givesStream)
		}
	}
	switch t := v.Type().Underlying().(type) {
	case *types.Interface:
		return !isError(v.Type()) && t.NumMethods() > 0 && w.fails(v, "", "")
	case *types.Pointer:
		return w.fails(v, "", "")
	}
	return false
}

// elementsOf returns the values that the code assigns to the elements of an array.
func elementsOf(array *ssa.Alloc) []ssa.Value {
	var values []ssa.Value
	for _, ref := range *array.Referrers() {
		if element, ok := ref.(*ssa.IndexAddr); ok {
			for _, use := range *element.Referrers() {
				if store, ok := use.(*ssa.Store); ok && store.Addr == element {
					values = append(values, store.Val)
				}
			}
		}
	}
	return values
}

// madeHere is fails for a struct that the function makes. Without a value for the field, an object such as an http.Client uses one that
// works outside of the program. But a constructor of the library sets such a field later.
func (w *view) madeHere(object *ssa.Alloc, field, method string) bool {
	if w.f.isReassigned(object.Type(), field) && !every(*object.Referrers(), func(ref ssa.Instruction) bool { return usesField(ref) }) {
		return false // other code that has the object possibly does this
	}
	found := false
	for _, value := range assignedTo(object, field) {
		if field != "" || types.IsInterface(value.Type()) {
			if !w.fails(value, "", method) {
				return false
			}
			found = true
		}
	}
	for _, ref := range *object.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == object {
			if !w.fails(store.Val, field, method) {
				return false
			}
			found = true
		}
	}
	return found || !w.f.r.standard() && isOneOf(object.Type(), clientTypes)
}

// usesField reports whether the instruction works only with a field of an object, or loads all of them.
func usesField(ref ssa.Instruction) bool {
	switch ref.(type) {
	case *ssa.FieldAddr, *ssa.UnOp, *ssa.DebugRef:
		return true
	}
	return false
}

// isReassigned reports whether the package changes the field of objects of the type t, or of the type that t points to.
func (f *failures) isReassigned(t types.Type, name string) bool {
	if pointer, ok := t.Underlying().(*types.Pointer); ok {
		t = pointer.Elem()
	}
	object, ok := t.Underlying().(*types.Struct)
	if !ok || name == "" || f.r.standard() {
		return false
	}
	for field := range object.Fields() {
		if field.Name() == name {
			return f.reassigned[field.Origin()]
		}
	}
	return false
}

// assignedTo returns the values that the code of a function assigns to a field of an object.
func assignedTo(object ssa.Value, field string) []ssa.Value {
	var values []ssa.Value
	for _, ref := range *object.Referrers() {
		addr, ok := ref.(*ssa.FieldAddr)
		if !ok {
			continue
		}
		if variable, ok := engine.FieldVar(addr); ok && (field == "" || variable.Name() == field) {
			for _, use := range *addr.Referrers() {
				if store, ok := use.(*ssa.Store); ok && store.Addr == addr {
					values = append(values, store.Val)
				}
			}
		}
	}
	return values
}

// unknown reports whether the function that has the call does not know the value v, or its field: the value comes from a parameter, or
// from something outside of the program, and no condition examines it.
func (w *view) unknown(v ssa.Value, field string, seen map[ssa.Value]bool) bool {
	if w.isOutside(v) {
		return true
	}
	at := placeOf(v)
	if at.field == "" {
		at.field = field
	}
	if seen[at.base] {
		return true // the first visit tells
	}
	seen[at.base] = true
	all := func(values []ssa.Value) bool {
		return every(values, func(v ssa.Value) bool { return w.unknown(v, "", seen) })
	}
	switch x := at.base.(type) {
	case *ssa.Parameter:
		if w.fn != nil {
			return w.asks(facts.FailureNeed{Kind: facts.NeedsUnknown, Field: at.field}, x)
		}
	case *ssa.Phi:
		if w.f.r.standard() {
			if !slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return w.unknown(edge, "", seen) }) {
				return false
			}
		} else if !all(x.Edges) {
			return false
		}
	case *ssa.BinOp:
		if !all([]ssa.Value{x.X, x.Y}) {
			return false
		}
	case *ssa.MakeInterface:
		return w.unknown(x.X, field, seen)
	case *ssa.Alloc:
		if at.field == "" || !all(assignedTo(x, at.field)) || len(assignedTo(x, at.field)) == 0 {
			return false
		}
	case *ssa.Lookup:
		if !w.unknown(x.X, "", seen) {
			return false
		}
	case *ssa.Global:
		if at.field != "" {
			return false
		}
		if !w.f.r.standard() { // the code must show that the data come from outside
			values := w.f.globals[at]
			if len(values) == 0 || !every(values, func(v ssa.Value) bool { return v != nil && w.unknown(v, "", seen) }) {
				return false
			}
		}
	case *ssa.Next:
		return w.unknown(x.Iter.(*ssa.Range).X, "", seen)
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok {
			if !w.givesUnknown(call, seen) {
				return false
			}
		} else if !w.unknown(x.Tuple, "", seen) {
			return false
		}
	case *ssa.Call:
		if !w.givesUnknown(x, seen) {
			return false
		}
	default:
		return false
	}
	return !w.isTested(at)
}

// givesUnknown reports whether the function does not know the result of the call; see unknown.
func (w *view) givesUnknown(call *ssa.Call, seen map[ssa.Value]bool) bool {
	args := call.Call.Args
	if call.Call.IsInvoke() {
		args = append([]ssa.Value{call.Call.Value}, args...)
	}
	if w.canFail(&call.Call) {
		return true
	}
	if callee := call.Call.StaticCallee(); fromStandard(callee) && givesObject(call) {
		// Such as time.Now or flag.String. The objects that other functions give have the data that the function gets.
		return len(args) == 0 || w.f.r.standard() || callee.Pkg != nil && callee.Pkg.Pkg.Path() == "flag" ||
			slices.ContainsFunc(args, func(v ssa.Value) bool { return w.unknown(v, "", seen) })
	}
	return len(args) > 0 && every(args, func(v ssa.Value) bool { return w.unknown(v, "", seen) })
}

// isTested reports whether a condition of the function examines the data at the place at. A test of an object for nil does not count.
func (w *view) isTested(at place) bool {
	instr, ok := at.base.(ssa.Instruction)
	var fn *ssa.Function
	if p, isParameter := at.base.(*ssa.Parameter); isParameter {
		fn = p.Parent()
	} else if ok && !w.f.r.standard() {
		fn = instr.Parent()
	} else {
		return false // each result of a condition of the standard library is possible; see derived
	}
	return w.f.testedIn(fn)[at]
}

// testedIn returns the places that the conditions of fn examine.
func (f *failures) testedIn(fn *ssa.Function) map[place]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if places, ok := f.tested[fn]; ok {
		return places
	}
	places := make(map[place]bool)
	f.tested[fn] = places
	for _, b := range fn.Blocks {
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		if test, ok := branch.Cond.(*ssa.BinOp); ok && (engine.IsNilConst(test.Y) || engine.IsNilConst(test.X)) {
			continue
		}
		for _, at := range sourcesOf(branch.Cond, func(*ssa.Call) bool { return false }) {
			places[at] = true
		}
	}
	return places
}

// sourcesOf returns the places that decide the value v. The arguments of a call decide its results, unless outside is true for it.
func sourcesOf(v ssa.Value, outside func(*ssa.Call) bool) []place {
	var out []place
	// Bit 1 marks a visited value; bit 2 marks an expanded base so distinct
	// wrappers sharing one base do not walk its inputs again.
	seen := make(map[ssa.Value]uint8)
	var visit func(v ssa.Value)
	visit = func(v ssa.Value) {
		if v == nil || seen[v]&1 != 0 {
			return
		}
		seen[v] |= 1
		at := placeOf(v)
		switch x := at.base.(type) {
		case *ssa.Const, *ssa.Builtin, *ssa.Function:
			return
		case *ssa.Call:
			out = append(out, at)
			if outside(x) {
				return
			}
		case *ssa.BinOp, *ssa.UnOp, *ssa.Phi, *ssa.MakeInterface, *ssa.Lookup, *ssa.Extract, *ssa.Next:
		default:
			out = append(out, at)
			return
		}
		if seen[at.base]&2 != 0 {
			return
		}
		seen[at.base] |= 2
		switch x := at.base.(type) {
		case *ssa.BinOp:
			visit(x.X)
			visit(x.Y)
		case *ssa.UnOp:
			visit(x.X)
		case *ssa.Phi:
			for _, edge := range x.Edges {
				visit(edge)
			}
		case *ssa.MakeInterface:
			visit(x.X)
		case *ssa.Lookup:
			visit(x.X)
			visit(x.Index)
		case *ssa.Extract:
			visit(x.Tuple)
		case *ssa.Next:
			visit(x.Iter.(*ssa.Range).X)
		case *ssa.Call:
			if x.Call.IsInvoke() {
				visit(x.Call.Value) // an unknown object
				return
			}
			for _, arg := range x.Call.Args {
				visit(arg)
			}
			if x.Call.StaticCallee() == nil {
				visit(x.Call.Value)
			}
		}
	}
	visit(v)
	return out
}

// canEnd reports whether the context can end for a reason outside of the function: the caller cancels it, or its time limit ends.
func (w *view) canEnd(ctx ssa.Value, depth int) bool {
	if depth > maxObjectDepth {
		return false
	}
	var call *ssa.Call
	at := placeOf(ctx)
	switch x := at.base.(type) {
	case *ssa.Parameter:
		return w.fn == nil || w.asks(facts.FailureNeed{Kind: facts.NeedsFailure, Field: at.field, Method: "Err"}, x)
	case *ssa.Call:
		call = x
	case *ssa.Extract:
		call, _ = x.Tuple.(*ssa.Call)
	}
	if call == nil {
		return false
	}
	callee := call.Call.StaticCallee()
	switch {
	case engine.SSAFuncIs(callee, "context.WithTimeout", "context.WithDeadline", "context.WithTimeoutCause", "context.WithDeadlineCause",
		"os/signal.NotifyContext"):
		return true
	case engine.SSAFuncIs(callee, "context.WithCancel", "context.WithCancelCause", "context.WithValue"):
		return w.canEnd(call.Call.Args[0], depth+1)
	case engine.SSAFuncIs(callee, "(*net/http.Request).Context"):
		return w.fails(call.Call.Args[0], "", "")
	}
	return false
}

// fromStandard reports whether fn is a function of the standard library.
func fromStandard(fn *ssa.Function) bool {
	obj := objectOf(fn)
	return obj != nil && engine.IsStdlibPkg(obj.Pkg().Path())
}

// every reports whether holds is true for each of the values.
func every[T any](values []T, holds func(T) bool) bool {
	return !slices.ContainsFunc(values, func(v T) bool { return !holds(v) })
}
