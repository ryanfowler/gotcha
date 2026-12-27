package outcome

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// This file looks for the runs in which a function fails, under conditions about its parameters.

// view is a function with what is known about its arguments.
type view struct {
	f  *failures
	fn *ssa.Function // the function, if checked is false
	// allows reports whether the arguments fulfil a condition about the parameters of the function.
	allows func(need facts.FailureNeed) bool
	// checked reports whether only the code of the function tells about the arguments: they are then unknown.
	checked bool
	depth   int
	// known has the earlier answers of canFail. An answer also depends on the depth.
	known map[callAt]bool
	// wider has the answers of a view that allows more, or is nil. A call that cannot fail there cannot fail here.
	wider map[callAt]bool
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

// ask returns the view of the function that has the call: nobody knows its arguments. An unknown reader or writer can fail,
// but a function or an error that the function gets possibly never does.
func (f *failures) ask() *view {
	v := &view{f: f, checked: true}
	v.allows = func(need facts.FailureNeed) bool {
		return need.Kind == facts.NeedsUnknown || need.Kind == facts.NeedsOther || need.Kind == facts.NeedsFailure
	}
	return v
}

// asks reports whether the argument for the parameter p fulfils the condition. p can also be a parameter of the function around a
// function literal: the condition then has the index -1 for the first parameter, -2 for the second one, and so on.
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

// examineCall is canFail for a call that the view does not know.
func (w *view) examineCall(call *ssa.CallCommon) bool {
	if call.IsInvoke() {
		return w.methodCanFail(call)
	}
	if callee := call.StaticCallee(); callee != nil {
		return w.anyWay(callee, call.Args...)
	}
	if _, ok := call.Value.(*ssa.Builtin); ok {
		return false
	}
	return w.fails(call.Value, "", "")
}

// anyWay reports whether the arguments fulfil the conditions of one of the ways of fn. It asks for all of them: updateWays collects the
// answers. An argument that is nil is not known, and is possibly not outside of the program.
func (w *view) anyWay(fn *ssa.Function, args ...ssa.Value) bool {
	if fn == nil {
		return false
	}
	found := false
	for _, way := range w.f.waysOf(fn) {
		if !slices.ContainsFunc(way.Needs, func(need facts.FailureNeed) bool {
			arg := argument(need.Param, fn, args)
			if arg == nil {
				return need.Kind == facts.NeedsFailure || need.Kind == facts.NeedsEqual
			}
			if need.Kind == facts.NeedsUnknown && need.Field == "" && fromStandard(fn) && isFilled(arg) {
				return false
			}
			return !w.fulfils(arg, need)
		}) {
			found = true
		}
	}
	return found
}

// isFilled reports whether v is an empty variable or buffer of the function. A function of the standard library gets it for its results.
func isFilled(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.MakeSlice:
		return true
	case *ssa.MakeInterface:
		return isFilled(x.X)
	case *ssa.Alloc:
		return len(elementsOf(x)) == 0 && !slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			return ok && store.Addr == x
		})
	case *ssa.Slice:
		if array, ok := x.X.(*ssa.Alloc); ok {
			elements := elementsOf(array)
			return every(elements, func(v ssa.Value) bool { return isFilled(v) })
		}
		pointer, ok := x.X.Type().Underlying().(*types.Pointer) // an array in an object
		return ok && pointer != nil
	}
	return false
}

// fulfils reports whether the argument v fulfils the condition need of a called function.
func (w *view) fulfils(v ssa.Value, need facts.FailureNeed) bool {
	switch need.Kind {
	case facts.NeedsFailure:
		return w.fails(v, need.Field, need.Method)
	case facts.NeedsUnknown:
		return w.unknown(v, need.Field, make(map[ssa.Value]bool))
	}
	if k, ok := v.(*ssa.Const); ok {
		return (constantText(k) == need.Value) == (need.Kind == facts.NeedsEqual)
	}
	if p := parameterAt(placeOf(v)); p != nil && !w.checked {
		return w.asks(need, p)
	}
	if need.Value == noValue {
		return engine.IsNilConst(engine.Origin(v)) == (need.Kind == facts.NeedsEqual)
	}
	// An unknown value is possibly a different one, but the code does not show that it is equal.
	return need.Kind == facts.NeedsOther && w.unknown(v, "", make(map[ssa.Value]bool))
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
	for _, ref := range *call.Value.Referrers() {
		site, ok := ref.(ssa.CallInstruction)
		if !ok || site.Common() != call || !w.f.r.prog.KnowsCallees(site) {
			continue
		}
		// The package shows all the objects. Each of them must fail, because the search does not know which one the call gets.
		callees := w.f.r.prog.Callees(site)
		if len(callees) == 0 || slices.ContainsFunc(callees, func(fn *ssa.Function) bool { return len(w.f.waysOf(fn)) == 0 }) {
			return false
		}
		args := append([]ssa.Value{nil}, call.Args...)
		if every(callees, func(fn *ssa.Function) bool { return w.anyWay(fn, args...) }) {
			return true
		}
	}
	return w.fails(call.Value, "", call.Method.Name())
}

// concreteFails reports whether the method with the name of the value in boxed can fail.
func (w *view) concreteFails(boxed *ssa.MakeInterface, name string) bool {
	return w.anyWay(methodOf(boxed, name), boxed.X)
}

// methodOf returns the method with the name of the concrete value in boxed, or nil.
func methodOf(boxed *ssa.MakeInterface, name string) *ssa.Function {
	prog := boxed.Parent().Prog
	sel := prog.MethodSets.MethodSet(boxed.X.Type()).Lookup(boxed.Parent().Pkg.Pkg, name)
	if sel == nil || types.IsInterface(boxed.X.Type()) {
		return nil
	}
	return prog.MethodValue(sel)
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
		return w.streamFails(v)
	}
	at := placeOf(v)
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
		if !w.checked {
			return w.asks(facts.FailureNeed{Kind: facts.NeedsFailure, Field: at.field, Method: method}, x)
		}
		return true
	case *ssa.Call:
		return w.madeByCall(x, 0, field == "" && isInterface, at.field, method)
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok {
			return w.madeByCall(call, x.Index, field == "" && isInterface, at.field, method)
		}
	case *ssa.Phi:
		return !slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return edge != v && !w.fails(edge, at.field, method) })
	case *ssa.Alloc:
		if load, ok := v.(*ssa.UnOp); ok && isInterface && load.X == x {
			values, _ := valuesOf(x)
			return len(values) > 0 && every(values, func(value ssa.Value) bool { return w.fails(value, "", method) })
		}
		return w.madeHere(x, at.field, method, field != "" && !isInterface)
	case *ssa.Global:
		if !isInterface {
			return true
		}
		values := w.f.globals[x]
		return at.field == "" && len(values) > 0 && every(values, func(value ssa.Value) bool { return w.fails(value, "", method) })
	}
	return false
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
		return !w.checked && w.asks(facts.FailureNeed{Kind: facts.NeedsFailure}, p)
	}
	if load, ok := v.(*ssa.UnOp); ok {
		variable, ok := load.X.(*ssa.Global)
		values := w.f.globals[variable]
		return ok && len(values) > 0 && every(values, func(v ssa.Value) bool { return w.functionFails(v) })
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
		return !w.checked && w.asks(facts.FailureNeed{Kind: facts.NeedsFailure}, x)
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

// streamFails reports whether the method Read or Write of the concrete value v can fail.
func (w *view) streamFails(v ssa.Value) bool {
	return slices.ContainsFunc(streamMethods, func(name string) bool {
		sel := w.f.r.prog.SSA.Pkg.Prog.MethodSets.MethodSet(v.Type()).Lookup(nil, name)
		if sel == nil {
			return false
		}
		return w.anyWay(w.f.r.prog.SSA.Pkg.Prog.MethodValue(sel), v)
	})
}

// madeByCall reports whether the result with the index of a call is an object that works with something outside of the program.
// The code of a function with source tells this, and it decides alone about an interface. The result of another function works with
// the readers and the writers that the function gets, as that of bufio.NewWriter.
func (w *view) madeByCall(call *ssa.Call, index int, isInterface bool, field, method string) bool {
	common := &call.Call
	callee := common.StaticCallee()
	if callee != nil && len(callee.Blocks) > 0 && (isInterface || field != "") {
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
			returns = inner.fails(value, field, method)
			if !returns {
				break
			}
		}
		if returns || isInterface {
			return returns
		}
	}
	if w.canFail(common) {
		return true // such as os.Open and net.Dial
	}
	getsInterface := slices.ContainsFunc(common.Args, func(arg ssa.Value) bool { return types.IsInterface(arg.Type()) })
	if !isInterface && !getsInterface && fromStandard(callee) && !convertsOnly(callee.Pkg) {
		return true // such as sql.Open: the object has its own connection
	}
	streams := common.Args
	if common.IsInvoke() {
		streams = append([]ssa.Value{common.Value}, streams...)
	}
	return slices.ContainsFunc(streams, func(arg ssa.Value) bool { return w.givesStream(arg) })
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

// madeHere is fails for a struct that the function makes. defaults tells the answer for a field without a value: the called function
// then uses an object of its own, as http.Client does. But a constructor of the library sets such a field later.
func (w *view) madeHere(object *ssa.Alloc, field, method string, defaults bool) bool {
	found := false
	for _, value := range assignedTo(object, field) {
		if field != "" || types.IsInterface(value.Type()) {
			if w.fails(value, "", method) {
				return true
			}
			found = true
		}
	}
	return defaults && !found && !w.f.r.standard()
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
		if !w.checked {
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
	if w.canFail(&call.Call) || fromStandard(call.Call.StaticCallee()) && givesObject(call) {
		return true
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
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value)
	visit = func(v ssa.Value) {
		if v == nil || seen[v] {
			return
		}
		seen[v] = true
		at := placeOf(v)
		switch x := at.base.(type) {
		case *ssa.Const, *ssa.Builtin, *ssa.Function:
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
			out = append(out, at)
			if outside(x) {
				return
			}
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
		default:
			out = append(out, at)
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
		return w.checked || w.asks(facts.FailureNeed{Kind: facts.NeedsFailure, Field: at.field, Method: "Err"}, x)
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

// convertsOnly reports whether the package only works with the data and the streams that it gets, as encoding/json does.
func convertsOnly(pkg *ssa.Package) bool {
	return pkg != nil && strings.HasPrefix(pkg.Pkg.Path(), "encoding/")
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
