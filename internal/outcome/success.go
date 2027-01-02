package outcome

import (
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// This file tells if a call can succeed. A program calls a function because the call can succeed. This is the rule for a function without
// source here, such as one of an interface or of the standard library. But some functions always give an error, or give one for the
// arguments of the call:
//
//	func check(strict bool) error {
//		if strict {
//			return errStrict
//		}
//		return nil
//	}
//
// Thus the code of the function must have a run that gives nil. A condition about data that the code does not know has each result. A
// condition about a constant, or about an object that the program makes, has a known one. For a doubt, the call does not succeed.

// The search has two parts. The first one is fast: it does not know the conditions on the way, and tells for each function which arguments a
// success needs. The second one knows the conditions, and runs only for the calls about which a rule asks.

// success tells what a run of a function that gives no error needs.
type success struct {
	needs    []facts.FailureNeed
	possible bool // the code has such a run
}

// usuallySucceeds reports whether the package is one whose functions succeed for the usual arguments: the standard library, or a package that
// calls the operating system. The search does not examine them.
func (f *failures) usuallySucceeds() bool { return f.r.standard() || callsSystem(f.r.pass.Pkg.Path()) }

// updateSuccess looks for a run of fn that gives no error, and reports whether it is new.
func (f *failures) updateSuccess(fn *ssa.Function) bool {
	if f.successes[fn].possible || f.usuallySucceeds() {
		return false
	}
	common := newAnswers()
	find := func(allows func(facts.FailureNeed) bool) bool {
		return (&runs{view: &view{f: f, fn: fn, depth: 1, allows: allows}, fn: fn, succeeds: true, answers: common}).
			reach(Place{fn.Blocks[0], 0}, before{}, nil, true)
	}
	found := success{possible: true}
	// Most functions need nothing. For the others, the second search finds the conditions that can be necessary.
	if !find(func(facts.FailureNeed) bool { return false }) {
		if !find(found.record) {
			return false
		}
		if len(found.needs) <= maxFailureNeeds {
			searches := 0
			found.needs = necessary(found.needs, func(needs []facts.FailureNeed) bool {
				searches++
				return len(needs) > 0 && searches <= maxFailureSearches &&
					find(func(need facts.FailureNeed) bool { return slices.Contains(needs, need) })
			})
		}
	}
	f.successes[fn] = found
	return true
}

// successOf returns the answer of the first search for fn. Each run of a function without a fact can succeed.
func (f *failures) successOf(fn *ssa.Function) success {
	if len(fn.Blocks) > 0 {
		return f.successes[fn]
	}
	var fact facts.SeldomSucceeds
	if obj := objectOf(fn); obj != nil && obj.Pkg() != f.r.pass.Pkg && f.r.pass.ImportObjectFact(obj, &fact) {
		return success{fact.Needs, !fact.Never}
	}
	return success{possible: true}
}

const maxFoundSuccess = 8 // stored answers of findSuccess for each key

type successKey struct {
	fn    *ssa.Function
	depth int
	exact bool
}

type foundSuccess struct {
	asked    map[facts.FailureNeed]bool
	succeeds bool
}

// findSuccess looks for a run of fn that surely gives no error, for a call in the view. allows tells which conditions the arguments fulfil.
func (w *view) findSuccess(fn *ssa.Function, allows func(need facts.FailureNeed) bool) bool {
	var key successKey
	var asked map[facts.FailureNeed]bool
	if w.f.isComplete() && len(w.refused) == 0 {
		key = successKey{fn, w.depth, w.exact}
		w.f.mu.Lock()
		entries := w.f.found[key]
		w.f.mu.Unlock()
		for _, known := range entries {
			if sameAnswers(known.asked, allows) {
				return known.succeeds
			}
		}
		asked = make(map[facts.FailureNeed]bool)
		allows = recordAnswers(asked, allows)
	}
	inner := &view{f: w.f, fn: fn, depth: w.depth + 1, exact: w.exact && w.depth < maxExactDepth, allows: allows, refused: w.refused}
	s := &runs{view: inner, fn: fn, succeeds: true}
	if w.exact && w.f.conditionsOf(fn) != separate {
		s.memory, s.places = w.f.r.memoryOf(fn, innerSearch), new(int)
		defer w.f.r.keepMemory(s.memory)
	}
	// Without an answer from the second search, the one from the first search counts.
	succeeds := s.reach(Place{fn.Blocks[0], 0}, before{}, nil, true) || s.limited
	if key.fn != nil {
		w.f.mu.Lock()
		if cur := w.f.found[key]; len(cur) < maxFoundSuccess {
			if w.f.found == nil {
				w.f.found = make(map[successKey][]foundSuccess)
			}
			w.f.found[key] = append(cur, foundSuccess{asked, succeeds})
		}
		w.f.mu.Unlock()
	}
	return succeeds
}

// givesNil reports whether ret can give no error, if the run gets to it by the step at and knows known at the start of the block.
func (s *runs) givesNil(ret *ssa.Return, at step, known *Known) bool {
	if len(ret.Results) == 0 {
		return false
	}
	v := ret.Results[len(ret.Results)-1]
	if load, ok := v.(*ssa.UnOp); ok && !s.keepsAfter(load.X, (*runs).isAvoidable) {
		return false
	}
	if s.memory != nil && known != nil {
		d := s.memory.atEnd(known, ret.Block())
		if a := d.isNil(d.term(v)); a != unknown {
			return a == yes
		}
	}
	return s.canBeNilAt(v, at, make(map[ssa.Value]bool))
}

// canBeNilAt reports whether the error v can be nil in a run that gets to the block of at by this step.
func (s *runs) canBeNilAt(v ssa.Value, at step, seen map[ssa.Value]bool) bool {
	if engine.IsNilConst(v) || seen[v] {
		return true // for a value that the search already examines, the other values tell
	}
	seen[v] = true
	if isNil, ok := s.testedAt(v, at.block); ok {
		return isNil
	}
	if other := s.valueAt(v, at); other != v {
		return s.canBeNilAt(other, at, seen)
	}
	switch x := v.(type) {
	case *ssa.Phi:
		for i, edge := range x.Edges {
			if !s.canBeNilAt(edge, step{block: x.Block().Preds[i]}, seen) {
				return false
			}
		}
		return true
	case *ssa.UnOp:
		if _, ok := x.X.(*ssa.Alloc); ok && x.Op == token.MUL {
			values, known := s.storedIn(x.X, x)
			some := false
			return !known || every(values, func(value ssa.Value) bool {
				canBeNil := s.canBeNilAt(value, step{block: x.Block()}, seen)
				some = some || canBeNil
				return canBeNil || s.isOnlyAfterFailure(value, x.X)
			}) && some
		}
	}
	return s.view.canBeNil(v)
}

// isOnlyAfterFailure reports whether the code stores v to the variable only if this one already has an error:
//
//	if err != nil {
//		err = wrap(err)
//	}
func (s *runs) isOnlyAfterFailure(v, variable ssa.Value) bool {
	return every(*variable.Referrers(), func(ref ssa.Instruction) bool {
		store, ok := ref.(*ssa.Store)
		return !ok || store.Val != v || slices.ContainsFunc(s.testsAround(store.Block()), func(known testResult) bool {
			load, ok := known.test.err.(*ssa.UnOp)
			return ok && load.X == variable && known.test.isNil && known.holds == (known.test.op == token.NEQ)
		})
	})
}

// testedAt returns the result of the nearest condition around the block b that compares the error v with nil.
func (s *runs) testedAt(v ssa.Value, b *ssa.BasicBlock) (isNil, ok bool) {
	for _, known := range s.testsAround(b) {
		if known.test.isNil && s.sameError(known.test.err, v) {
			return known.holds == (known.test.op == token.EQL), true
		}
	}
	return false, false
}

// isAvoidable reports whether a deferred function that stores to the variable of the result possibly keeps it nil: the value can be nil, or
// a condition prevents the store.
func (s *runs) isAvoidable(store *ssa.Store) bool {
	if s.canBeNilAt(store.Val, step{block: store.Block()}, make(map[ssa.Value]bool)) {
		return true
	}
	found := false
	engine.Conditions(store, func(branch *ssa.If, holds bool) {
		cond, holds := engine.PeelNot(branch.Cond, holds)
		test, ok := cond.(*ssa.BinOp)
		if !ok || !engine.IsNilConst(test.Y) || holds == (test.Op == token.EQL) {
			return
		}
		// The store needs a value that is not nil: the result, the error of a call, or the value of a panic.
		if load, ok := test.X.(*ssa.UnOp); ok && load.X == store.Addr {
			found = true
		} else if call, ok := test.X.(*ssa.Call); ok && isRecover(call) {
			found = true
		} else if isError(test.X.Type()) {
			found = found || s.canBeNilAt(test.X, step{block: branch.Block()}, make(map[ssa.Value]bool))
		}
	})
	return found
}

func isRecover(call *ssa.Call) bool {
	builtin, ok := call.Call.Value.(*ssa.Builtin)
	return ok && builtin.Name() == "recover"
}

// successKind is kindAt for a run that must give no error.
func (s *runs) successKind(branch *ssa.If, at step) (kind Kind, first, blocked int) {
	cond, holds := engine.PeelNot(branch.Cond, true)
	index := func(result bool) int {
		if result == holds {
			return 0
		}
		return 1
	}
	if test, ok := errorTestOf(cond); ok {
		v := s.valueAt(test.err, at)
		if engine.IsNilConst(v) && test.isNil {
			return Any, 0, index(test.op == token.NEQ)
		}
		if s.canBeNilAt(v, at, make(map[ssa.Value]bool)) || !test.isNil && s.isOther(test, at) {
			return First, index((test.op == token.EQL) == test.isNil), -1
		}
		return All, 0, -1
	}
	if s.view.sources != nil {
		kind, first = s.usualKind(branch, nil, question{})
		return kind, first, -1 // the walk then asks for the sources of the values
	}
	if test, ok := cond.(*ssa.BinOp); ok && (test.Op == token.EQL || test.Op == token.NEQ) {
		if values, compared := s.compare(test); compared {
			return chosenStep(values, index)
		}
	}
	if p, ok := cond.(*ssa.Parameter); ok {
		return chosenStep(s.isEqual(p, "true", "false"), index)
	}
	if values, compared := s.compareField(cond); compared {
		return chosenStep(values, index)
	}
	if result := emptyList(cond); result != unknown {
		return Any, 0, index(result == no)
	}
	known := !isSelected(cond) // the code tells the result
	if test, ok := cond.(*ssa.BinOp); ok {
		known = !isSelected(test.X) && !isSelected(test.Y)
	}
	for _, source := range s.sourcesOf(cond) {
		if s.undecided(source.base, source.field, make(map[ssa.Value]bool)) {
			known = false
		}
	}
	isCount := branch.Block().Succs[0].Comment == "rangeint.body"
	if i, ok := s.f.r.loopStep(branch); ok || isCount {
		if known {
			if list, empty := listOf(cond); list != nil && !s.isNotEmpty(list, empty) {
				if ok {
					return Ends, i, -1
				}
				return All, 0, -1 // the loop possibly does nothing
			}
			if isCount && !ok {
				return First, 0, -1
			}
			return Loop, i, -1
		}
		return Any, 0, -1
	}
	if known {
		return All, 0, -1
	}
	return Any, 0, -1
}

// emptyList returns the result of a condition that compares the length of an empty list, such as []error{}, with a constant.
func emptyList(cond ssa.Value) answer {
	test, ok := cond.(*ssa.BinOp)
	if !ok {
		return unknown
	}
	size, ok := test.X.(*ssa.Call)
	limit, ok2 := test.Y.(*ssa.Const)
	if !ok || !ok2 || limit.Value == nil || limit.Value.Kind() != constant.Int {
		return unknown
	}
	if builtin, ok := size.Call.Value.(*ssa.Builtin); !ok || builtin.Name() != "len" {
		return unknown
	}
	list := size.Call.Args[0]
	if slice, ok := list.(*ssa.Slice); ok {
		pointer, ok := slice.X.Type().Underlying().(*types.Pointer)
		if !ok {
			return unknown
		}
		if array, ok := pointer.Elem().Underlying().(*types.Array); !ok || array.Len() > 0 {
			return unknown
		}
	} else if !engine.IsNilConst(list) {
		return unknown
	}
	return answerOf(constant.Compare(constant.MakeInt64(0), test.Op, limit.Value))
}

// compareField returns the results of a condition that compares a field of a parameter with a constant. compared is false for a different
// condition.
func (s *runs) compareField(cond ssa.Value) (values results, compared bool) {
	v, value, other, inverse := cond, "true", "false", false
	if test, ok := cond.(*ssa.BinOp); ok {
		k, isConst := test.Y.(*ssa.Const)
		if !isConst || test.Op != token.EQL && test.Op != token.NEQ {
			return results{}, false
		}
		v, value, other, inverse = test.X, constantText(k), "", test.Op == token.NEQ
	}
	at := placeOf(v)
	p, ok := at.base.(*ssa.Parameter)
	load, isLoad := v.(*ssa.UnOp)
	if !ok || at.field == "" || !isLoad {
		return results{}, false
	}
	if field, ok := load.X.(*ssa.FieldAddr); !ok || placeOf(field.X) != (place{base: p}) {
		return results{}, false
	}
	need := facts.FailureNeed{Kind: facts.NeedsEqual, Field: at.field, Value: value}
	values.yes = s.asks(need, p)
	if need.Kind = facts.NeedsOther; other != "" {
		need.Kind, need.Value = facts.NeedsEqual, other
	}
	if values.no = s.asks(need, p); inverse {
		values.yes, values.no = values.no, values.yes
	}
	return values, true
}

// canSucceed reports whether the call can give no error.
func (w *view) canSucceed(call *ssa.CallCommon) bool {
	if w.refused[call] {
		return false
	}
	if !givesError(call.Signature()) || w.f.usuallySucceeds() {
		return true
	}
	if w.f.comesAfterEnd(call) {
		return false
	}
	if w.exact {
		return w.succeedsExactly(call)
	}
	at := successOfCall{call, w.fn, w.depth}
	known, ok := w.f.called[at]
	if !ok && w.f.isComplete() {
		return w.succeedsLater(call)
	}
	if !ok {
		w.f.called[at] = success{} // for a function that calls itself
		// The answer tells what the parameters of the function of the view must fulfil. Thus one search is sufficient for each call.
		around := &view{f: w.f, fn: w.fn, depth: w.depth, allows: known.record}
		if known.possible = around.examineSuccess(call); known.possible || w.f.isSettled {
			w.f.called[at] = known
		} else {
			delete(w.f.called, at) // a later answer can be different
		}
	}
	return known.possible && every(known.needs, w.allows)
}

// succeedsExactly is canSucceed for an exact view. The code can use an error more than one time, and then the search asks again about its call:
//
//	err = errors.Join(err, err)
//
// Without the earlier answers, the time doubles with each such statement.
func (w *view) succeedsExactly(call *ssa.CallCommon) bool {
	at := callAt{call, w.depth}
	can, ok := w.called[at]
	if ok {
		return can
	}
	if w.called == nil {
		w.called = make(map[callAt]bool)
		defer func() { w.called = nil }() // the next question can have different knowledge
	}
	can = w.examineSuccess(call)
	w.called[at] = can
	return can
}

// successOfCall is the question if a call can succeed. The function of the view is a part of it, because the needs of the answer are about the
// parameters of this function. A view without a function has no such needs, and its answer is wrong for a view that knows the arguments.
// The depth is a part of it, because the limit of the depth can decide the answer.
type successOfCall struct {
	call  *ssa.CallCommon
	fn    *ssa.Function
	depth int
}

// succeedsLater is canSucceed for a call about which no function asked in examine. Several rules can ask at the same time.
func (w *view) succeedsLater(call *ssa.CallCommon) bool {
	at := successOfCall{call, w.fn, w.depth}
	answer, ok := w.f.calledLater.Load(at)
	if !ok {
		var known success
		around := &view{f: w.f, fn: w.fn, depth: w.depth, allows: known.record}
		known.possible = around.examineSuccess(call)
		answer = known
		w.f.calledLater.Store(at, answer)
	}
	known := answer.(success)
	return known.possible && every(known.needs, w.allows)
}

// record adds a condition to the needs of k, and tells that the arguments fulfil it.
func (k *success) record(need facts.FailureNeed) bool {
	if !slices.Contains(k.needs, need) {
		k.needs = append(k.needs, need)
	}
	return true
}

// examineSuccess is canSucceed for a call without a known answer.
func (w *view) examineSuccess(call *ssa.CallCommon) bool {
	if _, _, ok := boundMethod(call.Value); ok {
		return w.valueSucceeds(call.Value, "", call.Args)
	}
	if callee := call.StaticCallee(); callee != nil {
		return w.functionSucceeds(callee, call.Args)
	}
	if engine.IsNilConst(call.Value) {
		return false // the call always panics
	}
	if !call.IsInvoke() {
		return w.valueSucceeds(call.Value, "", call.Args)
	}
	// The objects that the function assigns tell more than those of the complete program.
	if callees, known := w.f.methodsOf(call); known && len(w.f.r.inField(w.f.unchanged(call.Value))) == 0 {
		args := append([]ssa.Value{nil}, call.Args...)
		if !every(callees, func(fn *ssa.Function) bool { return w.functionSucceeds(fn, args) }) {
			return false
		}
	}
	return w.valueSucceeds(call.Value, call.Method.Name(), call.Args)
}

// valueSucceeds reports whether the function v, or the method with the name of the object v, can succeed. args are nil if they are not known.
func (w *view) valueSucceeds(v ssa.Value, method string, args []ssa.Value) bool {
	t := v.Type() // unchanged can give a value of a different type, without the method
	v = w.f.unchanged(v)
	if p, ok := v.(*ssa.Parameter); ok && w.fn != nil {
		// A field can have the parameter of a helper, which nobody knows.
		return p.Parent() != w.fn && p.Parent() != w.fn.Parent() || w.asks(facts.FailureNeed{Kind: facts.NeedsSuccess, Method: method}, p)
	}
	if _, isParam := types.Unalias(t).(*types.TypeParam); method != "" && !isParam && !types.IsInterface(t) {
		// The values of the field can have a type without the method.
		return w.functionSucceeds(methodOfType(w.f.r.prog.SSA.Pkg, t, method), append([]ssa.Value{v}, args...))
	}
	if values := w.f.r.inField(v); len(values) > 0 {
		if slices.Contains(w.fields, v) || len(w.fields) >= maxObjectDepth {
			return true // the field gets a function that uses it: the other values tell
		}
		called := w.called
		w.fields, w.called = append(w.fields, v), nil // an answer depends on the fields
		defer func() { w.fields, w.called = w.fields[:len(w.fields)-1], called }()
		return every(values, func(value ssa.Value) bool { return !isNilCallee(value) && w.valueSucceeds(value, method, args) })
	}
	if method != "" {
		if boxed, ok := v.(*ssa.MakeInterface); ok {
			v, t = boxed.X, boxed.X.Type()
		}
		// A generic function gets the object without an interface.
		return w.functionSucceeds(methodOfType(w.f.r.prog.SSA.Pkg, t, method), append([]ssa.Value{v}, args...))
	}
	if object, name, ok := boundMethod(v); ok {
		return w.valueSucceeds(object, name, args)
	}
	if load, ok := v.(*ssa.UnOp); ok {
		if variable, ok := load.X.(*ssa.Global); ok {
			return every(w.f.globals[place{base: variable}], func(value ssa.Value) bool { return w.functionSucceeds(engine.FuncValue(value), args) })
		}
	}
	return w.functionSucceeds(engine.FuncValue(v), args)
}

// isNilCallee reports whether v is a nil function or a nil interface. A call of it always panics.
func isNilCallee(v ssa.Value) bool {
	return engine.IsNilConst(v) && (isFunction(v.Type()) || types.IsInterface(v.Type()))
}

// argumentSucceeds is valueSucceeds for an argument of a call. A method can give itself to the function that it calls, thus this has a limit.
func (w *view) argumentSucceeds(v ssa.Value, method string) bool {
	if w.depth >= maxObjectDepth {
		return false
	}
	w.depth++
	defer func() { w.depth-- }()
	return w.valueSucceeds(v, method, nil)
}

// boundMethod returns the object and the name of the method value v, as in object.Close without a call.
func boundMethod(v ssa.Value) (object ssa.Value, name string, ok bool) {
	closure, ok := v.(*ssa.MakeClosure)
	if !ok {
		return nil, "", false
	}
	fn := closure.Fn.(*ssa.Function)
	if !strings.HasPrefix(fn.Synthetic, "bound method") {
		return nil, "", false
	}
	return closure.Bindings[0], fn.Object().Name(), true
}

// functionSucceeds reports whether fn can succeed with the arguments args. An argument that is nil is not known. The answer is true if fn is
// nil.
func (w *view) functionSucceeds(fn *ssa.Function, args []ssa.Value) bool {
	if fn == nil || !givesError(fn.Signature) {
		return true
	}
	if fromStandard(fn) {
		return w.libraryCallSucceeds(fn, args)
	}
	accepts := func(need facts.FailureNeed) bool {
		arg := argument(need.Param, fn, args)
		return arg == nil || w.accepts(arg, need)
	}
	known := w.f.successOf(fn)
	if !known.possible {
		return false
	}
	if every(known.needs, accepts) && (!w.exact || len(fn.Blocks) == 0 || w.isPossible(fn, known.needs)) {
		return true
	}
	// A different run possibly needs less.
	return len(fn.Blocks) > 0 && w.depth < maxObjectDepth && w.findSuccess(fn, accepts)
}

// isPossible reports whether the second search also finds a run of fn with the needs.
func (w *view) isPossible(fn *ssa.Function, needs []facts.FailureNeed) bool {
	if w.f.conditionsOf(fn) == separate {
		return true
	}
	at := successAt{fn, w.depth}
	known, ok := w.f.possible.Load(at)
	if !ok {
		known = w.findSuccess(fn, func(need facts.FailureNeed) bool { return slices.Contains(needs, need) })
		w.f.possible.Store(at, known)
	}
	return known.(bool)
}

// maxExactDepth is the number of functions that call each other for which the second search runs. Below, the first one tells.
const maxExactDepth = 2

type successAt struct {
	fn    *ssa.Function
	depth int
}

// libraryCallSucceeds is functionSucceeds for a function of the standard library.
func (w *view) libraryCallSucceeds(fn *ssa.Function, args []ssa.Value) bool {
	switch {
	case engine.SSAFuncIs(fn, "errors.New", "fmt.Errorf"):
		return false
	case engine.SSAFuncIs(fn, "errors.Join") && len(args) == 1:
		if slice, ok := args[0].(*ssa.Slice); ok {
			if array, ok := slice.X.(*ssa.Alloc); ok {
				return every(elementsOf(array), w.canBeNil)
			}
		}
		return true
	case w.exact && acceptsText(fn, args, engine.Origin) != Possible:
		return false
	}
	always := w.f.alwaysOf(fn)
	if always == nil {
		return true
	}
	arg := func(i int) ssa.Value {
		if i < 0 || i >= len(args) {
			return nil
		}
		return args[i]
	}
	return !always.ForAll() && every(always.Params, func(i int) bool { return arg(i) == nil || w.canBeNil(arg(i)) }) &&
		every(always.Nils, func(i int) bool { return arg(i) == nil || !engine.IsNilConst(engine.Origin(arg(i))) })
}

// canBeNil reports whether the error v can be nil.
func (w *view) canBeNil(v ssa.Value) bool {
	v = engine.LastValue(engine.Origin(v))
	if call := callOf(v); call != nil {
		return w.canSucceed(&call.Call)
	}
	switch x := v.(type) {
	case *ssa.MakeInterface:
		return false
	case *ssa.ChangeInterface:
		return w.canBeNil(x.X)
	case *ssa.Parameter:
		return w.accepts(x, facts.FailureNeed{Kind: facts.NeedsEqual, Value: noValue})
	case *ssa.UnOp:
		if variable, ok := x.X.(*ssa.Global); ok {
			// A package variable for an error usually has one, if the package does not assign nil to it.
			return slices.ContainsFunc(w.f.globals[place{base: variable}], func(value ssa.Value) bool {
				return value == nil || engine.IsNilConst(value)
			})
		}
	}
	return true
}

// accepts reports whether the argument v can fulfil the condition need of a run that succeeds.
func (w *view) accepts(v ssa.Value, need facts.FailureNeed) bool {
	if w.knows != nil {
		if a := w.knows(v, need); a != unknown {
			return a == yes
		}
	}
	switch need.Kind {
	case facts.NeedsSuccess:
		return w.argumentSucceeds(v, need.Method)
	case facts.NeedsFailure:
		return w.fails(v, need.Field, need.Method)
	}
	isEqual := need.Kind == facts.NeedsEqual
	v = w.f.unchanged(v)
	if need.Field != "" && need.Kind != facts.NeedsUnknown {
		if text, ok := fieldConstant(v, need.Field); ok {
			return (text == need.Value) == isEqual
		}
	}
	if k, ok := v.(*ssa.Const); ok && need.Kind != facts.NeedsUnknown {
		return (constantText(k) == need.Value) == isEqual
	}
	if p, ok := v.(*ssa.Parameter); ok && w.fn != nil {
		return w.asks(need, p)
	}
	if need.Kind != facts.NeedsUnknown && need.Value == noValue && need.Field == "" {
		if isError(v.Type()) {
			_, isParam := v.(*ssa.Parameter) // nobody knows this one
			return !isEqual || isParam || w.canBeNil(v)
		}
		switch v.(type) {
		case *ssa.Alloc, *ssa.MakeInterface, *ssa.MakeClosure, *ssa.Function, *ssa.FieldAddr, *ssa.IndexAddr, *ssa.Global,
			*ssa.MakeMap, *ssa.MakeChan, *ssa.MakeSlice:
			return !isEqual
		}
		return true
	}
	seen := make(map[ssa.Value]bool)
	if object, ok := v.(*ssa.Alloc); ok && need.Field != "" && !isFilledByCall(object, 1) {
		// The function that examines the field gets the object, but no other one does.
		return slices.ContainsFunc(slices.Concat(assignedTo(object, need.Field), storedTo(object)), func(value ssa.Value) bool {
			return w.undecided(value, "", seen)
		})
	}
	return w.undecided(v, need.Field, seen)
}

// fieldConstant returns the text of the constant in the field of an object that the function makes. ok is false if other code possibly
// changes the field, or if the value is not a constant.
func fieldConstant(v ssa.Value, field string) (text string, ok bool) {
	if load, isLoad := v.(*ssa.UnOp); isLoad && load.Op == token.MUL {
		v = load.X
	}
	if _, isConst := v.(*ssa.Const); isConst {
		return zeroField(v.Type(), field) // the zero value of a struct
	}
	object, ok := v.(*ssa.Alloc)
	if !ok || isFilledByCall(object, 1) || len(storedTo(object)) > 0 {
		return "", false
	}
	switch values := assignedTo(object, field); len(values) {
	case 0:
		return zeroField(object.Type().Underlying().(*types.Pointer).Elem(), field)
	case 1:
		if k, ok := values[0].(*ssa.Const); ok {
			return constantText(k), true
		}
	}
	return "", false
}

// zeroField returns the text of the zero value of the field of the struct t, if it is a constant.
func zeroField(t types.Type, field string) (text string, ok bool) {
	if object, ok := t.Underlying().(*types.Struct); ok {
		for variable := range object.Fields() {
			if variable.Name() == field {
				return zeroText(variable.Type())
			}
		}
	}
	return "", false
}

// zeroText returns the text of the zero value of the type t, if it is a constant.
func zeroText(t types.Type) (text string, ok bool) {
	basic, ok := t.Underlying().(*types.Basic)
	if !ok {
		_, isStruct := t.Underlying().(*types.Struct)
		return noValue, !isStruct
	}
	switch {
	case basic.Info()&types.IsBoolean != 0:
		return "false", true
	case basic.Info()&types.IsString != 0:
		return `""`, true
	}
	return "0", basic.Info()&types.IsNumeric != 0
}

// undecided reports whether the code does not tell the value v, or its field: the data come from a parameter, a call, or a variable that the
// code changes.
func (w *view) undecided(v ssa.Value, field string, seen map[ssa.Value]bool) bool {
	if v == nil {
		return true
	}
	if seen[v] {
		return false // the other values tell
	}
	seen[v] = true
	some := func(values ...ssa.Value) bool {
		return slices.ContainsFunc(values, func(v ssa.Value) bool { return w.undecided(v, "", seen) })
	}
	at := placeOf(v)
	if at.field == "" {
		at.field = field
	}
	switch x := at.base.(type) {
	case *ssa.Const, *ssa.Function, *ssa.MakeClosure, *ssa.Builtin, *ssa.MakeChan, *ssa.MakeSlice:
		return false
	case *ssa.Parameter:
		return w.fn == nil || w.asks(facts.FailureNeed{Kind: facts.NeedsUnknown, Field: at.field}, x)
	case *ssa.Global:
		return w.f.isChanged(x, at.field, func(value ssa.Value) bool { return some(value) })
	case *ssa.Alloc:
		if array, ok := x.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Array); ok && array != nil {
			return some(elementsOf(x)...)
		}
		return isFilledByCall(x, 0) || some(assignedTo(x, at.field)...) || some(storedTo(x)...)
	case *ssa.MakeMap:
		for _, ref := range *x.Referrers() {
			if update, ok := ref.(*ssa.MapUpdate); ok && some(update.Key, update.Value) {
				return true
			}
		}
		return false
	case *ssa.MakeInterface:
		return w.undecided(x.X, at.field, seen)
	case *ssa.Phi:
		return isSelected(x) || some(x.Edges...)
	case *ssa.BinOp:
		return some(x.X, x.Y)
	case *ssa.UnOp:
		return some(x.X)
	case *ssa.Lookup:
		return some(x.X, x.Index)
	case *ssa.Index:
		return some(x.X, x.Index)
	case *ssa.Next:
		return some(x.Iter.(*ssa.Range).X)
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok {
			return w.callUndecided(call, x.Index, seen)
		}
		return some(x.Tuple)
	case *ssa.Call:
		return w.callUndecided(x, 0, seen)
	}
	return true
}

// isSelected reports whether v has one of several values, and the way to its block selects the one. This is not true for the counter of a
// loop, which gets a new value in each iteration.
func isSelected(v ssa.Value) bool {
	phi, ok := v.(*ssa.Phi)
	if !ok {
		return false
	}
	startsLoop := slices.ContainsFunc(phi.Block().Preds, phi.Block().Dominates)
	keeps := slices.Contains(phi.Edges, v) // an iteration possibly does not change the value
	return slices.ContainsFunc(phi.Edges, func(edge ssa.Value) bool {
		k, ok := edge.(*ssa.Const)
		first, ok2 := phi.Edges[0].(*ssa.Const)
		if ok && ok2 {
			return constantText(k) != constantText(first)
		}
		if inner, ok := edge.(*ssa.Phi); startsLoop && !keeps {
			return ok && !slices.ContainsFunc(inner.Block().Preds, inner.Block().Dominates) && isSelected(inner)
		}
		return edge != phi.Edges[0] && edge != v
	})
}

// callUndecided reports whether the code does not tell the result of the call with the index.
func (w *view) callUndecided(call *ssa.Call, index int, seen map[ssa.Value]bool) bool {
	some := slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool { return w.undecided(arg, "", seen) })
	if _, ok := call.Call.Value.(*ssa.Builtin); ok {
		return some
	}
	callee := call.Call.StaticCallee()
	if callee == nil {
		return true
	}
	if len(callee.Blocks) == 0 {
		return some || callee.Pkg == nil || !slices.Contains(calculating, callee.Pkg.Pkg.Path())
	}
	if len(call.Call.Args) > 0 {
		return some
	}
	inner := &view{f: w.f}
	return slices.ContainsFunc(callee.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		return ok && b != callee.Recover && index < len(ret.Results) && inner.undecided(engine.ReturnedValue(ret, index), "", seen)
	})
}

// calculating are the packages of the standard library whose functions only calculate a result from their arguments.
var calculating = []string{
	"bytes", "cmp", "errors", "fmt", "maps", "math", "math/bits", "path", "path/filepath", "regexp", "slices", "strconv", "strings",
	"unicode", "unicode/utf8",
}

// isFilledByCall reports whether more than known calls get the address of the variable, and thus possibly change it.
func isFilledByCall(variable *ssa.Alloc, known int) bool {
	changes := func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.MakeInterface:
			return slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool { _, ok := use.(ssa.CallInstruction); return ok })
		case *ssa.Call:
			callee := x.Call.StaticCallee()
			return callee == nil || len(callee.Blocks) == 0 || slices.ContainsFunc(callee.Params, func(p *ssa.Parameter) bool {
				i := slices.Index(callee.Params, p)
				return i < len(x.Call.Args) && x.Call.Args[i] == variable && changesFields(p)
			})
		case *ssa.MakeClosure:
			return true
		}
		return false
	}
	calls := 0
	for _, ref := range *variable.Referrers() {
		if changes(ref) {
			calls++
		}
	}
	return calls > known
}

// changesFields reports whether the function possibly assigns to a part of the object of its parameter p.
func changesFields(p *ssa.Parameter) bool {
	return slices.ContainsFunc(*p.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.FieldAddr:
			return !engine.OnlyLoads(x)
		case *ssa.UnOp, *ssa.DebugRef, *ssa.BinOp:
			return false
		}
		return true
	})
}

// storedTo returns the values that the code stores to the variable.
func storedTo(variable *ssa.Alloc) []ssa.Value {
	var values []ssa.Value
	for _, ref := range *variable.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == variable {
			values = append(values, store.Val)
		}
	}
	return values
}

// isChanged reports whether the package variable, or its field, can have different values. undecided tells this for one value.
func (f *failures) isChanged(variable *ssa.Global, field string, undecided func(ssa.Value) bool) bool {
	if variable.Pkg != f.r.prog.SSA.Pkg || token.IsExported(variable.Name()) {
		return true // other code can change it
	}
	values := f.globals[place{variable, field}]
	if field != "" {
		values = slices.Concat(values, f.globals[place{base: variable}])
	}
	if slices.ContainsFunc(values, undecided) {
		return true
	}
	// A value that the program assigns later is a different one.
	return len(values) > 1 || len(values) == 1 && values[0].Parent() != variable.Pkg.Func("init")
}

// knowsArgument tells whether the argument v fulfils the condition need, if a condition of the way examined v. It returns unknown if the way
// knows nothing about v.
func (d *draft) knowsArgument(v ssa.Value, need facts.FailureNeed) answer {
	if _, ok := v.(*ssa.Const); ok || v.Parent() != nil && v.Parent() != d.fn {
		return unknown
	}
	t := d.term(v)
	if need.Kind == facts.NeedsEqual || need.Kind == facts.NeedsOther {
		if a := d.isConstant(t, v, need.Value); a != unknown {
			return answerOf((a == yes) == (need.Kind == facts.NeedsEqual))
		}
	}
	f, _ := d.facts.get(t)
	if need.Field != "" || need.Value == noValue || need.Kind == facts.NeedsFailure || need.Kind == facts.NeedsSuccess {
		f = fact{marked: f.marked} // a test for nil tells nothing about the data
	}
	if !f.empty() || need.Kind == facts.NeedsUnknown && need.Field == "" && d.isExamined(t, false) {
		return no
	}
	return unknown
}

// isConstant tells if the value v of the term t is equal to the constant with the text.
func (d *draft) isConstant(t int, v ssa.Value, text string) answer {
	if text == noValue {
		return d.isNil(t)
	}
	if isBool(v.Type()) {
		if a := d.answer(d.question(v)); a != unknown {
			return answerOf((a == yes) == (text == "true"))
		}
		return unknown
	}
	for _, c := range d.comparisons(t, nil) {
		if same := c.to.ExactString() == text; same || c.equal {
			return answerOf(same == c.equal)
		}
	}
	if value := constant.MakeFromLiteral(text, token.INT, 0); value.Kind() == constant.Int && isInteger(v.Type()) {
		if n, ok := constant.Int64Val(value); ok && len(d.numbers(t).and(numbers{{n, n}})) == 0 {
			return no
		}
	}
	return unknown
}

// This part tells if a call can fail with an error that a test does not find. The error must come from a failure outside of the program.
// Each error that the function wraps must also be a different one.

// differs reports whether the call can fail with an error for which none of the tests holds.
func (w *view) differs(call *ssa.CallCommon, tests []errorTest, seen map[ssa.Value]bool) bool {
	if !w.canFail(call) || w.depth >= maxObjectDepth {
		return false
	}
	if call.IsInvoke() {
		if boxed, ok := w.f.unchanged(call.Value).(*ssa.MakeInterface); ok {
			return w.functionDiffers(methodOf(boxed, call.Method.Name()), append([]ssa.Value{boxed.X}, call.Args...), tests, seen)
		}
		if callees, known := w.f.methodsOf(call); known {
			args := append([]ssa.Value{nil}, call.Args...)
			return every(callees, func(fn *ssa.Function) bool { return w.functionDiffers(fn, args, tests, seen) })
		}
		return true
	}
	callee := call.StaticCallee()
	if callee == nil {
		callee = engine.FuncValue(engine.Origin(call.Value))
	}
	return callee != nil && w.functionDiffers(callee, call.Args, tests, seen)
}

// functionDiffers is differs for a function that can fail with the arguments args. A failure of the system or of a server has many reasons,
// thus a function of the standard library also gives a different error. The search already looks at the values in seen: an argument in a loop
// can contain the result of this same call.
func (w *view) functionDiffers(fn *ssa.Function, args []ssa.Value, tests []errorTest, seen map[ssa.Value]bool) bool {
	if fn == nil || fromStandard(fn) {
		return fn != nil
	}
	if len(fn.Blocks) == 0 {
		var fact facts.CanFail
		obj := objectOf(fn)
		return obj != nil && w.f.r.pass.ImportObjectFact(obj, &fact) && !fact.OnlyNamed
	}
	ask := func(q argumentQuestion) bool {
		arg := argument(q.need.Param, fn, args)
		if q.differs {
			instr, ok := arg.(ssa.Instruction)
			return ok && (&runs{view: w, fn: arg.Parent(), excluded: tests}).differsAt(arg, step{block: instr.Block()}, maps.Clone(seen))
		}
		if arg == nil {
			return q.need.Kind == facts.NeedsUnknown || q.need.Kind == facts.NeedsOther
		}
		return w.fulfils(arg, q.need)
	}
	for _, known := range w.differences[fn] {
		if known.depth == w.depth && known.exact == w.exact && slices.Equal(known.tests, tests) && sameAnswers(known.asked, ask) {
			return known.differs
		}
	}
	if w.differences == nil {
		w.differences = make(map[*ssa.Function][]difference)
	}
	found := difference{tests: tests, depth: w.depth, exact: w.exact, asked: make(map[argumentQuestion]bool)}
	answer := recordAnswers(found.asked, ask)
	inner := &runs{view: &view{
		f: w.f, fn: fn, depth: w.depth + 1, exact: w.exact && w.depth < maxExactDepth, differences: w.differences,
		allows: func(need facts.FailureNeed) bool { return answer(argumentQuestion{need: need}) },
	}, fn: fn, excluded: tests}
	inner.argumentDiffers = func(p *ssa.Parameter) bool {
		return answer(argumentQuestion{facts.FailureNeed{Param: slices.Index(fn.Params, p)}, true})
	}
	if w.exact {
		found.differs = inner.canFail()
	} else {
		found.differs = inner.findFailure()
	}
	w.differences[fn] = append(w.differences[fn], found)
	return found.differs
}

// difference is an earlier answer of functionDiffers for a function. The answer depends on the arguments only through the questions that the
// search asked about them. Without the earlier answers, a function that calls itself n times needs n to the power of maxObjectDepth searches.
type difference struct {
	tests   []errorTest
	depth   int
	exact   bool
	asked   map[argumentQuestion]bool
	differs bool
}

// argumentQuestion is a question about the argument need.Param: does it fulfil need, or, if differs is true, does no test find this error?
type argumentQuestion struct {
	need    facts.FailureNeed
	differs bool
}

// sameAnswers reports whether ask gives the same answers as those in asked.
func sameAnswers[Q comparable](asked map[Q]bool, ask func(Q) bool) bool {
	for q, a := range asked {
		if ask(q) != a {
			return false
		}
	}
	return true
}

// recordAnswers returns a function that calls ask and keeps each answer in asked.
func recordAnswers[Q comparable](asked map[Q]bool, ask func(Q) bool) func(Q) bool {
	return func(q Q) bool {
		a, ok := asked[q]
		if !ok {
			a = ask(q)
			asked[q] = a
		}
		return a
	}
}

// givesOnlyNamed reports whether each failure that the code of fn shows has an error with a name, which a test can find.
func (f *failures) givesOnlyNamed(fn *ssa.Function) bool {
	if f.r.standard() {
		return false
	}
	w := &view{f: f, fn: fn, allows: func(facts.FailureNeed) bool { return true }}
	return !(&runs{view: w, fn: fn, excluded: []errorTest{{}}}).canFail()
}

// differsAt reports whether none of the excluded tests finds the error v, which is not nil, in a run that gets to the block of at
// by this step.
func (s *runs) differsAt(v ssa.Value, at step, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return true // the other values tell
	}
	seen[v] = true
	if other := s.valueAt(v, at); other != v {
		return s.differsAt(other, at, seen)
	}
	inner := func(v ssa.Value) bool { return s.differsAt(v, at, seen) }
	isExact := every(s.excluded, func(test errorTest) bool { return test.exact })
	if call := callOf(v); call != nil {
		callee := call.Call.StaticCallee()
		switch {
		case engine.SSAFuncIs(callee, "errors.New"):
			return true
		case engine.SSAFuncIs(callee, "fmt.Errorf", "errors.Join"):
			// The functions of package os do not look into these errors.
			return isExact || every(s.excluded, func(test errorTest) bool { return test.name != "" }) ||
				wrapsOnly(&call.Call, func(v ssa.Value) bool { return engine.IsNilConst(v) || inner(v) })
		}
		return s.view.differs(&call.Call, s.excluded, seen)
	}
	switch x := v.(type) {
	case *ssa.Phi:
		for i, edge := range x.Edges {
			if !s.differsAt(edge, step{block: x.Block().Preds[i]}, seen) {
				return false
			}
		}
		return true
	case *ssa.Parameter:
		return s.argumentDiffers != nil && s.argumentDiffers(x)
	case *ssa.UnOp:
		if variable, ok := x.X.(*ssa.Global); ok && x.Op == token.MUL {
			return every(s.excluded, func(test errorTest) bool { return s.f.isDifferent(variable, test) })
		}
		values, known := s.storedIn(x.X, x)
		return known && len(values) > 0 && every(values, inner)
	case *ssa.MakeInterface:
		if _, isNew := x.X.(*ssa.Alloc); !isNew {
			return false // two equal values are one error
		}
		if isExact {
			return true
		}
		if methodOf(x, "Is") != nil {
			return false
		}
		if wrapped := unwrapped(x); wrapped != nil {
			return inner(wrapped)
		}
		return methodOf(x, "Unwrap") == nil
	}
	return false
}

// wrapsOnly reports whether differs is true for each error that errors.Is finds in the result of the call of fmt.Errorf or errors.Join. A
// format that the search does not know possibly wraps each argument.
func wrapsOnly(call *ssa.CallCommon, differs func(ssa.Value) bool) bool {
	if len(call.Args) == 2 {
		format, ok := call.Args[0].(*ssa.Const)
		if !ok {
			return false
		}
		text := constant.StringVal(format.Value)
		wraps := false
		for i, part := range strings.Split(strings.ReplaceAll(text, "%%", ""), "%") {
			// A verb with an index, or with * for its width, takes an argument in a different order.
			verb := strings.TrimLeft(part, "+-# 0123456789.[]*")
			wraps = wraps || i > 0 && strings.HasPrefix(verb, "w")
		}
		if !wraps {
			return true
		}
	}
	wrapped := wrappedArguments(call)
	return len(wrapped) > 0 && every(wrapped, differs)
}

// wrappedArguments returns the errors that errors.Is finds in the result of a call of fmt.Errorf or errors.Join. Only the verb %w of a
// constant format wraps an argument.
func wrappedArguments(call *ssa.CallCommon) []ssa.Value {
	slice, ok := call.Args[len(call.Args)-1].(*ssa.Slice)
	if !ok {
		return nil
	}
	array, ok := slice.X.(*ssa.Alloc)
	if !ok {
		return nil
	}
	if len(call.Args) == 1 {
		return elementsOf(array)
	}
	format, ok := call.Args[0].(*ssa.Const)
	if !ok {
		return nil
	}
	var args []ssa.Value
	for _, i := range wrappedIndexes(constant.StringVal(format.Value)) {
		if value := elementAt(array, i); value != nil {
			args = append(args, value)
		}
	}
	return args
}

// wrappedIndexes returns the indexes of the arguments that the format wraps with %w. A format with other than simple verbs and flags, such
// as one with the index of an argument, gives none.
func wrappedIndexes(format string) []int {
	var indexes []int
	arg := 0
	for {
		_, after, found := strings.Cut(format, "%")
		if !found {
			return indexes
		}
		verb := strings.TrimLeft(after, "+-# 0123456789.")
		if verb == "" || verb[0] == '[' || verb[0] == '*' {
			return nil
		}
		format = verb[1:]
		if verb[0] == '%' {
			continue
		}
		if verb[0] == 'w' {
			indexes = append(indexes, arg)
		}
		arg++
	}
}

// elementAt returns the value that the code assigns to the element of an array, or nil if it does not assign exactly one.
func elementAt(array *ssa.Alloc, index int) ssa.Value {
	var found ssa.Value
	for _, ref := range *array.Referrers() {
		element, ok := ref.(*ssa.IndexAddr)
		if !ok {
			continue
		}
		if k, ok := element.Index.(*ssa.Const); !ok || k.Int64() != int64(index) {
			continue
		}
		for _, use := range *element.Referrers() {
			if store, ok := use.(*ssa.Store); ok && store.Addr == element {
				if found != nil {
					return nil
				}
				found = store.Val
			}
		}
	}
	if change, ok := found.(*ssa.ChangeInterface); ok {
		return change.X
	}
	return found
}

// unwrapped returns the error that a new error contains, such as the field Err of &fs.PathError{Err: err}. It returns nil if the code does not show that the method Unwrap gives this error.
func unwrapped(boxed *ssa.MakeInterface) ssa.Value {
	object, ok := boxed.X.(*ssa.Alloc)
	if load, isLoad := boxed.X.(*ssa.UnOp); isLoad {
		object, ok = load.X.(*ssa.Alloc)
	}
	if !ok {
		return nil
	}
	method := methodOf(boxed, "Unwrap")
	if method == nil {
		return nil
	}
	name := errorFieldOf(object.Type().(*types.Pointer).Elem())
	if len(method.Blocks) > 0 {
		name = ""
		for _, b := range method.Blocks {
			if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && b != method.Recover && len(ret.Results) == 1 {
				at := placeOf(ret.Results[0])
				if !slices.Contains(method.Params, parameterAt(place{base: at.base})) || name != "" && name != at.field {
					return nil
				}
				name = at.field
			}
		}
	}
	if name == "" {
		return nil
	}
	values := assignedTo(object, name)
	if len(values) != 1 || !isError(values[0].Type()) {
		return nil
	}
	return values[0]
}

// errorFieldOf returns the name of the only field with an error of a struct, or "".
func errorFieldOf(t types.Type) string {
	object, ok := t.Underlying().(*types.Struct)
	if !ok {
		return ""
	}
	name := ""
	for field := range object.Fields() {
		if isError(field.Type()) {
			if name != "" {
				return ""
			}
			name = field.Name()
		}
	}
	return name
}

// isDifferent reports whether the test surely does not find the error in the package variable.
func (f *failures) isDifferent(variable *ssa.Global, test errorTest) bool {
	target := test.variable
	if test.name != "" {
		return f.isLibraryError(variable) && errorName(variable) != "Err"+strings.TrimPrefix(test.name, "Is") // such as os.IsNotExist
	}
	if load, ok := test.target.(*ssa.UnOp); ok && target == nil {
		target, _ = load.X.(*ssa.Global)
	}
	if target == nil || target == variable {
		return false
	}
	if f.isLibraryError(variable) && f.isLibraryError(target) {
		return variable.Name() != target.Name() // some packages have a different variable for one error, such as os.ErrNotExist
	}
	return (f.isLibraryError(variable) || f.r.makesError(variable)) && (f.isLibraryError(target) || f.r.makesError(target))
}

func (f *failures) isLibraryError(variable *ssa.Global) bool {
	return engine.IsStdlibPkg(variable.Pkg.Pkg.Path()) && f.hasError(variable)
}

// sidesOf returns the results fails and other of errorSides for one test. d has what the way knows, or is nil.
func (r *Results) sidesOf(d *draft, test errorTest) (fails, other bool) {
	if d != nil && d.purpose >= briefSearch {
		if call := callOf(engine.LastValue(test.err)); call == nil || call.Call.StaticCallee() == nil || len(call.Call.StaticCallee().Blocks) > 0 {
			return false, false
		}
	}
	fails = test.isNil && r.failures.isOpen(test.err, make(map[ssa.Value]bool))
	return fails, r.failures.isOther(d, test.err, test, make(map[ssa.Value]bool))
}

// isOther is the result other of sidesOf for the error v.
func (f *failures) isOther(d *draft, v ssa.Value, test errorTest, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return true
	}
	seen[v] = true
	v = engine.LastValue(v)
	if call := callOf(v); call != nil {
		tests := []errorTest{test}
		canBeNil := true
		if d != nil {
			canBeNil = d.isNil(d.term(v)) != no
			tests = append(tests, d.excludedErrors(d.term(v))...)
		}
		return canBeNil && f.succeedsAfter(d, &call.Call) || !test.isNil && f.askAfter(d).differs(&call.Call, tests, make(map[ssa.Value]bool))
	}
	switch x := v.(type) {
	case *ssa.Phi:
		return every(x.Edges, func(edge ssa.Value) bool { return f.isOther(d, edge, test, seen) })
	case *ssa.UnOp:
		if variable, ok := x.X.(*ssa.Alloc); ok && x.Op == token.MUL {
			values, _ := valuesOf(variable)
			return every(values, func(v ssa.Value) bool { return f.isOther(d, v, test, seen) })
		}
	}
	return false
}

// askAfter is ask for a call after a way that knows d, or nil.
func (f *failures) askAfter(d *draft) *view {
	w := f.ask()
	w.exact = w.exact && (d == nil || d.purpose != innerSearch)
	return w
}

// succeedsAfter reports whether the call can succeed after a way that knows d, or nil.
func (f *failures) succeedsAfter(d *draft, call *ssa.CallCommon) bool {
	if d != nil && d.purpose == innerSearch {
		return f.askAfter(d).canSucceed(call)
	}
	can, ok := f.succeeding.Load(call)
	if !ok {
		can = f.ask().canSucceed(call)
		f.succeeding.Store(call, can)
	}
	if !can.(bool) || d == nil || !d.isExaminedBefore(call) {
		return can.(bool)
	}
	w := f.ask()
	w.knows = d.knowsArgument
	return w.canSucceed(call)
}

// isExaminedBefore reports whether a condition of the way examined an argument of the call.
func (d *draft) isExaminedBefore(call *ssa.CallCommon) bool {
	examined := func(v ssa.Value) bool {
		_, isConst := v.(*ssa.Const)
		return !isConst && (v.Parent() == nil || v.Parent() == d.fn) && d.isExamined(d.term(v), true)
	}
	return slices.ContainsFunc(call.Args, examined) || examined(call.Value)
}

// excludedErrors returns the tests that did not find the error in the term t on the way.
func (d *draft) excludedErrors(t int) []errorTest {
	var tests []errorTest
	for other, f := range d.facts.all() {
		if key := d.terms[other].key; key.a == t && f.truth == no {
			if test, ok := d.errorTestOf(key); ok {
				tests = append(tests, test)
			}
		}
	}
	return tests
}
