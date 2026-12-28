package outcome

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the values that a place has at a load in one run. The usual search for sources looks at each store of the program to a field. This
// is right for two goroutines, but one run has one object, and an order of its calls:
//
//	s := &server{}       // no other object counts
//	s.start()            // sets s.ready
//	err := s.serve()     // fails if s.ready is false
//
// Thus an exact search follows the object through the calls to the code that made it. If it is an object from outside, no code between the start
// of the run and the load may change the place.

// held is a value that a place can have. v is its value in the function that has the calls, and the run uses it there at the instruction at.
type held struct {
	v     ssa.Value
	at    ssa.Instruction
	calls *stack
}

// tracing tells what a search for the values of a place found.
type tracing int

const (
	unclearObject tracing = iota
	otherObject           // the object is older than the run, and the run does not change the place
	ownObject             // the run made the object: the values are complete
)

// maxTraced is the number of values that a tracer examines.
const maxTraced = 32

type tracer struct {
	s      *sources
	values []held
	steps  int
}

// valuesAt returns the values that the load can give.
func (s *sources) valuesAt(load *ssa.UnOp) ([]held, tracing) {
	t := &tracer{s: s}
	kind := t.address(load.X, nil, load, s.calls)
	return t.values, kind
}

// address finds the values in the part with the path of the object at addr, at the instruction at.
func (t *tracer) address(addr ssa.Value, path []int, at ssa.Instruction, calls *stack) tracing {
	place := placeAt(addr)
	if place == nil {
		return unclearObject
	}
	for {
		if t.steps++; t.steps > maxTraced {
			return unclearObject
		}
		switch x := addr.(type) {
		case *ssa.FieldAddr:
			addr, path = x.X, append([]int{x.Field}, path...)
			continue
		case *ssa.Alloc, *ssa.Extract, *ssa.Call:
			if call, _ := resultOf(x); call != nil && !t.s.isOwnCall(call) {
				break // an object from outside
			}
			if x.(ssa.Instruction).Parent() != at.Parent() {
				return unclearObject
			}
			return t.stored(x, path, at, calls)
		case *ssa.Global:
		case *ssa.Parameter:
			if calls != nil && calls.call != nil && calls.fn == x.Parent() {
				arg := argumentOf(calls.call, x)
				if arg == nil || t.s.changesBefore(place, at) {
					return unclearObject
				}
				addr, at, calls = arg, calls.call, calls.up
				continue
			}
		case *ssa.FreeVar:
			bound, ok := engine.CapturedValue(x)
			if !ok || calls == nil || calls.up == nil || calls.call == nil || calls.up.fn != x.Parent().Parent() || t.s.changesBefore(place, at) {
				return unclearObject
			}
			addr, at, calls = bound, calls.call, calls.up
			continue
		case *ssa.UnOp:
			if x.Op != token.MUL {
				return unclearObject
			}
			if only, ok := engine.SoleValue(x.X); ok {
				addr = only
				continue
			}
			inner := &tracer{s: t.s, steps: t.steps}
			switch inner.address(x.X, nil, x, calls) {
			case unclearObject:
				return unclearObject
			case ownObject:
				if len(inner.values) != 1 || inner.values[0].at.Parent() != at.Parent() {
					return unclearObject
				}
				addr, t.steps = inner.values[0].v, inner.steps
				continue
			}
		default:
			return unclearObject
		}
		// The object is older than the run.
		for t.s.unchangedBefore(place, at) {
			if calls == nil || calls.call == nil {
				return otherObject
			}
			at, calls = calls.call, calls.up
		}
		return unclearObject
	}
}

// resultOf returns the call that gives v, and the index of the result. call is nil if v is not the result of a call.
func resultOf(v ssa.Value) (call *ssa.Call, index int) {
	if x, ok := v.(*ssa.Extract); ok {
		v, index = x.Tuple, x.Index
	}
	call, _ = v.(*ssa.Call)
	return call, index
}

// isOwnCall reports whether the call runs a function of the package.
func (s *sources) isOwnCall(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	return callee == nil || engine.Declared(callee).Package() == s.r.prog.SSA.Pkg || callee.Parent() != nil
}

// stored finds the values in an object that the function of at made.
func (t *tracer) stored(object ssa.Value, path []int, at ssa.Instruction, calls *stack) tracing {
	stores, known := storesOf(object, path, 0)
	if !known {
		return unclearObject
	}
	in := t.s.inside(calls)
	last := lastBefore(stores, at)
	if len(last) == 0 {
		if _, isNew := object.(*ssa.Alloc); !isNew {
			return unclearObject
		}
		zero := zeroAt(object.Type(), path)
		if zero == nil {
			return unclearObject
		}
		t.values = append(t.values, held{zero, at, calls})
		return ownObject
	}
	for _, store := range last {
		if !in.gives(selection{store: store, stores: stores}, at, nil) {
			return unclearObject
		}
		frame := calls
		for _, call := range store.calls {
			next, ok := in.inside(frame).enter(call, engine.FuncValue(call.Call.Value))
			if !ok {
				return unclearObject
			}
			frame = next
		}
		if !t.part(store.value, store.path, store.store, frame) {
			return unclearObject
		}
	}
	return ownObject
}

// part finds the values in the part with the path of the struct v, or v itself if the path is empty.
func (t *tracer) part(v ssa.Value, path []int, at ssa.Instruction, calls *stack) bool {
	for len(path) > 0 {
		if t.steps++; t.steps > maxTraced {
			return false
		}
		switch x := v.(type) {
		case *ssa.Const:
			zero := zeroIn(x.Type(), path)
			if zero == nil {
				return false
			}
			t.values = append(t.values, held{zero, at, calls})
			return true
		case *ssa.Field:
			v, path = x.X, append([]int{x.Field}, path...)
			continue
		case *ssa.Parameter:
			if calls != nil && calls.call != nil && calls.fn == x.Parent() {
				if v = argumentOf(calls.call, x); v == nil {
					return false
				}
				at, calls = calls.call, calls.up
				continue
			}
		case *ssa.UnOp:
			if x.Op == token.MUL {
				return t.addressOf(x.X, path, x, calls)
			}
		}
		// A complete struct from outside: each of its fields can have each value.
		if !in(t.s, calls, func() bool { return t.s.outside(v) }) {
			return false
		}
		break
	}
	t.values = append(t.values, held{v, at, calls})
	return true
}

func (t *tracer) addressOf(addr ssa.Value, path []int, at ssa.Instruction, calls *stack) bool {
	object, inObject := objectAt(addr, path)
	return object != nil && object.(ssa.Instruction).Parent() == at.Parent() && t.stored(object, inObject, at, calls) == ownObject
}

// zeroAt returns the zero value of the part with the path of the object with the pointer type t.
func zeroAt(t types.Type, path []int) *ssa.Const { return zeroIn(engine.Deref(t), path) }

func zeroIn(t types.Type, path []int) *ssa.Const {
	for _, i := range path {
		object, ok := t.Underlying().(*types.Struct)
		if !ok {
			return nil
		}
		t = object.Field(i).Type()
	}
	return zeroValue(t)
}

// unchangedBefore reports whether no code of the function of at changes the place before at.
func (s *sources) unchangedBefore(place any, at ssa.Instruction) bool {
	return !s.changesBefore(place, at)
}

func (s *sources) changesBefore(place any, at ssa.Instruction) bool {
	return engine.AnyInstr(at.Parent(), func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Store:
			return isPartOf(placeAt(x.Addr), place) && comesBefore(x, at)
		case *ssa.MapUpdate:
			return loadedPlace(x.Map) == place && comesBefore(x, at)
		case *ssa.Call:
			return instr != at && comesBefore(x, at) && s.changes(x, place)
		}
		return false
	})
}

// isPartOf reports whether a store to the place at changes the place.
func isPartOf(at, place any) bool { return at != nil && at == place }

// changes reports whether the call possibly changes the place.
func (s *sources) changes(call *ssa.Call, place any) bool {
	return possiblyRuns(&call.Call, s.r.changersOf(place))
}

// possiblyRuns reports whether the call possibly runs one of the functions, which also has the callers of each one.
func possiblyRuns(call *ssa.CallCommon, fns map[*ssa.Function]bool) bool {
	if len(fns) == 0 {
		return false
	}
	if _, ok := call.Value.(*ssa.Builtin); ok {
		return false
	}
	if callee := call.StaticCallee(); callee != nil {
		if fns[engine.Declared(engine.MethodOf(callee))] {
			return true
		}
		// A different function can call a function value that it gets.
		return slices.ContainsFunc(call.Args, func(arg ssa.Value) bool {
			fn := engine.FuncValue(arg)
			return fn != nil && fns[engine.Declared(engine.MethodOf(fn))]
		})
	}
	key := dynamicKey(call)
	for fn := range fns {
		if call.IsInvoke() && fn.Name() == key || !call.IsInvoke() && (signatureKey(fn.Signature) == key || isExpression(fn, call.Signature())) {
			return true
		}
	}
	return false
}

// isExpression reports whether a function value with the signature can be the method expression of fn, such as (*Cfg).enable.
func isExpression(fn *ssa.Function, sig *types.Signature) bool {
	recv := fn.Signature.Recv()
	return recv != nil && sig.Params().Len() == fn.Signature.Params().Len()+1 && types.Identical(sig.Params().At(0).Type(), recv.Type())
}

// changersOf returns the functions of the package that change the place, or that call such a function.
func (r *Results) changersOf(place any) map[*ssa.Function]bool {
	if known, ok := r.changers.Load(place); ok {
		return known.(map[*ssa.Function]bool)
	}
	var fns []*ssa.Function
	u := r.uses()
	for _, store := range u.stores[place] {
		fns = append(fns, store.Parent())
	}
	for _, put := range u.puts[place] {
		fns = append(fns, put.Parent())
	}
	for _, call := range u.atomics[place] {
		fns = append(fns, call.Parent())
	}
	changers := r.withCallers(fns)
	r.changers.Store(place, changers)
	return changers
}

// withCallers returns the functions, and all functions of the package that possibly run one of them.
func (r *Results) withCallers(work []*ssa.Function) map[*ssa.Function]bool {
	all := make(map[*ssa.Function]bool)
	for len(work) > 0 {
		fn := work[len(work)-1]
		work = work[:len(work)-1]
		if !all[fn] {
			all[fn] = true
			work = append(work, r.callersOf(fn)...)
		}
	}
	return all
}

// callersOf returns the functions with a call that possibly runs fn. A function that uses fn as a value, such as one with a literal, possibly
// runs it, or gives it to other code that runs it at once. For a call of a function value from a field, see changes.
func (r *Results) callersOf(fn *ssa.Function) []*ssa.Function {
	r.callersOnce.Do(func() {
		r.callers, r.dynamic = make(map[*ssa.Function][]*ssa.Function), make(map[string][]*ssa.Function)
		var operands []*ssa.Value // memory that the instructions share
		for _, caller := range r.prog.Funcs {
			engine.AnyInstr(caller, func(instr ssa.Instruction) bool {
				if call, ok := instr.(ssa.CallInstruction); ok {
					for _, callee := range r.prog.Callees(call) {
						r.callers[callee] = append(r.callers[callee], caller)
					}
					if call.Common().StaticCallee() == nil {
						key := dynamicKey(call.Common())
						r.dynamic[key] = append(r.dynamic[key], caller)
					}
				}
				operands = instr.Operands(operands[:0])
				for _, op := range operands {
					if used, ok := (*op).(*ssa.Function); ok {
						used = engine.Declared(engine.MethodOf(used))
						r.callers[used] = append(r.callers[used], caller)
					}
				}
				return false
			})
		}
	})
	callers := r.callers[fn]
	if obj, ok := fn.Object().(*types.Func); ok && obj.Signature().Recv() != nil {
		callers = slices.Concat(callers, r.dynamic[obj.Name()])
	}
	return slices.Concat(callers, r.dynamic[signatureKey(fn.Signature)])
}

// dynamicKey returns the name of the method that the call of an interface runs, or the signature of the function value.
func dynamicKey(call *ssa.CallCommon) string {
	if call.IsInvoke() {
		return call.Method.Name()
	}
	return signatureKey(call.Signature())
}

// signatureKey returns the types of the parameters and the results, which are the same for a method value.
func signatureKey(sig *types.Signature) string {
	return types.TypeString(types.NewSignatureType(nil, nil, nil, sig.Params(), sig.Results(), sig.Variadic()), nil)
}

// narrow adds to want what the conditions around the instruction at tell about v. ok is false if a condition reads the same state, but the
// search does not know what it tells about v. If v reads a variable that a function literal captures, the conditions around the literal count too:
//
//	if n != 7 {
//		go func() { use(n) }() // n is not 7
//	}
func (s *sources) narrow(v ssa.Value, at ssa.Instruction, want []test) (all []test, ok bool) {
	all, ok = want, true
	if _, isConst := v.(*ssa.Const); isConst || at == nil {
		return all, true
	}
	origins := s.originsOf(v)
	examine := func(branch *ssa.If, holds bool) {
		if _, list := iterationOf(branch.Cond); list != nil {
			return // a loop that starts an iteration tells nothing about the element
		}
		if s.isOutsideSuccess(branch.Cond, holds) || s.isNoted(v, branch.Cond, holds) {
			return
		}
		if other, known, isTest := testOf(branch.Cond, holds); isTest && sameExpression(other, v) {
			all = append(slices.Clip(all), known...)
		} else if isTest && isElementOf(v, other) && fitsAll(known, 1) || s.isAnswer(branch.Cond, holds, v, want) {
			return
		} else if share(origins, s.originsOf(branch.Cond)) {
			ok = false
		}
	}
	engine.Conditions(at, examine)
	for literal := literalOf(at.Parent()); literal != nil && ok; literal = literalOf(literal.Parent()) {
		// A field can change before the literal runs, thus only local variables count.
		origins = slices.DeleteFunc(slices.Clone(origins), func(origin any) bool {
			variable, isLocal := origin.(*ssa.Alloc)
			return !isLocal || variable.Parent() == literal.Fn
		})
		if len(origins) == 0 {
			break
		}
		engine.Conditions(literal, func(branch *ssa.If, holds bool) {
			if share(origins, s.originsOf(branch.Cond)) {
				examine(branch, holds)
			}
		})
	}
	return all, ok
}

// literalOf returns the instruction that makes the function literal fn, or nil if fn is a different function or captures no variable.
func literalOf(fn *ssa.Function) *ssa.MakeClosure {
	if refs := fn.Referrers(); refs != nil {
		for _, ref := range *refs {
			if literal, ok := ref.(*ssa.MakeClosure); ok && literal.Fn == fn {
				return literal
			}
		}
	}
	return nil
}

// successAround returns the call that gives v, if a condition around the instruction at tells that it gave no error, and if it runs a function of
// the package. Otherwise, the result is nil.
func (s *sources) successAround(v ssa.Value, at ssa.Instruction) *ssa.Call {
	call, index := resultOf(v)
	if call == nil || at == nil || !givesError(call.Call.Signature()) || len(s.calleesOf(call)) == 0 {
		return nil
	}
	succeeds := false
	engine.Conditions(at, func(branch *ssa.If, holds bool) { succeeds = succeeds || isSuccessOf(call, branch.Cond, holds) })
	if !succeeds || index == call.Call.Signature().Results().Len()-1 {
		return nil
	}
	return call
}

// isNoted reports whether cond, with the given result, tells only what earlier already has about the call that gives v.
func (s *sources) isNoted(v, cond ssa.Value, holds bool) bool {
	call, index := resultOf(v)
	return call != nil && isSuccessOf(call, cond, holds) && len(s.siblings(call, index)) > 0
}

// isSuccessOf reports whether cond, with the given result, tells that the call gave no error.
func isSuccessOf(call *ssa.Call, cond ssa.Value, holds bool) bool {
	cond, holds = engine.PeelNot(cond, holds)
	test, ok := errorTestOf(cond)
	return ok && test.isNil && holds == (test.op == token.EQL) && callOf(lastValue(test.err)) == call
}

// isOutsideSuccess reports whether cond, with the given result, tells only that a function of another package gave no error. Its other results can
// then have each value. This is not so for a number: n, err := io.ReadFull(r, buf) gives an error if n is not len(buf).
func (s *sources) isOutsideSuccess(cond ssa.Value, holds bool) bool {
	cond, holds = engine.PeelNot(cond, holds)
	test, ok := errorTestOf(cond)
	if !ok || !test.isNil || holds != (test.op == token.EQL) {
		return false
	}
	return s.isFreeSuccess(callOf(lastValue(test.err)))
}

// isFreeSuccess reports whether the call, or nil, runs a function of another package whose results can have each value if the error is nil.
func (s *sources) isFreeSuccess(call *ssa.Call) bool {
	if call == nil || call.Call.StaticCallee() == nil || s.isOwnCall(call) {
		return false
	}
	results := call.Call.Signature().Results()
	for i := range results.Len() {
		if isInteger(results.At(i).Type()) {
			return engine.CalleeOf(&call.Call).Pkg().Path() == "strconv"
		}
	}
	return true
}

// narrowNow is narrow for the conditions around h.at, and for those around the place that the run gets to later, with the question: the call
// that leads from the function of h to the code that reads the value.
func (s *sources) narrowNow(h held, want []test) (all []test, ok bool) {
	if all, ok = s.narrow(h.v, h.at, want); !ok {
		return nil, false
	}
	for now := s.now; now != nil && now.call != nil; now = now.up {
		if now.up == h.calls && ssa.Instruction(now.call) != h.at && h.v.Parent() == now.call.Parent() {
			return s.narrow(h.v, now.call, all)
		}
	}
	return all, true
}

// valueOfHeld is value for a value that the run uses at an instruction. In an exact search, the conditions around the instruction also count, and
// the answer Impossible needs that they do not cause it.
func (s *sources) valueOfHeld(h held, want []test) source {
	defer func(before []sibling) { s.earlier = before }(s.earlier)
	return in(s, h.calls, func() source {
		if call := s.successAround(h.v, h.at); call != nil {
			// One run of the function must give both results.
			s.earlier = append(slices.Clip(s.earlier), sibling{call, call.Call.Signature().Results().Len() - 1, []test{{op: token.EQL}}})
		}
		if !s.exact {
			return s.value(h.v, want)
		}
		all, ok := s.narrowNow(h, want)
		if !ok {
			return give(Unclear)
		}
		found := s.value(h.v, all)
		if (len(all) > len(want) || len(s.earlier) > 0) && found.can == Impossible && s.valueAlone(h.v, want).can != Impossible {
			return give(Unclear)
		}
		return found
	})
}

// valueAlone is value without what the way knows about the other results of a call.
func (s *sources) valueAlone(v ssa.Value, want []test) source {
	defer func(before []sibling) { s.earlier = before }(s.earlier)
	s.earlier = nil
	return s.value(v, want)
}

// loadOf is load for an exact search. ok is false if the object is older than the run: then, the usual search knows the values.
func (s *sources) loadOf(x *ssa.UnOp, want []test) (found source, ok bool) {
	values, kind := s.valuesAt(x)
	switch kind {
	case otherObject:
		return source{}, false
	case unclearObject:
		return give(Unclear), true
	}
	found = give(Impossible)
	for _, h := range values {
		found = found.or(s.valueOfHeld(h, want))
	}
	return found, true
}

// isExact reports whether the exact search knows the place at addr: a field, or a package variable.
func isExact(addr ssa.Value) bool {
	switch x := addr.(type) {
	case *ssa.FieldAddr:
		return !isRequest(x.X.Type())
	case *ssa.Global:
		return true
	}
	return false
}

// examinesElement reports whether one of the values is an element of a list, and the code calculates the other one from the length of the list
// and a constant. They are independent.
func examinesElement(x, y ssa.Value) bool {
	base := func(v ssa.Value) ssa.Value {
		for {
			switch next := v.(type) {
			case *ssa.Convert:
				v = next.X
				continue
			case *ssa.BinOp:
				if _, ok := next.Y.(*ssa.Const); ok && (next.Op == token.ADD || next.Op == token.SUB) {
					v = next.X
					continue
				}
			}
			return v
		}
	}
	x, y = base(x), base(y)
	return isElementOf(x, y) || isElementOf(y, x)
}

// rootsOf returns the state from which the code calculates v, in the function at the start of the calls. If stored is true, this includes the
// state of the values that the code stores in a field, and of the results of the functions of the package: two fields, or the methods that
// give them, can hold values from the same data.
func (s *sources) rootsOf(v ssa.Value, calls *stack, stored bool) []any {
	var roots []any
	seen := make(map[held]bool)
	var visit func(v ssa.Value, calls *stack)
	visit = func(v ssa.Value, calls *stack) {
		key := held{v: v, calls: calls}
		if seen[key] || len(seen) > maxValues {
			return
		}
		seen[key] = true
		argument := func(origin any) ssa.Value {
			if p, ok := origin.(*ssa.Parameter); ok && calls != nil && calls.call != nil && p.Parent() == calls.fn {
				return argumentOf(calls.call, p)
			}
			return nil
		}
		var parts []ssa.Value
		for _, origin := range originsOf(v, func(part ssa.Value) bool {
			if part.Parent() == v.Parent() { // and not a part of a called function
				parts = append(parts, part)
			}
			return false
		}) {
			if argument(origin) == nil {
				roots = append(roots, origin)
			}
		}
		for _, part := range parts {
			if arg := argument(part); arg != nil {
				visit(arg, calls.up)
			}
			if !stored {
				continue
			}
			if call, ok := part.(*ssa.Call); ok {
				in(s, calls, func() bool { // a method that gives a field, for example
					callees := s.calleesOf(call)
					if object, name, ok := boundMethod(call.Call.Value); ok && !types.IsInterface(object.Type()) {
						if method := methodOfType(s.r.prog.SSA.Pkg, object.Type(), name); method != nil {
							callees = append(callees, method)
						}
					}
					for _, callee := range callees {
						inner, ok := s.enter(call, callee)
						for _, b := range callee.Blocks {
							if ret, isReturn := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && isReturn {
								for i := range ret.Results {
									visit(engine.ReturnedValue(ret, i), inner)
								}
							}
						}
					}
					return true
				})
			}
			load, ok := part.(*ssa.UnOp)
			if !ok || loadedPlace(load) == nil {
				continue
			}
			if s.exact && isExact(load.X) {
				var kind tracing
				values := in(s, calls, func() (values []held) { values, kind = s.valuesAt(load); return values })
				if kind == ownObject {
					for _, h := range values {
						visit(h.v, h.calls)
					}
					continue
				}
			}
			for _, store := range s.r.uses().stores[loadedPlace(load)] {
				visit(store.Val, s.startOf(store.Parent()))
			}
		}
	}
	visit(v, calls)
	return roots
}
