package outcome

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the numbers that a counter gets, or the length of a list or a map, if the program makes the same step many times:
//
//	func (s *Store) Add(name string) error {
//		if len(s.names) >= 100 { // true after 100 calls
//			return errFull
//		}
//		s.names = append(s.names, name)
//
// No store gives such a number, so the search for one source does not find it. A run gets the number only if it can repeat the step for the
// same object, and if no other code of the repeated calls changes the number. Thus the answer is Possible only if the code shows all of this:
//
//   - The number starts with zero.
//   - A step adds one. Code outside of the package makes it with a call of an exported function, and can repeat this call.
//   - Each condition around the step is about an argument of this call, or about the number.
//   - The step and the load use one object: the package variable, or the argument of the same type.

// growth is a number that possibly grows: the counter at place, or the length of the list or the map at place.
type growth struct {
	place    any
	isLength bool
}

// maxGrowth is the largest number that a run gets in small steps. A run with more steps is not realistic.
const maxGrowth = 1 << 24

// owner is an object that all the calls can use: a package variable, or an object that code outside of the package gives to each function with a
// parameter of this type. path has the fields that lead to the struct in the object.
type owner struct {
	root any // *ssa.Global or *types.TypeName
	path string
}

// grows tells if the number g can fulfill the tests at the load, because steps before the load add to it. It is Possible or Unclear. after is
// the number of steps that the function of the load makes before the load.
func (s *sources) grows(g growth, load *ssa.UnOp, want []test, after int64) source {
	unclear := give(Unclear)
	if !s.exact || s.r.pass.Pkg.Name() == "main" || !s.startsWithZero(g, load) {
		return unclear
	}
	needed := allNumbers
	for _, t := range want {
		if t.value == nil {
			return unclear
		}
		n, exact := constant.Int64Val(constant.ToInt(t.value))
		if !exact {
			return unclear
		}
		needed = needed.and(numbersFor(t.op, n))
	}
	owners, ok := s.ownersOf(load.X, s.calls, 0)
	if !ok || len(owners) != 1 {
		return unclear
	}
	for _, step := range s.stepsOf(g) {
		top := s.repeated(g, step, owners[0])
		if len(needed.and(numbers{{after, top}})) == 0 {
			continue
		}
		if found := s.passable(step); found.can == Possible {
			found.needs = append(slices.Clone(found.needs), Source{step.(ssa.Node), true})
			return found
		}
	}
	return unclear
}

// growsBefore is grows for a load after a step of the same function, as in s.n++; if s.n > max. Then the usual search finds no source.
func (s *sources) growsBefore(g growth, load *ssa.UnOp, want []test) source {
	for _, step := range s.stepsOf(g) {
		if store, ok := step.(*ssa.Store); ok && store.Parent() == load.Parent() && engine.Dominates(store, load) && sameExpression(store.Addr, load.X) {
			return s.grows(g, load, want, 1)
		}
	}
	return give(Unclear)
}

// lengthInTime tells if the list or the map that load gives has such a length at some time: it starts without an element, and it grows.
func (s *sources) lengthInTime(load *ssa.UnOp, want []test) source {
	g := growth{loadedPlace(load), true}
	if _, kind := s.valuesAt(load); kind != otherObject {
		return s.growsBefore(g, load, want)
	}
	if fits(constant.MakeInt64(0), want) == Possible && s.startsWithZero(g, load) {
		return give(Possible)
	}
	return s.grows(g, load, want, 0)
}

// stepsOf returns the instructions that add one to g.
func (s *sources) stepsOf(g growth) []ssa.Instruction {
	var steps []ssa.Instruction
	u := s.r.uses()
	for _, store := range u.stores[g.place] {
		if addsOne(g, store) {
			steps = append(steps, store)
		}
	}
	if g.isLength {
		for _, put := range u.puts[g.place] {
			steps = append(steps, put)
		}
	}
	return steps
}

// addsOne reports whether the store is s.n++, or s.list = append(s.list, v).
func addsOne(g growth, store *ssa.Store) bool {
	isBefore := func(v ssa.Value) bool {
		load, ok := v.(*ssa.UnOp)
		return ok && load.Op == token.MUL && sameExpression(load.X, store.Addr)
	}
	if !g.isLength {
		sum, ok := store.Val.(*ssa.BinOp)
		if !ok {
			return false
		}
		number, change, ok := changedNumber(sum)
		return ok && isBefore(number) && constant.Compare(change, token.EQL, constant.MakeInt64(1))
	}
	if !isAppend(store.Val) {
		return false
	}
	args := store.Val.(*ssa.Call).Call.Args
	if len(args) != 2 || !isBefore(args[0]) {
		return false
	}
	added, ok := args[1].(*ssa.Slice)
	return ok && len(variadicOf(added)) == 1
}

// startsWithZero reports whether an object has the number zero at its start, and each store that possibly always runs early keeps this.
func (s *sources) startsWithZero(g growth, load *ssa.UnOp) bool {
	u := s.r.uses()
	key, isField := g.place.(engine.FieldKey)
	if u.given[g.place] || s.isCopied(g.place) || isField && (u.isDecoded(key) || s.setsOutside(key, load) || s.isReset(key)) {
		return false
	}
	if _, known := s.r.prog.ValuesOf(load); !known {
		return false
	}
	_, isMap := load.Type().Underlying().(*types.Map)
	isMade := false
	for _, store := range u.stores[g.place] {
		if addsOne(g, store) || !u.isEarly(g.place, store.Parent()) {
			continue
		}
		if !g.isZero(store.Val) {
			return false
		}
		isMade = isMade || s.passable(store).can == Possible
	}
	if isMade || isMap {
		return isMade // the code cannot add an entry to a map that is nil
	}
	return !isField || s.made(key).can == Possible
}

// isReset reports whether the package possibly replaces a complete struct with the field, as in *s = Store{}.
func (s *sources) isReset(key engine.FieldKey) bool {
	of := s.r.uses().ownerOf(key)
	if of == nil {
		return true
	}
	if known, ok := s.r.resets.Load(of); ok {
		return known.(bool)
	}
	is := slices.ContainsFunc(s.r.prog.Funcs, func(fn *ssa.Function) bool {
		return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			store, ok := instr.(*ssa.Store)
			if !ok {
				return false
			}
			if _, isLocal := store.Addr.(*ssa.Alloc); isLocal {
				return false
			}
			return partsOf(types.NewArray(store.Val.Type(), 1), func(name *types.TypeName) bool { return name == of })
		})
	})
	s.r.resets.Store(of, is)
	return is
}

// isZero reports whether v is the number zero, or a list or a map without an element.
func (g growth) isZero(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Const:
		return x.IsNil() || !g.isLength && x.Value != nil && x.Value.Kind() == constant.Int && constant.Sign(x.Value) == 0
	case *ssa.MakeMap:
		return g.isLength && !hasElement(x)
	}
	return g.isLength && isEmptyList(v)
}

// ownersOf returns the objects of which addr can be a part. ok is false if one of them is possibly a different object for each call.
func (s *sources) ownersOf(addr ssa.Value, calls *stack, depth int) (owners []owner, ok bool) {
	root, path := rootOf(addr)
	if global, ok := root.(*ssa.Global); ok {
		return []owner{{global, path}}, s.keepsObject(global)
	}
	param, ok := root.(*ssa.Parameter)
	if !ok || depth > maxChain {
		return nil, false
	}
	add := func(call ssa.CallInstruction, up *stack) bool {
		made, isCall := call.(*ssa.Call)
		if !isCall {
			return false
		}
		arg := argumentOf(made, param)
		if arg == nil {
			return false
		}
		outer, ok := s.ownersOf(arg, up, depth+1)
		for _, o := range outer {
			if o.path += path; !slices.Contains(owners, o) {
				owners = append(owners, o)
			}
		}
		return ok
	}
	if calls != nil && calls.call != nil && calls.fn == param.Parent() {
		ok = add(calls.call, calls.up)
		return owners, ok
	}
	if isEntry(param.Parent()) {
		name := exportedStruct(param.Type())
		return []owner{{name, path}}, name != nil
	}
	callers, known := s.r.prog.CallsOf(param.Parent())
	return owners, known && every(callers, func(call ssa.CallInstruction) bool { return add(call, nil) })
}

// rootOf returns the value that has the address addr, or the pointer to the struct with it, and the names of the fields between them.
func rootOf(addr ssa.Value) (root ssa.Value, path string) {
	for {
		field, ok := addr.(*ssa.FieldAddr)
		if !ok {
			break
		}
		name := engine.Deref(field.X.Type()).Underlying().(*types.Struct).Field(field.Field).Name()
		addr, path = field.X, "."+name+path
	}
	if load, ok := addr.(*ssa.UnOp); ok && load.Op == token.MUL {
		if global, ok := load.X.(*ssa.Global); ok {
			return global, path
		}
	}
	return addr, path
}

// keepsObject reports whether the package variable has one object during the complete run: only the start of the program sets it.
func (s *sources) keepsObject(global *ssa.Global) bool {
	if _, isPointer := engine.Deref(global.Type()).Underlying().(*types.Pointer); !isPointer {
		return true
	}
	stores := s.r.uses().stores[global]
	return len(stores) == 1 && stores[0].Parent().Synthetic != "" && !s.r.uses().given[global] && !token.IsExported(global.Name())
}

// isEntry reports whether code outside of the package can call fn: an exported function, or an exported method of an exported type.
func isEntry(fn *ssa.Function) bool {
	return isExported(fn) && (fn.Signature.Recv() == nil || exportedStruct(fn.Signature.Recv().Type()) != nil)
}

// exportedStruct returns the name of the exported struct to which t is a pointer, or nil.
func exportedStruct(t types.Type) *types.TypeName {
	pointer, ok := types.Unalias(t).(*types.Pointer)
	if !ok {
		return nil
	}
	named, ok := types.Unalias(pointer.Elem()).(*types.Named)
	if !ok || !named.Obj().Exported() {
		return nil
	}
	if _, ok := named.Underlying().(*types.Struct); !ok {
		return nil
	}
	return named.Origin().Obj()
}

// repeated returns the largest number that g gets if code outside of the package repeats the step for the object of, or 0.
func (s *sources) repeated(g growth, step ssa.Instruction, of owner) int64 {
	var addr, key ssa.Value
	switch x := step.(type) {
	case *ssa.Store:
		addr = x.Addr
	case *ssa.MapUpdate:
		load, ok := x.Map.(*ssa.UnOp)
		if !ok {
			return 0
		}
		addr, key = load.X, x.Key
	}
	return s.repeatedFrom(g, repeatedStep{at: step, addr: addr, key: key, allowed: numbers{{0, maxGrowth}}}, of, 0)
}

// repeatedStep is a step, or the call that leads to it.
type repeatedStep struct {
	at ssa.Instruction
	// addr is the address of the number, or of the object with it, in the function of at. path has the fields between them.
	addr ssa.Value
	path string
	key  ssa.Value // of the entry that the step adds to a map, or nil
	// allowed has the numbers with which a run gets to the step.
	allowed numbers
}

func (s *sources) repeatedFrom(g growth, f repeatedStep, of owner, depth int) int64 {
	fn := f.at.Parent()
	isEntry := isEntry(fn)
	if !s.isOnlyStep(g, f.at) {
		return 0
	}
	isClear := !isBehindJoin(f.at.Block())
	engine.Conditions(f.at, func(branch *ssa.If, holds bool) {
		if nums, ok := g.testedBy(branch.Cond, holds); ok {
			f.allowed = f.allowed.and(nums)
		} else if !(f.key != nil && g.isMissing(branch.Cond, holds, f.key)) && !(isEntry && isArgument(branch.Cond, f.key)) {
			isClear = false
		}
	})
	if !isClear {
		return 0
	}
	root, path := rootOf(f.addr)
	path += f.path
	if isEntry {
		if (f.key == nil || isFreeKey(f.key)) && (root == of.root || isParameterOf(root, of.root)) && path == of.path &&
			len(f.allowed) > 0 && f.allowed[0].low == 0 {
			top := f.allowed[0].high + 1
			if load, ok := f.at.(*ssa.Store); ok && !g.isLength {
				nums := numbersOf(load.Val.Type())
				top = min(top, nums[0].high)
			}
			return top
		}
		return 0
	}
	calls, _ := s.r.prog.CallsOf(fn)
	if depth == maxChain {
		return 0
	}
	argument := func(call *ssa.Call, v ssa.Value) ssa.Value {
		if param, ok := v.(*ssa.Parameter); ok {
			return argumentOf(call, param)
		}
		return v
	}
	var top int64
	for _, call := range calls {
		made, ok := call.(*ssa.Call)
		if !ok || made.Parent() == fn {
			continue
		}
		outer := repeatedStep{at: made, addr: argument(made, root), path: path, key: f.key, allowed: f.allowed}
		if f.key != nil {
			if _, isParam := f.key.(*ssa.Parameter); !isParam {
				continue
			}
			outer.key = argument(made, f.key)
		}
		if outer.addr != nil && (f.key == nil || outer.key != nil) {
			top = max(top, s.repeatedFrom(g, outer, of, depth+1))
		}
	}
	return top
}

// isBehindJoin reports whether a condition with more than one part, such as a || b, decides if a run gets to b. engine.Conditions does not have
// such a condition.
func isBehindJoin(b *ssa.BasicBlock) bool {
	for ; b.Idom() != nil; b = b.Idom() {
		if len(b.Preds) != 1 && returnsWithout(b.Idom(), b) {
			return true
		}
	}
	return false
}

func isParameterOf(v ssa.Value, name any) bool {
	param, ok := v.(*ssa.Parameter)
	return ok && any(exportedStruct(param.Type())) == name
}

// isFreeKey reports whether code outside of the package can give a new key for each step.
func isFreeKey(key ssa.Value) bool {
	if _, ok := key.(*ssa.Parameter); !ok {
		return false
	}
	basic, ok := key.Type().Underlying().(*types.Basic)
	return ok && (basic.Info()&types.IsString != 0 || basic.Info()&types.IsInteger != 0 && numbersOf(basic)[0].high > maxGrowth)
}

// isOnlyStep reports whether at is the only code of its function, and of the functions that it calls, that changes the number, and the function
// always returns, so that a different call can follow.
func (s *sources) isOnlyStep(g growth, at ssa.Instruction) bool {
	changers := s.r.changersOf(g.place)
	returns, locks, unlocks := false, false, false
	stops := engine.AnyInstr(at.Parent(), func(instr ssa.Instruction) bool {
		if _, isReturn := instr.(*ssa.Return); isReturn {
			returns = returns || engine.MayPrecede(at, instr, nil)
		}
		if call, ok := instr.(ssa.CallInstruction); ok && s.r.mayStop(call) != nil {
			return true
		}
		if call, ok := instr.(ssa.CallInstruction); ok {
			name := lockerMethod(call.Common())
			locks = locks || name == "Lock" || name == "RLock"
			unlocks = unlocks || name == "Unlock" || name == "RUnlock"
		}
		if instr == at {
			return false
		}
		switch x := instr.(type) {
		case *ssa.Panic:
			return true
		case *ssa.Store:
			return placeAt(x.Addr) == g.place && !g.isFirst(x)
		case *ssa.MapUpdate:
			return loadedPlace(x.Map) == g.place
		case *ssa.Call:
			return s.changes(x, g.place) || s.removes(x, g.place, 0)
		case *ssa.Defer, *ssa.Go:
			call := x.(ssa.CallInstruction).Common()
			callee := call.StaticCallee()
			return callee == nil && lockerMethod(call) == "" || callee != nil && changers[engine.Declared(engine.MethodOf(callee))] || isRemoval(call, g.place)
		}
		return false
	})
	return !stops && returns && (unlocks || !locks) // the second call waits forever for a lock that nothing releases
}

// lockerMethod returns the name of the function of package sync that the call runs, or "".
func lockerMethod(call *ssa.CallCommon) string {
	named := engine.CalleeOf(call)
	if named == nil || named.Pkg() == nil || named.Pkg().Path() != "sync" {
		return ""
	}
	return named.Name()
}

// isFirst reports whether the store gives the place its first map or list: if s.m == nil { s.m = make(map[string]int) }.
func (g growth) isFirst(store *ssa.Store) bool {
	first := false
	engine.Conditions(store, func(branch *ssa.If, holds bool) {
		v, want, ok := testOf(branch.Cond, holds)
		first = first || ok && loadedPlace(v) == g.place && want[0].op == token.EQL && want[0].value == nil
	})
	return first && g.isZero(store.Val)
}

// removes reports whether the call possibly removes an entry of the map at place.
func (s *sources) removes(call *ssa.Call, place any, depth int) bool {
	if isRemoval(&call.Call, place) {
		return true
	}
	if _, ok := call.Call.Value.(*ssa.Builtin); ok {
		return false
	}
	return slices.ContainsFunc(s.r.prog.Callees(call), func(fn *ssa.Function) bool {
		if len(fn.Blocks) == 0 || fn.Package() != s.r.prog.SSA.Pkg {
			return false
		}
		return depth == maxChain || engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.Call:
				return s.removes(x, place, depth+1)
			case *ssa.Defer:
				return isRemoval(&x.Call, place)
			}
			return false
		})
	})
}

// isRemoval reports whether the call is possibly delete or clear for the map at place, or gives this map to other code.
func isRemoval(call *ssa.CallCommon, place any) bool {
	builtin, ok := call.Value.(*ssa.Builtin)
	if ok && builtin.Name() != "delete" && builtin.Name() != "clear" {
		return false
	}
	return slices.ContainsFunc(call.Args, func(arg ssa.Value) bool {
		if boxed, ok := arg.(*ssa.MakeInterface); ok {
			arg = boxed.X
		}
		if _, isMap := arg.Type().Underlying().(*types.Map); !isMap {
			return false
		}
		from := loadedPlace(arg)
		return from == place || from == nil // possibly the same map
	})
}

// testedBy returns the numbers g for which cond has the given result. ok is false if cond is not only about g.
func (g growth) testedBy(cond ssa.Value, holds bool) (nums numbers, ok bool) {
	v, want, ok := testOf(cond, holds)
	if !ok || want[0].value == nil {
		return nil, false
	}
	if g.isLength {
		if !isLength(v) {
			return nil, false
		}
		v = v.(*ssa.Call).Call.Args[0]
	}
	n, exact := constant.Int64Val(constant.ToInt(want[0].value))
	return numbersFor(want[0].op, n), exact && loadedPlace(v) == g.place
}

// isMissing reports whether cond, with the given result, tells that the map at the place has no entry for the key.
func (g growth) isMissing(cond ssa.Value, holds bool, key ssa.Value) bool {
	cond, holds = engine.PeelNot(cond, holds)
	found, ok := cond.(*ssa.Extract)
	if !ok || found.Index != 1 || holds {
		return false
	}
	lookup, ok := found.Tuple.(*ssa.Lookup)
	return ok && loadedPlace(lookup.X) == g.place && lookup.Index == key
}

// isArgument reports whether the code calculates v only from numbers, texts, and bools that the function gets, and not from the key: each call
// can get the same ones.
func isArgument(v, key ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Const:
		return true
	case *ssa.Parameter:
		switch x.Type().Underlying().(type) {
		case *types.Basic, *types.Pointer: // the code compares a pointer, and does not load from it
			return v != key
		}
	case *ssa.BinOp:
		return isArgument(x.X, key) && isArgument(x.Y, key)
	case *ssa.Convert:
		return isArgument(x.X, key)
	case *ssa.UnOp:
		return x.Op != token.MUL && x.Op != token.ARROW && isArgument(x.X, key)
	}
	return false
}
