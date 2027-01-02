package lockset

import (
	"go/ast"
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

// Helper lifting thresholds. A lock that every known call site of an
// unexported helper holds is a requirement of the helper. A lock that at
// least liftRatio of the call sites hold, with at most maxOutliers
// exceptions, is also a requirement, and the exceptions are reported as
// outliers.
const (
	liftRatio   = 0.8
	maxOutliers = 2
)

// maxEntryRounds bounds the fixpoint over entry contexts.
const maxEntryRounds = 32

// buildSummary converts the phase 1 result of one function into a
// LockSummary.
func (fa *funcAnalysis) buildSummary() *facts.LockSummary {
	sum := &facts.LockSummary{Opaque: fa.info.Opaque}
	if fa.info.Opaque || fa.exit == nil {
		// No conclusion, or no normal return: the function has no net
		// effect that a caller can observe.
		return sum
	}
	exit := fa.exit
	for _, k := range slices.SortedFunc(maps.Keys(exit.locks), facts.CompareLockKeys) {
		st := exit.locks[k]
		bits := st.netBits()
		takes := st.took && bits&facts.MustIfHeld == 0
		switch {
		case !takes && bits&facts.MustIfFree != 0:
			sum.Acquires = append(sum.Acquires, facts.LockTransition{Lock: k, Mode: st.mode})
		case !takes && (bits == facts.EffectRelease || bits == facts.MayIfHeld && isUnlock(fa.fn)):
			sum.Releases = append(sum.Releases, facts.LockTransition{Lock: k})
		case bits != facts.EffectIdentity:
			params, sure := fa.changesIf(k)
			sum.Uncertain = append(sum.Uncertain, facts.LockEffect{Lock: k, Mode: st.mode, Bits: bits, If: params, Sure: sure, Result: fa.tellingResult(k), Takes: takes})
		}
		if bits != facts.EffectIdentity && fa.pkg.isDirect(k) {
			sum.Direct = append(sum.Direct, k)
		}
		if k.IsGlobal() && exit.frame.isPointer(k, LockPlace(fa.fn, k, fa.pkg.pass.Pkg)) {
			sum.Pointers = append(sum.Pointers, k)
		}
	}
	sum.UnknownAcquired = exit.unknown > 0
	sum.UnknownSurely = exit.surely > 0
	sum.UnknownReleased = exit.weak

	for _, idx := range slices.Sorted(maps.Keys(fa.wrapper)) {
		if locks := fa.wrapper[idx]; len(locks) > 0 {
			sum.IsLockWrapper = true
			sum.WrapperParam = idx
			sum.WrapperLocks = locks.Transitions()
			break
		}
	}
	sum.ReturnsFresh, sum.MaybeFresh = fa.returnsFresh()
	sum.MutatesRecv = fa.mutatesRecv && !fnUsesChanSync(fa.fn)
	sum.MutatesIf = fa.mutatesIf
	sum.MutatesChanOrWhole = fa.detectMutatesChanOrWhole()
	return sum
}

// tellingResult returns the number of the result that tells that the function took the lock k, or 0; see facts.LockEffect.
func (fa *funcAnalysis) tellingResult(k engine.LockKey) int {
	for i := range fa.fn.Signature.Results().Len() {
		if isBool, isError := engine.TellsSuccess(fa.fn.Signature.Results().At(i).Type()); (isBool || isError) && fa.successHolds(k, i, isBool) {
			return i + 1
		}
	}
	return 0
}

// successHolds reports whether the function surely holds k each time that result i is true, or a nil error.
func (fa *funcAnalysis) successHolds(k engine.LockKey, i int, isBool bool) bool {
	succeeds := false
	for _, b := range fa.fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || fa.outs[b.Index] == nil {
			continue
		}
		v := engine.ReturnedValue(ret, i)
		bits := fa.outs[b.Index].status(k).netBits()
		held := bits&facts.MustIfFree != 0 || fa.tellsOfLock(v, k, ret)
		engine.Conditions(ret, func(branch *ssa.If, holds bool) {
			result, success := engine.SuccessTest(branch.Cond, holds)
			held = held || success && fa.tellsOfLock(result, k, ret)
		})
		switch {
		case held:
			succeeds = true
		case isBool && isFalse(v) || !isBool && fa.isFailure(v, ret):
		default:
			return false
		}
	}
	return succeeds
}

// tellsOfLock reports whether v is the result of a call that tells that the function took the lock k, and still holds it at ret.
func (fa *funcAnalysis) tellsOfLock(v ssa.Value, k engine.LockKey, ret *ssa.Return) bool {
	call, i := engine.ResultOf(v)
	if call == nil {
		return false
	}
	tells := false
	if op, ok := classifyLockOp(&call.Call); ok {
		key, named := engine.ResolveLockKey(op.recv, fa.fn)
		tells = op.try && named && key == k
	} else {
		tells = slices.ContainsFunc(fa.calleeEffect(call).Locks, func(le facts.LockEffect) bool { return le.Lock == k && le.Result == i+1 })
	}
	return tells && !fa.releasedAfter(call, k, ret)
}

// releasedAfter reports whether the function possibly releases the lock k between the last run of call and ret. The bits of the lock do not
// tell this: after a TryLock they show the lock as held if the caller held it before, also if the function then releases it.
func (fa *funcAnalysis) releasedAfter(call *ssa.Call, k engine.LockKey, ret *ssa.Return) bool {
	again := func(instr ssa.Instruction) bool { return instr == call }
	return engine.AnyInstr(fa.fn, func(instr ssa.Instruction) bool {
		other, ok := instr.(ssa.CallInstruction)
		if !ok || instr == call {
			return false
		}
		var effect Effect
		if op, isLockOp := classifyLockOp(other.Common()); isLockOp {
			effect = fa.lockEffect(op)
		} else {
			effect = fa.calleeEffect(other)
		}
		if !effect.UnknownReleased && !slices.ContainsFunc(effect.Locks, func(le facts.LockEffect) bool { return le.Lock == k && le.Bits&facts.MustIfHeld == 0 }) {
			return false
		}
		_, atEnd := instr.(*ssa.Defer)
		return atEnd || engine.Reaches(instr, ret, again, nil)
	})
}

func isFalse(v ssa.Value) bool {
	k, ok := v.(*ssa.Const)
	return ok && k.Value != nil && !constant.BoolVal(k.Value)
}

// isFailure reports whether the error v is surely not nil at ret.
func (fa *funcAnalysis) isFailure(v ssa.Value, ret *ssa.Return) bool {
	switch x := v.(type) {
	case *ssa.MakeInterface:
		return true
	case *ssa.UnOp:
		if g, ok := x.X.(*ssa.Global); ok && x.Op == token.MUL {
			return fa.pkg.neverNil(g)
		}
	}
	failed := engine.NeverNil(v, ret)
	engine.Conditions(ret, func(branch *ssa.If, holds bool) {
		if cond, isNil, ok := engine.NilTest(branch.Cond, holds); ok && cond == v && !isNil {
			failed = true
		}
	})
	return failed
}

// neverNil reports whether the initialization of the package gives the variable g a value that is not nil, and no other code of the package can
// change it, as for var ErrBusy = errors.New("busy").
func (a *pkgAnalysis) neverNil(g *ssa.Global) bool {
	if g.Pkg != a.prog.SSA.Pkg {
		return false
	}
	if a.neverNilGlobals == nil {
		a.neverNilGlobals = a.findNeverNilGlobals()
	}
	return a.neverNilGlobals[g]
}

// findNeverNilGlobals scans the package once and returns the package variables that init gives a non-nil value and no other instruction can change.
func (a *pkgAnalysis) findNeverNilGlobals() map[*ssa.Global]bool {
	start := a.prog.SSA.Pkg.Func("init")
	if start == nil {
		return map[*ssa.Global]bool{}
	}
	candidates := make(map[*ssa.Global]*ssa.Store)
	bad := make(map[*ssa.Global]bool)
	disqualify := func(g *ssa.Global) {
		bad[g] = true
		delete(candidates, g)
	}
	var buf [10]*ssa.Value
	for _, b := range start.Blocks {
		for _, instr := range b.Instrs {
			if _, ok := instr.(*ssa.UnOp); ok {
				continue
			}
			if store, ok := instr.(*ssa.Store); ok {
				if g, ok := store.Addr.(*ssa.Global); ok && g.Pkg == a.prog.SSA.Pkg && store.Val != g {
					if !bad[g] {
						if candidates[g] != nil {
							disqualify(g)
						} else {
							candidates[g] = store
						}
					}
					if v, ok := store.Val.(*ssa.Global); ok && v.Pkg == a.prog.SSA.Pkg {
						disqualify(v)
					}
					continue
				}
			}
			for _, op := range instr.Operands(buf[:0]) {
				if g, ok := (*op).(*ssa.Global); ok && g.Pkg == a.prog.SSA.Pkg {
					disqualify(g)
				}
			}
		}
	}
	for g, store := range candidates {
		if _, made := store.Val.(*ssa.MakeInterface); !made && !engine.NeverNil(store.Val, store) {
			delete(candidates, g)
		}
	}
	if len(candidates) == 0 {
		return map[*ssa.Global]bool{}
	}
	for _, fn := range a.prog.Funcs {
		if fn == start {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if _, ok := instr.(*ssa.UnOp); ok {
					continue
				}
				for _, op := range instr.Operands(buf[:0]) {
					if g, ok := (*op).(*ssa.Global); ok {
						delete(candidates, g)
					}
				}
			}
		}
		if len(candidates) == 0 {
			return map[*ssa.Global]bool{}
		}
	}
	res := make(map[*ssa.Global]bool, len(candidates))
	for g := range candidates {
		res[g] = true
	}
	return res
}

// isDirect reports whether k is a lock in a package variable, with no pointer between them; see facts.LockSummary.
func (a *pkgAnalysis) isDirect(k engine.LockKey) bool {
	if !k.IsGlobal() {
		return false
	}
	var v types.Object
	if k.PkgPath == a.pass.Pkg.Path() {
		v = a.pass.Pkg.Scope().Lookup(k.Symbol)
	} else if pkg := a.prog.SSA.Pkg.Prog.ImportedPackage(k.PkgPath); pkg != nil {
		v = pkg.Pkg.Scope().Lookup(k.Symbol)
	}
	if v != nil {
		path, ok := k.LocationPath(v.Type())
		return ok && !strings.Contains(path, "*")
	}
	// Only a called function can name this variable.
	for _, sum := range a.foreignSummary {
		if sum != nil && slices.Contains(sum.Direct, k) {
			return true
		}
	}
	return false
}

// changesIf returns the boolean parameters that are true each time the function changes the lock k. sure is true if the function always
// changes the lock when they are true; see facts.LockEffect.
func (fa *funcAnalysis) changesIf(k engine.LockKey) (params uint64, sure bool) {
	type change struct {
		block *ssa.BasicBlock
		facts.LockEffect
	}
	var changes []change
	params, sure = ^uint64(0), fa.fn.Recover == nil
	for _, b := range fa.fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(ssa.CallInstruction)
			if !ok {
				continue
			}
			var e Effect
			if op, isLockOp := classifyLockOp(call.Common()); isLockOp {
				e = fa.lockEffect(op)
				if op.try {
					sure = false
				}
			} else if _, isGo := instr.(*ssa.Go); !isGo {
				e = fa.calleeEffect(call)
			}
			if e.UnknownReleased {
				return 0, false
			}
			for _, le := range e.Locks {
				if le.Lock == k {
					params &= conditionParams(instr) | le.If
					changes = append(changes, change{b, le})
					_, deferred := instr.(*ssa.Defer)
					sure = sure && !deferred
				}
			}
		}
	}
	if len(changes) == 0 {
		return 0, false
	}
	// All changes must be the same, or the last one decides.
	acquires := func(c change) bool { return c.Bits&facts.MayIfFree != 0 }
	changed := make(map[*ssa.BasicBlock]bool)
	for _, c := range changes {
		certain := c.Bits == facts.EffectAcquire || c.Bits == facts.EffectRelease || c.Sure && c.If&^params == 0
		changed[c.block] = changed[c.block] || certain
		sure = sure && acquires(c) == acquires(changes[0])
	}
	return params, sure && !fa.returnsWithout(changed, params)
}

// returnsWithout reports whether the function can return without a run of one of the blocks, if the parameters are true.
func (fa *funcAnalysis) returnsWithout(blocks map[*ssa.BasicBlock]bool, params uint64) bool {
	seen := make(map[*ssa.BasicBlock]bool)
	work := []*ssa.BasicBlock{fa.fn.Blocks[0]}
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[b] || blocks[b] {
			continue
		}
		seen[b] = true
		next := b.Succs
		switch last := b.Instrs[len(b.Instrs)-1].(type) {
		case *ssa.Return:
			return true
		case *ssa.If:
			if paramBit(fa.fn, last.Cond)&params != 0 {
				next = next[:1]
			}
		}
		work = append(work, next...)
	}
	return false
}

// isUnlock reports whether fn is a method Unlock or RUnlock that only releases a lock, possibly under a condition. If such a method
// does not release the lock on all paths, the lock is not held on the other paths: its method Lock has the same condition. An example
// is a type whose lock the user can disable. A method that changes something, such as the number of the users of the lock, can keep it.
func isUnlock(fn *ssa.Function) bool {
	named := func(name string) bool { return name == "Unlock" || name == "RUnlock" }
	if fn.Signature.Recv() == nil || !named(fn.Name()) {
		return false
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store, *ssa.MapUpdate, *ssa.Send, *ssa.Go, *ssa.Select:
				return false
			case *ssa.UnOp:
				if x.Op == token.ARROW {
					return false
				}
			case ssa.CallInstruction:
				if callee := engine.CalleeOf(x.Common()); callee == nil || !named(callee.Name()) {
					return false
				}
			}
		}
	}
	return true
}

// returnsFresh reports whether the function returns, as its first result,
// a pointer to an object that it created and did not publish. A return
// of nil, as on an error path, is accepted next to at least one such
// return.
//
// maybe is true if only some of the returned values are such objects, as
// in a function that takes an object from a free list or else allocates
// one.
func (fa *funcAnalysis) returnsFresh() (fresh, maybe bool) {
	results := fa.fn.Signature.Results()
	if results.Len() == 0 {
		return false, false
	}
	if _, isPtr := results.At(0).Type().Underlying().(*types.Pointer); !isPtr {
		return false, false
	}
	created, other := 0, 0
	seen := make(map[*ssa.Phi]bool)
	var visit func(v ssa.Value)
	visit = func(v ssa.Value) {
		switch x := v.(type) {
		case *ssa.Const:
			if x.Value != constant.Value(nil) {
				other++
			}
		case *ssa.Phi:
			if !seen[x] {
				seen[x] = true
				for _, edge := range x.Edges {
					visit(edge)
				}
			}
		default:
			if fa.info.fresh.NeverEscapes(v) {
				created++
			} else {
				other++
			}
		}
	}
	for _, b := range fa.fn.Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && len(ret.Results) > 0 {
			visit(ret.Results[0])
		}
	}
	return created > 0 && other == 0, created > 0 && other > 0
}

// effectInCaller translates the net effect of a callee summary into the
// frame of the caller.
func effectInCaller(sum *facts.LockSummary, call *ssa.CallCommon, callee, caller *ssa.Function) Effect {
	if sum == nil || keepsItsLocks(callee, caller) {
		return Effect{}
	}
	e := Effect{
		UnknownAcquired: sum.UnknownAcquired || sum.Opaque,
		UnknownPossible: !sum.UnknownSurely,
		UnknownReleased: sum.UnknownReleased || sum.Opaque,
	}
	for _, le := range sum.Effects() {
		if le.If != 0 {
			if call.StaticCallee() != nil && passesFalse(call, le.If) {
				continue
			}
			needs := le.If
			le.If = paramsInCaller(call, needs, caller)
			le.Sure = le.Sure && call.StaticCallee() != nil && passesKnown(call, needs, caller)
		}
		e.Locks = append(e.Locks, le)
	}
	return e.inFrame(func(k engine.LockKey) (engine.LockKey, bool) { return keyInCaller(k, call, callee, caller) })
}

// inFrame returns the effect in a different frame. translate gives the key of a lock there. An effect on a lock without a key becomes an
// effect on an unnamed lock. If the function also takes the lock itself, the release is not known to be one of the caller's lock.
func (e Effect) inFrame(translate func(engine.LockKey) (engine.LockKey, bool)) Effect {
	locks := e.Locks
	e.Locks = nil
	for _, le := range locks {
		if k, ok := translate(le.Lock); ok {
			le.Lock = k
			e.Locks = append(e.Locks, le)
			continue
		}
		if le.Bits&facts.MayIfFree != 0 {
			e.UnknownAcquired = true
			e.UnknownPossible = e.UnknownPossible && le.Bits&facts.MustIfFree == 0
		}
		if le.Bits&facts.MustIfHeld == 0 && !le.Takes {
			e.UnknownReleased = true
		}
	}
	return e
}

// paramsInCaller returns the parameters of caller that call gives to the parameters params of a function.
func paramsInCaller(call *ssa.CallCommon, params uint64, caller *ssa.Function) (bits uint64) {
	if call.StaticCallee() == nil {
		return 0
	}
	for i, arg := range call.Args {
		if i < 64 && params&(1<<i) != 0 {
			bits |= paramBit(caller, arg)
		}
	}
	return bits
}

// passesKnown reports whether call gives each of the parameters params the constant true or a parameter of caller.
func passesKnown(call *ssa.CallCommon, params uint64, caller *ssa.Function) bool {
	for i, arg := range call.Args {
		if i < 64 && params&(1<<i) != 0 && paramBit(caller, arg) == 0 && !isTrue(arg) {
			return false
		}
	}
	return true
}

func isTrue(v ssa.Value) bool {
	k, ok := v.(*ssa.Const)
	return ok && k.Value != nil && constant.BoolVal(k.Value)
}

// keepsItsLocks reports whether callee is a function of the standard library that caller sees from the outside. Such a function does
// not return with a lock that is important for its caller, apart from those of package sync. Its code does not always show this: os/exec
// and math/big release a lock only if a condition is true that the analysis does not know.
func keepsItsLocks(callee, caller *ssa.Function) bool {
	pkg := callee.Package()
	return pkg != nil && pkg != caller.Package() && pkg.Pkg.Path() != "sync" && engine.IsStdlibPkg(pkg.Pkg.Path())
}

// KeyInCaller translates a key from the frame of callee to the frame of
// caller at the given call.
func KeyInCaller(k engine.LockKey, call *ssa.CallCommon, callee, caller *ssa.Function) (engine.LockKey, bool) {
	return keyInCaller(k, call, callee, caller)
}

// CallArg returns the value that call passes for parameter idx of callee
// (where parameter 0 of a method is the receiver).
func CallArg(call *ssa.CallCommon, callee *ssa.Function, idx int) (ssa.Value, bool) {
	return callArg(call, callee, idx)
}

// keyInCaller translates a key from the frame of callee to the frame of
// caller at the given call.
func keyInCaller(k engine.LockKey, call *ssa.CallCommon, callee, caller *ssa.Function) (engine.LockKey, bool) {
	if k.IsGlobal() {
		return k, true
	}
	if callee.Parent() != nil {
		// A closure shares the frame of the function that declares it.
		return k, engine.Frame(callee) == engine.Frame(caller)
	}
	arg, ok := callArg(call, callee, k.ParamIdx)
	if !ok {
		return engine.LockKey{}, false
	}
	base, ok := engine.ResolveLockKey(arg, caller)
	if !ok {
		return engine.LockKey{}, false
	}
	return base.Append(k.FieldPath), true
}

// argFunc returns the value that reaches parameter i of a callee.
type argFunc func(i int) (ssa.Value, bool)

// keysInCallee translates a key from the frame of the user of a function
// to the frame of the function itself. It returns every valid name: a
// lock on a global keeps its global key, and it also gets one key for
// each parameter through which the callee can reach it.
func keysInCallee(k engine.LockKey, callee, user *ssa.Function, arg argFunc) []engine.LockKey {
	if callee.Parent() != nil {
		if engine.Frame(callee) == engine.Frame(user) {
			return []engine.LockKey{k}
		}
		if k.IsGlobal() {
			return []engine.LockKey{k}
		}
		return nil
	}
	var out []engine.LockKey
	if k.IsGlobal() {
		out = append(out, k)
	}
	for i := range callee.Params {
		v, ok := arg(i)
		if !ok {
			continue
		}
		base, ok := engine.ResolveLockKey(v, user)
		if !ok {
			continue
		}
		if rel, ok := k.Under(base); ok {
			param := engine.LockKey{Origin: engine.LockOriginParamField, ParamIdx: i}
			out = append(out, param.Append(rel))
		}
	}
	return out
}

// callArg returns the value that the call passes for parameter idx of
// callee. Parameter 0 of a method is the receiver.
func callArg(call *ssa.CallCommon, callee *ssa.Function, idx int) (ssa.Value, bool) {
	hasRecv := callee.Signature.Recv() != nil
	switch {
	case call.IsInvoke():
		// The receiver is the interface value itself.
		if idx == 0 {
			return call.Value, true
		}
		idx--
	case hasRecv && call.StaticCallee() == nil:
		// A dynamic call of a method value: the receiver is bound
		// inside the function value and is not visible here.
		if idx == 0 {
			return nil, false
		}
		idx--
	}
	if idx < 0 || idx >= len(call.Args) {
		return nil, false
	}
	return call.Args[idx], true
}

// paramOfArg is the inverse of callArg: the parameter index of callee
// that receives call.Args[argIdx].
func paramOfArg(call *ssa.CallCommon, callee *ssa.Function, argIdx int) int {
	if call.IsInvoke() || (callee.Signature.Recv() != nil && call.StaticCallee() == nil) {
		return argIdx + 1
	}
	return argIdx
}

// use is one place where a function is used as a value: a closure that
// is created, a method value such as s.flush, or a bare function name.
type use struct {
	in    *ssa.Function   // function that contains the use
	instr ssa.Instruction // instruction that consumes the value
	value ssa.Value       // the function value at that instruction
	// recv is the bound receiver of a method value, or nil.
	recv ssa.Value
}

// context is the lock state that one call or use provides to a function.
type context struct {
	// known is false if the lock state at this place is not known. The
	// zero context is therefore "unknown".
	known bool
	locks LockSet // in the frame of the function that starts
	maybe KeySet
	once  bool
	// async is true if the function does not start as a plain call on
	// the goroutine of its user.
	async bool
	// private holds the parameters that receive a private object.
	private map[int]bool
	// init is true if the user runs only during package initialization.
	init bool
	// unnamed is true if the user holds, or may hold, a lock that has
	// no name in the frame of the function that starts.
	unnamed bool
	// mixed holds the locks in locks that the user holds for certain in
	// the given mode and possibly in a stronger mode.
	mixed KeySet
	site  *CallSite // nil for a value use
}

// resolveEntries is phase 2. It computes the entry context of every
// function, completes every Touch and LockSummary, and returns the
// call sites that break an inferred helper requirement.
//
// Entry contexts depend on each other: a helper inherits from its
// callers, a closure from its parent. The contexts are computed by
// iteration. A function without a result yet is ignored as evidence, so
// a call cycle converges to the context that its outside callers give.
func (a *pkgAnalysis) resolveEntries(infos []*FuncInfo, wantOutliers bool) []Outlier {
	a.entries = make(map[*ssa.Function]*Entry)
	callers := make(map[*ssa.Function][]*CallSite)
	// dynamic holds the names of methods that are called through an
	// interface at a site whose targets are unknown.
	dynamic := make(map[string]bool)
	a.outside = outsideCalls{types: make(map[*types.TypeName]bool), methods: make(map[string]bool)}
	pkg := a.prog.SSA.Pkg
	for _, fi := range infos {
		for _, site := range fi.Calls {
			for _, callee := range site.Callees {
				if callee.Package() == pkg {
					callers[callee] = append(callers[callee], site)
				}
			}
			if common := site.Instr.Common(); len(site.Callees) == 0 && common.IsInvoke() {
				dynamic[common.Method.Name()] = true
			}
			a.outside.add(site, pkg)
		}
	}
	a.indexUses()
	a.indexAlone()
	named := a.namedLocks(infos)

	// compute returns the entry context of one function from the current
	// entries. ready is false if no evidence is available yet because
	// every user of the function still waits for its own entry context.
	compute := func(fi *FuncInfo, outliers *[]Outlier) (entry Entry, ready bool) {
		fn := fi.Fn
		if fn.Parent() != nil {
			return a.closureEntry(fn)
		}
		if !liftable(fn) {
			if !a.hasLocks {
				return a.publicEntry(fn, nil), true
			}
			contexts, _ := a.helperContexts(fn, callers[fn])
			return a.publicEntry(fn, contexts), true
		}
		contexts, pending := a.helperContexts(fn, callers[fn])
		if fn.Signature.Recv() != nil && dynamic[fn.Name()] {
			contexts = append(contexts, context{async: true})
		}
		if len(contexts) == 0 && pending {
			return Entry{}, false
		}
		entry = liftEntry(fn, contexts, outliers)
		if k, ok := named[fn]; ok && entry.Unknown {
			entry.assume(k)
		}
		return entry, true
	}
	// Each round computes the entries again for which one of the entries that
	// they depend on is new.
	dependents := a.entryDependents(infos, callers)
	stale := make(map[*ssa.Function]bool, len(infos))
	for _, fi := range infos {
		stale[fi.Fn] = true
	}
	for range maxEntryRounds {
		for _, fi := range infos {
			if !stale[fi.Fn] {
				continue
			}
			delete(stale, fi.Fn)
			entry, ready := compute(fi, nil)
			if !ready {
				continue
			}
			if old := a.entries[fi.Fn]; old == nil || !old.equal(entry) {
				a.entries[fi.Fn] = &entry
				for _, fn := range dependents[fi.Fn] {
					stale[fn] = true
				}
			}
		}
		if len(stale) == 0 {
			break
		}
	}
	converged := len(stale) == 0
	// A function that never became ready is reachable only from itself
	// or from other such functions. Its context is not known.
	hadFallback := false
	for _, fi := range infos {
		if a.entries[fi.Fn] == nil {
			a.entries[fi.Fn] = &Entry{Unknown: true, Async: true}
			hadFallback = true
		}
	}

	var outliers []Outlier
	if wantOutliers || !converged || hadFallback {
		var outliersPtr *[]Outlier
		if wantOutliers {
			outliersPtr = &outliers
		}
		final := make([]Entry, len(infos))
		for i, fi := range infos {
			final[i], _ = compute(fi, outliersPtr)
		}
		for i, fi := range infos {
			fi.Entry = final[i]
			a.entries[fi.Fn] = &fi.Entry
		}
	} else {
		for _, fi := range infos {
			fi.Entry = *a.entries[fi.Fn]
			a.entries[fi.Fn] = &fi.Entry
		}
	}
	for _, fi := range infos {
		a.finishTouches(fi)
	}
	if wantOutliers {
		for i := range outliers {
			o := &outliers[i]
			a.collectAffected(o.Callee, o.Lock.Lock, make(map[affectedKey]bool), &o.Affected)
		}
	}
	return outliers
}

// entryDependents returns, for each function, the functions whose entry context
// resolveEntries computes from the one of that function. The context at a call or
// a use depends on the entry of the function that contains it. If that function is
// a closure, it also depends on the functions around the closure; see runsInline.
func (a *pkgAnalysis) entryDependents(infos []*FuncInfo, callers map[*ssa.Function][]*CallSite) map[*ssa.Function][]*ssa.Function {
	out := make(map[*ssa.Function][]*ssa.Function)
	for _, fi := range infos {
		fn := fi.Fn
		add := func(user *ssa.Function) {
			for ; user != nil; user = user.Parent() {
				// The dependents of one function are added together.
				if known := out[user]; len(known) == 0 || known[len(known)-1] != fn {
					out[user] = append(known, fn)
				}
			}
		}
		add(fn.Parent())
		for _, u := range a.uses[fn] {
			add(u.in)
		}
		for _, site := range callers[fn] {
			add(site.Caller)
		}
	}
	return out
}

// finishTouches combines the entry context of a function with the local
// state of each of its touches.
func (a *pkgAnalysis) finishTouches(fi *FuncInfo) {
	inInit := a.runsInInit(fi.Fn)
	inTest := a.inTestFile(fi.Fn)
	for _, t := range fi.Touches {
		var unknown bool
		t.Locks, t.Maybe, unknown = fi.Entry.extend(t.held)
		t.Once = fi.Entry.Once
		t.Private = inInit || a.private(fi, fi.fresh, t.Addr.X, t.at) || a.beforeGoroutines(t.at)
		// An object that is new on some paths only is no evidence
		// before it escapes.
		maybePrivate := a.private(fi, fi.maybeFresh, t.Addr.X, t.at)
		t.MaybePrivate = t.detached || (maybePrivate && !t.Private)
		t.Ambiguous = unknown || fi.Opaque || t.MaybePrivate
		t.localUnknown = t.held.unknown || fi.Opaque
		t.InTest = inTest
	}
	for _, acq := range fi.Acquires {
		var unknown bool
		acq.Locks, acq.Maybe, unknown = fi.Entry.extend(acq.held)
		acq.Ambiguous = unknown || fi.Opaque
		acq.InTest = inTest
		acq.InInit = inInit || fi.Entry.Init
		acq.Private = acq.InInit || a.private(fi, fi.fresh, acq.Recv, acq.Instr) ||
			(acq.Key.Origin == engine.LockOriginParamField && fi.Entry.PrivateParams[acq.Key.ParamIdx])
	}
	for _, rel := range fi.Releases {
		rel.InTest = inTest
	}
	for _, lr := range fi.Returns {
		lr.InTest = inTest
	}
}

// private reports whether the object behind addr is private to the
// running goroutine when the instruction at executes in fi.Fn. fresh
// tells which objects are new.
func (a *pkgAnalysis) private(fi *FuncInfo, fresh *engine.Freshness, addr ssa.Value, at ssa.Instruction) bool {
	if !fresh.Private(addr, at) {
		return false
	}
	// The object belongs to an enclosing function if the access is in a
	// closure. The closure must then run as part of that function.
	return a.runsInline(fi.Fn, engine.ObjectRoot(addr).Parent())
}

// beforeGoroutines reports whether the instruction at is in func main of
// a command and runs before the program can have a second goroutine: no
// go statement and no call can execute before it.
func (a *pkgAnalysis) beforeGoroutines(at ssa.Instruction) bool { return a.alone[at] }

// indexAlone finds the instructions for which beforeGoroutines is true.
func (a *pkgAnalysis) indexAlone() {
	if a.pass.Pkg.Name() != "main" {
		return
	}
	main := a.prog.SSA.Pkg.Func("main")
	if main == nil || len(main.Blocks) == 0 {
		return
	}
	// The scan stops at the first call of a block. The blocks after it are
	// then no longer alone.
	a.alone = make(map[ssa.Instruction]bool)
	after := make([]bool, len(main.Blocks))
	var leave func(b *ssa.BasicBlock)
	leave = func(b *ssa.BasicBlock) {
		for _, succ := range b.Succs {
			if !after[succ.Index] {
				after[succ.Index] = true
				leave(succ)
			}
		}
	}
	for _, b := range main.Blocks {
		if slices.ContainsFunc(b.Instrs, canStartGoroutine) {
			leave(b)
		}
	}
	for _, b := range main.Blocks {
		if after[b.Index] {
			continue
		}
		for _, instr := range b.Instrs {
			if canStartGoroutine(instr) {
				break
			}
			a.alone[instr] = true
		}
	}
}

// canStartGoroutine reports whether instr is a go statement, or a call that can
// lead to one.
func canStartGoroutine(instr ssa.Instruction) bool {
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return false
	}
	if _, isBuiltin := call.Common().Value.(*ssa.Builtin); isBuiltin {
		return false
	}
	callee := call.Common().StaticCallee()
	return callee == nil || !isSyncLockOp(callee)
}

// runsInline reports whether fn always runs as part of a call of outer,
// on the same goroutine: fn is outer, or a chain of closures that are
// only called directly connects them.
func (a *pkgAnalysis) runsInline(fn, outer *ssa.Function) bool {
	for ; fn != nil && fn != outer; fn = fn.Parent() {
		entry := a.entries[fn]
		if entry == nil || entry.Unknown || entry.Async {
			return false
		}
	}
	return fn == outer
}

// runsInInit reports whether fn runs only during package initialization:
// it is part of an initializer, or of a helper that only initializers
// call.
func (a *pkgAnalysis) runsInInit(fn *ssa.Function) bool {
	frame := engine.Frame(fn)
	if !a.runsInline(fn, frame) {
		return false
	}
	entry := a.entries[frame]
	return isInit(frame) || (entry != nil && entry.Init)
}

// isInit reports whether fn is a package initializer: a declared init
// function or the synthetic initializer of package-level variables.
func isInit(fn *ssa.Function) bool {
	if fn.Signature.Recv() != nil {
		return false
	}
	return strings.HasPrefix(fn.Name(), "init#") || (fn.Name() == "init" && fn.Synthetic != "")
}

// liftable reports whether fn can have inferred entry locks: it is an
// unexported declared function, so the package contains all its callers.
func liftable(fn *ssa.Function) bool {
	if fn.Object() == nil || ast.IsExported(fn.Name()) || isInit(fn) {
		return false
	}
	return fn.Name() != "main" || fn.Signature.Recv() != nil
}

// closureEntry computes the entry context of an anonymous function from
// the places where its parent uses it.
func (a *pkgAnalysis) closureEntry(fn *ssa.Function) (entry Entry, ready bool) {
	uses := a.uses[fn]
	if len(uses) == 0 {
		return Entry{Unknown: true, Async: true}, true
	}
	for _, u := range uses {
		if a.entries[u.in] == nil {
			return Entry{}, false
		}
	}
	entry = Entry{Once: true}
	for i, u := range uses {
		c := a.useContext(u, fn)
		entry.Once = entry.Once && c.once
		entry.Async = entry.Async || c.async || !c.known
		entry.Unknown = entry.Unknown || c.unnamed
		if !c.known {
			entry.Unknown = true
			c.locks = nil
		}
		for k, mode := range c.locks {
			// A lock that the uses hold in different modes is held,
			// and possibly held in the stronger mode.
			if prev, held := entry.Locks[k]; c.mixed[k] || (i > 0 && held && prev != mode) {
				entry.addMaybe(k)
			}
			if i > 0 && !containsKey(entry.Locks, k) {
				entry.addMaybe(k)
			}
		}
		for k := range entry.Locks {
			if !containsKey(c.locks, k) {
				entry.addMaybe(k)
			}
		}
		for k := range c.maybe {
			entry.addMaybe(k)
		}
		if i == 0 {
			entry.Locks = c.locks
		} else {
			entry.Locks = entry.Locks.Meet(c.locks)
		}
	}
	// A closure that runs inline works on the same private objects as
	// the function that declares it.
	if pentry := a.entries[fn.Parent()]; pentry != nil && !entry.Async {
		entry.PrivateParams = pentry.PrivateParams
	}
	return entry, true
}

func containsKey(s LockSet, k engine.LockKey) bool {
	_, ok := s[k]
	return ok
}

// publicEntry computes the entry context of a function that code outside
// the package can call. Such a caller is assumed to hold no lock. The
// locks that callers inside the package hold are possibly held.
//
// If the package converts the type of a method to an interface, then other
// code can call the method while the package holds a lock; see outsideCalls.
func (a *pkgAnalysis) publicEntry(fn *ssa.Function, contexts []context) Entry {
	var entry Entry
	for _, c := range contexts {
		if !c.known {
			continue // the assumed outside caller covers an unknown one
		}
		entry.Unknown = entry.Unknown || c.unnamed
		for k := range c.locks {
			entry.addMaybe(k)
		}
		for k := range c.maybe {
			entry.addMaybe(k)
		}
	}
	if recv := fn.Signature.Recv(); recv != nil && ast.IsExported(fn.Name()) && a.ifaceTypes[recvTypeObj(recv.Type())] {
		entry.Unknown = entry.Unknown || a.outside.canCall(fn)
		entry.Async = true
	}
	return entry
}

// outsideCalls describes the calls of code outside of the package during which
// the package can hold a lock. Such code can call back a method of an object
// that it gets. For example, container/heap calls the method Less of its
// argument, and the callers of container/heap usually hold a lock.
type outsideCalls struct {
	types   map[*types.TypeName]bool // the types of the objects that the calls pass
	ifaces  []*types.Interface       // the same for an object behind an interface
	methods map[string]bool          // the methods that the calls name
}

// add records one call.
func (o *outsideCalls) add(site *CallSite, pkg *ssa.Package) {
	if site.Async || slices.ContainsFunc(site.Callees, func(fn *ssa.Function) bool { return fn.Package() == pkg }) {
		return
	}
	// The callers of a function that is not exported can hold a lock.
	if !site.Held.MayHold() && !liftable(site.Caller) && site.Caller.Parent() == nil {
		return
	}
	common := site.Instr.Common()
	if common.IsInvoke() {
		o.methods[common.Method.Name()] = true
	}
	for _, arg := range common.Args {
		if box, ok := arg.(*ssa.MakeInterface); ok {
			arg = box.X
		}
		if iface, ok := arg.Type().Underlying().(*types.Interface); ok {
			if iface.NumMethods() > 0 && !slices.Contains(o.ifaces, iface) {
				o.ifaces = append(o.ifaces, iface)
			}
		} else if obj := recvTypeObj(arg.Type()); obj != nil {
			o.types[obj] = true
		}
	}
}

// canCall reports whether one of the calls can lead to the method fn.
func (o *outsideCalls) canCall(fn *ssa.Function) bool {
	switch fn.Name() {
	case "Error", "Format", "GoString", "LogValue", "MarshalJSON", "MarshalText", "String":
		return true // each function that prints a value calls them
	}
	recv := fn.Signature.Recv().Type()
	return o.methods[fn.Name()] || o.types[recvTypeObj(recv)] ||
		slices.ContainsFunc(o.ifaces, func(iface *types.Interface) bool {
			obj, _, _ := types.LookupFieldOrMethod(iface, false, nil, fn.Name())
			return obj != nil && types.Implements(recv, iface)
		})
}

// recvTypeObj returns the declaration of the named type of a receiver,
// or nil.
func recvTypeObj(t types.Type) *types.TypeName {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	if named, ok := types.Unalias(t).(*types.Named); ok {
		return named.Obj()
	}
	return nil
}

// helperContexts returns one context for each known call and each use as
// a value of the declared function fn. A recursive call gives no context.
// A call from a function that has no entry context yet gives none either,
// and sets pending.
func (a *pkgAnalysis) helperContexts(fn *ssa.Function, sites []*CallSite) (contexts []context, pending bool) {
	uses := a.uses[fn]
	if len(sites)+len(uses) > 0 {
		contexts = make([]context, 0, len(sites)+len(uses))
	}
	fnInTest := a.inTestFile(fn)
	for _, site := range sites {
		if site.Caller == fn {
			continue // a recursive call repeats the outer context
		}
		if !fnInTest && a.inTestFile(site.Caller) {
			continue // a test may call a helper in ways production code does not
		}
		if a.entries[site.Caller] == nil {
			pending = true
			continue
		}
		c := a.stateAt(site.Caller, site.Instr, site, fn, nil)
		c.site = site
		contexts = append(contexts, c)
	}
	for _, u := range uses {
		if !fnInTest && a.inTestFile(u.in) {
			continue
		}
		if a.entries[u.in] == nil {
			pending = true
			continue
		}
		contexts = append(contexts, a.useContext(u, fn))
	}
	return contexts, pending
}

// stateAt returns the context of a function target that starts at the
// call instruction instr of function user. If site is non-nil it is used
// directly; if arg is nil, arguments are read from site.Instr.Common().
func (a *pkgAnalysis) stateAt(user *ssa.Function, instr ssa.Instruction, site *CallSite, target *ssa.Function, arg argFunc) context {
	uinfo, uentry := a.infos[user], a.entries[user]
	if uinfo == nil || uentry == nil {
		return context{async: true}
	}
	if _, isGo := instr.(*ssa.Go); isGo {
		return context{known: true, async: true}
	}
	if site == nil {
		if uinfo.sites == nil && len(uinfo.Calls) > 0 {
			uinfo.sites = make(map[ssa.Instruction]*CallSite, len(uinfo.Calls))
			for _, cs := range uinfo.Calls {
				uinfo.sites[cs.Instr] = cs
			}
		}
		site = uinfo.sites[instr]
		if site == nil {
			return context{async: true} // a defer that never runs normally
		}
	}
	locks, maybe, unknown := uentry.extend(site.Held)
	if unknown || uinfo.Opaque {
		return context{once: uentry.Once, async: uentry.Async}
	}
	c := context{
		known: true,
		once:  uentry.Once,
		async: uentry.Async,
		init:  a.runsInInit(user),
	}
	if len(locks) > 0 || len(maybe) > 0 {
		argFn := arg
		if argFn == nil {
			common := site.Instr.Common()
			argFn = func(i int) (ssa.Value, bool) { return callArg(common, target, i) }
		}
		for k, mode := range locks {
			names := keysInCallee(k, target, user, argFn)
			c.unnamed = c.unnamed || len(names) == 0
			for _, ck := range names {
				if c.locks == nil {
					c.locks = make(LockSet)
				}
				c.locks[ck] = mode
			}
		}
		for k := range maybe {
			names := keysInCallee(k, target, user, argFn)
			c.unnamed = c.unnamed || len(names) == 0
			for _, ck := range names {
				if _, held := c.locks[ck]; held {
					if c.mixed == nil {
						c.mixed = make(KeySet)
					}
					c.mixed[ck] = true
				} else {
					if c.maybe == nil {
						c.maybe = make(KeySet)
					}
					c.maybe[ck] = true
				}
			}
		}
	}
	if target.Parent() == nil {
		var common *ssa.CallCommon
		if arg == nil {
			common = site.Instr.Common()
		}
		for i := range target.Params {
			var v ssa.Value
			var ok bool
			if arg != nil {
				v, ok = arg(i)
			} else {
				v, ok = callArg(common, target, i)
			}
			if ok && isPointer(v.Type()) && a.private(uinfo, uinfo.fresh, v, instr) {
				if c.private == nil {
					c.private = make(map[int]bool)
				}
				c.private[i] = true
			}
		}
	}
	return c
}

func isPointer(t types.Type) bool {
	_, ok := t.Underlying().(*types.Pointer)
	return ok
}

// useContext classifies one use of the function target as a value:
//
//   - called directly, or deferred: the state at that point;
//   - started with go: no locks;
//   - passed to a lock wrapper: the state at the call plus the wrapper's
//     locks;
//   - passed to sync.Once.Do: the state at the call, marked once;
//   - the body of a range-over-func loop: the state at the loop;
//   - any other use: unknown.
func (a *pkgAnalysis) useContext(u use, target *ssa.Function) context {
	unknown := context{async: true}
	call, ok := u.instr.(ssa.CallInstruction)
	if !ok {
		return unknown
	}
	common := call.Common()
	// arg gives the values that reach the parameters of target. Only
	// the bound receiver of a method value is known.
	arg := func(i int) (ssa.Value, bool) {
		if i == 0 && u.recv != nil {
			return u.recv, true
		}
		return nil, false
	}
	here := func() context { return a.stateAt(u.in, u.instr, nil, target, arg) }

	if common.Value == u.value && !common.IsInvoke() {
		return here()
	}
	argIdx := slices.Index(common.Args, u.value)
	if argIdx < 0 {
		return unknown
	}
	if fn, ok := u.value.(*ssa.Function); ok && fn.Synthetic == "range-over-func yield" {
		return here()
	}
	callee := a.soleCallee(call)
	if callee == nil {
		return unknown
	}
	switch onceKind(callee) {
	case onceRuns:
		c := here()
		c.once = true
		return c
	case onceCreates:
		// sync.OnceFunc only wraps the function. It runs later, at most
		// once, in a context that is not known.
		return context{once: true, async: true}
	}
	sum := a.summary(callee)
	if sum == nil || !sum.IsLockWrapper || sum.WrapperParam != paramOfArg(common, callee, argIdx) {
		return unknown
	}
	c := here()
	if !c.known {
		return c
	}
	for _, t := range sum.WrapperLocks {
		k, ok := keyInCaller(t.Lock, common, callee, u.in)
		if !ok {
			return unknown // the wrapper holds a lock that has no name here
		}
		names := keysInCallee(k, target, u.in, arg)
		if len(names) == 0 {
			c.unnamed = true
			continue
		}
		for _, ck := range names {
			if c.locks == nil {
				c.locks = make(LockSet)
			}
			prev := c.locks[ck]
			if prev < t.Mode {
				c.locks[ck] = t.Mode
			}
			delete(c.maybe, ck)
			if t.Mode >= facts.LockExclusive || prev >= facts.LockExclusive || prev == facts.LockNone {
				delete(c.mixed, ck)
			}
		}
	}
	return c
}

const (
	onceRuns    = iota + 1 // (*sync.Once).Do: runs the argument now, at most once
	onceCreates            // sync.OnceFunc and friends: return a function that runs it later
)

// onceKind classifies the functions of package sync that run their
// function argument at most once. It returns 0 for any other function.
func onceKind(fn *ssa.Function) int {
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj.Pkg() == nil || obj.Pkg().Path() != "sync" {
		return 0
	}
	switch obj.Name() {
	case "Do":
		if engine.RecvName(obj) == "Once" {
			return onceRuns
		}
	case "OnceFunc", "OnceValue", "OnceValues":
		return onceCreates
	}
	return 0
}

// namedLocks returns the locks that the names of the methods ask their callers
// to hold; see namedLock. In some types, "Locked" refers to another lock: one of
// these methods then takes the main mutex. The names in such a type prove
// nothing.
func (a *pkgAnalysis) namedLocks(infos []*FuncInfo) map[*ssa.Function]engine.LockKey {
	byFn := make(map[*ssa.Function]*FuncInfo, len(infos))
	for _, fi := range infos {
		byFn[fi.Fn] = fi
	}
	named := make(map[*ssa.Function]engine.LockKey)
	other := make(map[*types.TypeName]bool)
	for _, fi := range infos {
		if k, ok := namedLock(fi.Fn); ok {
			named[fi.Fn] = k
			if takes(fi.Fn, k, byFn, make(map[*ssa.Function]bool)) {
				other[recvTypeObj(fi.Fn.Signature.Recv().Type())] = true
			}
		}
	}
	maps.DeleteFunc(named, func(fn *ssa.Function, _ engine.LockKey) bool {
		return other[recvTypeObj(fn.Signature.Recv().Type())]
	})
	return named
}

// takes reports whether fn, or a function of the package that it calls, can
// take the lock k of its frame, and fn does not release k before.
func takes(fn *ssa.Function, k engine.LockKey, infos map[*ssa.Function]*FuncInfo, seen map[*ssa.Function]bool) bool {
	fi := infos[fn]
	if fi == nil || seen[fn] {
		return false
	}
	seen[fn] = true
	released := func(at ssa.Instruction) bool {
		return slices.ContainsFunc(fi.Releases, func(r *LockRelease) bool {
			return r.Key == k && engine.MayPrecede(r.At, at, nil)
		})
	}
	if slices.ContainsFunc(fi.Acquires, func(l *LockAcquire) bool { return l.Key == k && !released(l.Instr) }) {
		return true
	}
	return slices.ContainsFunc(fi.Calls, func(site *CallSite) bool {
		if site.Async || released(site.Instr) {
			return false
		}
		common := site.Instr.Common()
		return slices.ContainsFunc(site.Callees, func(callee *ssa.Function) bool {
			return slices.ContainsFunc(keysInCallee(k, callee, fn, func(i int) (ssa.Value, bool) {
				return callArg(common, callee, i)
			}), func(inner engine.LockKey) bool { return takes(callee, inner, infos, seen) })
		})
	})
}

// namedLock returns the lock that the name of a method asks its callers to
// hold, for a name such as setStateLocked: the main mutex of the receiver.
func namedLock(fn *ssa.Function) (engine.LockKey, bool) {
	verb, ok := strings.CutSuffix(fn.Name(), "Locked")
	if !ok || verb == "" || fn.Signature.Recv() == nil {
		return engine.LockKey{}, false
	}
	for _, question := range []string{"is", "Is", "Not", "Un", "R"} {
		if strings.HasSuffix(verb, question) {
			return engine.LockKey{}, false
		}
	}
	obj := recvTypeObj(fn.Signature.Recv().Type())
	if obj == nil {
		return engine.LockKey{}, false
	}
	st, ok := obj.Type().Underlying().(*types.Struct)
	if !ok {
		return engine.LockKey{}, false
	}
	mutexes := mutexesOf(st)
	// The name can refer to the mutex of a parameter: sealLocked(s *stream)
	// of a type Spool seals a stream that is locked.
	for v := range fn.Signature.Params().Variables() {
		ptr, ok := v.Type().Underlying().(*types.Pointer)
		if !ok {
			continue
		}
		param, ok := ptr.Elem().Underlying().(*types.Struct)
		if engine.IsMutex(ptr.Elem()) || ok && len(mutexesOf(param)) > 0 {
			return engine.LockKey{}, false
		}
	}
	// A mutex for a special purpose has a longer name.
	if main := slices.IndexFunc(mutexes, func(name string) bool {
		return name == "mu" || name == "Mutex" || name == "RWMutex"
	}); main >= 0 {
		mutexes = mutexes[main : main+1]
	}
	if len(mutexes) != 1 {
		return engine.LockKey{}, false
	}
	return engine.LockKey{Origin: engine.LockOriginParamField, FieldPath: mutexes[0]}, true
}

// mutexesOf returns the names of the fields of st that are mutexes.
func mutexesOf(st *types.Struct) (names []string) {
	for f := range st.Fields() {
		if engine.IsMutex(f.Type()) {
			names = append(names, f.Name())
		}
	}
	return names
}

// assume changes an unknown entry to one that holds the lock k.
func (e *Entry) assume(k engine.LockKey) {
	e.Unknown, e.Named = false, true
	e.Maybe = maps.Clone(e.Maybe)
	delete(e.Maybe, k)
	e.Locks = maps.Clone(e.Locks)
	if e.Locks == nil {
		e.Locks = make(LockSet)
	}
	e.Locks[k] = facts.LockExclusive
}

// liftEntry computes the entry context of an unexported declared function
// from the contexts of its calls and uses.
//
// A lock becomes a requirement if every context that gives evidence about
// it holds it, or if at least liftRatio of them do with at most
// maxOutliers exceptions. A context that does not hold the lock gives no
// evidence against it in these cases:
//
//   - the context may hold the lock;
//   - the context holds a lock that has no name in this function;
//   - the object that owns the lock is still private at the call;
//   - the call runs during package initialization or inside sync.Once.
//
// If any context is unknown, there are no requirements.
func liftEntry(fn *ssa.Function, contexts []context, outliers *[]Outlier) Entry {
	if len(contexts) == 0 {
		return Entry{Unknown: true, Async: true}
	}
	entry := Entry{Once: true, Init: true}
	var candidates LockSet
	known := 0
	var private map[int]int // parameter index -> contexts that pass a private object
	for _, c := range contexts {
		entry.Once = entry.Once && c.once
		entry.Init = entry.Init && c.init && c.known && !c.async
		entry.Async = entry.Async || c.async || !c.known
		if !c.known {
			continue
		}
		known++
		entry.Unknown = entry.Unknown || c.unnamed
		for k, mode := range c.locks {
			if candidates == nil {
				candidates = make(LockSet)
			}
			prev, seen := candidates[k]
			if !seen || mode < prev {
				candidates[k] = mode
			}
			if c.mixed[k] || (seen && mode != prev) {
				entry.addMaybe(k) // held in different modes
			}
		}
		for k := range c.maybe {
			entry.addMaybe(k)
		}
		for i := range c.private {
			if private == nil {
				private = make(map[int]int)
			}
			private[i]++
		}
	}
	if known < len(contexts) {
		// Some caller is not known. It can hold any lock or none, so no
		// lock is a requirement.
		entry.Unknown = true
		for k := range candidates {
			entry.addMaybe(k)
		}
		return entry
	}
	if !entry.Async {
		for i, n := range private {
			if n == known {
				if entry.PrivateParams == nil {
					entry.PrivateParams = make(map[int]bool)
				}
				entry.PrivateParams[i] = true
			}
		}
	}

	for _, t := range candidates.Transitions() {
		holders, total := 0, 0
		var missing []*CallSite
		reportable := true
		for _, c := range contexts {
			if _, held := c.locks[t.Lock]; held {
				holders++
				total++
				continue
			}
			ownerIsPrivate := t.Lock.Origin == engine.LockOriginParamField && c.private[t.Lock.ParamIdx]
			if c.maybe[t.Lock] || c.unnamed || ownerIsPrivate || c.init || c.once {
				continue
			}
			total++
			missing = append(missing, c.site)
			reportable = reportable && c.site != nil
		}
		switch {
		case holders == total:
		case reportable && len(missing) <= maxOutliers && float64(holders) >= liftRatio*float64(total):
			if outliers != nil {
				for _, site := range missing {
					*outliers = append(*outliers, Outlier{
						Site: site, Callee: fn, Lock: t, Holders: holders, Total: total,
					})
				}
			}
		default:
			entry.addMaybe(t.Lock)
			continue
		}
		if entry.Locks == nil {
			entry.Locks = make(LockSet)
		}
		entry.Locks[t.Lock] = t.Mode
	}
	return entry
}

func (e *Entry) addMaybe(k engine.LockKey) {
	if e.Maybe == nil {
		e.Maybe = make(KeySet)
	}
	e.Maybe[k] = true
}

// indexUses finds every place where a function of the package is used as
// a value rather than called: closures, method values, and bare function
// names. It also finds the types that the package converts to an
// interface.
func (a *pkgAnalysis) indexUses() {
	a.uses = make(map[*ssa.Function][]use)
	a.ifaceTypes = make(map[*types.TypeName]bool)
	var buf [8]*ssa.Value
	for _, fn := range a.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if mi, ok := instr.(*ssa.MakeInterface); ok {
					if obj := recvTypeObj(mi.X.Type()); obj != nil {
						a.ifaceTypes[obj] = true
					}
				}
				if mc, ok := instr.(*ssa.MakeClosure); ok {
					target, recv := a.closureTarget(mc)
					if target == nil {
						continue
					}
					for _, ref := range *mc.Referrers() {
						a.uses[target] = append(a.uses[target], use{in: fn, instr: ref, value: mc, recv: recv})
					}
					continue
				}
				call, isCall := instr.(ssa.CallInstruction)
				for _, op := range instr.Operands(buf[:0]) {
					ref, ok := (*op).(*ssa.Function)
					if !ok {
						continue
					}
					target := a.wrappedFunc(ref)
					if target == nil {
						continue
					}
					// A direct call of a declared function is a call
					// site, not a use. A direct call of a closure
					// without free variables is a use: closures get
					// their context from uses only.
					if isCall && call.Common().Value == ref && target.Parent() == nil {
						continue
					}
					a.uses[target] = append(a.uses[target], use{in: fn, instr: instr, value: ref})
				}
			}
		}
	}
}

// closureTarget returns the source function behind a MakeClosure: the
// anonymous function itself, or the method of a method value together
// with its bound receiver.
func (a *pkgAnalysis) closureTarget(mc *ssa.MakeClosure) (target *ssa.Function, recv ssa.Value) {
	target = a.wrappedFunc(mc.Fn.(*ssa.Function))
	if target != nil && len(mc.Bindings) == 1 && target.Signature.Recv() != nil {
		recv = mc.Bindings[0]
	}
	return target, recv
}

// wrappedFunc returns fn itself if it is a source function, or the declared
// function behind a compiler-made wrapper or generic instance, or nil.
func (a *pkgAnalysis) wrappedFunc(fn *ssa.Function) *ssa.Function {
	if fn.Synthetic == "" || fn.Synthetic == "range-over-func yield" {
		return fn
	}
	if origin := fn.Origin(); origin != nil {
		return origin
	}
	obj, ok := fn.Object().(*types.Func)
	if !ok {
		return nil
	}
	return a.prog.SSA.Pkg.Prog.FuncValue(obj.Origin())
}

type affectedKey struct {
	fn   *ssa.Function
	lock engine.LockKey
}

// collectAffected finds the touches that hold lock only because fn has it
// as an entry lock: touches in fn, in its inline closures, and in the
// helpers that inherit the lock from fn.
func (a *pkgAnalysis) collectAffected(fn *ssa.Function, lock engine.LockKey, seen map[affectedKey]bool, out *[]AffectedTouch) {
	key := affectedKey{fn, lock}
	fi := a.infos[fn]
	if seen[key] || fi == nil {
		return
	}
	seen[key] = true
	if _, inherited := fi.Entry.Locks[lock]; !inherited {
		return
	}
	for _, t := range fi.Touches {
		_, held := t.Locks[lock]
		if held && t.held.status(lock).bits&facts.MustIfFree == 0 {
			*out = append(*out, AffectedTouch{Touch: t, Lock: lock})
		}
	}
	for _, anon := range fn.AnonFuncs {
		a.collectAffected(anon, lock, seen, out)
	}
	for _, site := range fi.Calls {
		for _, callee := range site.Callees {
			if callee.Parent() != nil {
				continue // closures are covered above
			}
			arg := func(i int) (ssa.Value, bool) { return callArg(site.Instr.Common(), callee, i) }
			for _, ck := range keysInCallee(lock, callee, fn, arg) {
				a.collectAffected(callee, ck, seen, out)
			}
		}
	}
}

// inTestFile reports whether fn is test code: it is in a test file, or its name tells that
// only tests call it, as SetClockForTest.
func (a *pkgAnalysis) inTestFile(fn *ssa.Function) bool {
	if name := engine.Frame(fn).Name(); strings.HasSuffix(name, "ForTest") || strings.HasSuffix(name, "ForTests") || strings.HasSuffix(name, "ForTesting") {
		return true
	}
	f := a.pass.Fset.File(fn.Pos())
	return f != nil && strings.HasSuffix(f.Name(), "_test.go")
}

// foreignCall tells if a function of another package of the module possibly waits for another
// goroutine, and if it possibly has a lock when it returns. The functions of other modules, such
// as a client of a database, wait for their own work, and seldom for the work of the program.
func (a *pkgAnalysis) foreignCall(fn *types.Func) engine.ForeignCall {
	if fn.Pkg() == nil || a.pass.Module == nil || !inModule(fn.Pkg().Path(), a.pass.Module.Path) {
		return engine.ForeignCall{}
	}
	out := engine.ForeignCall{Module: true}
	if known := a.foreignLockSummary(fn); known != nil {
		out.Waits, out.Claims = known.Waits, known.Claims
		out.Locks = len(known.Acquires) > 0 || known.UnknownAcquired
	}
	return out
}

// inModule reports whether the path of a package is in the module.
func inModule(pkg, module string) bool {
	rest, ok := strings.CutPrefix(pkg, module)
	return ok && module != "" && (rest == "" || rest[0] == '/')
}

// exportFacts attaches the final LockSummary to every declared function.
func (a *pkgAnalysis) exportFacts(infos []*FuncInfo) {
	aliases := aliasIndex{pkg: a.pass.Pkg}
	if a.hasLocks {
		aliases.findMutated(infos)
	}
	standard := engine.IsStdlibPkg(a.pass.Pkg.Path())
	if !standard {
		a.prog.FindWaiters(a.foreignCall)
	}
	for _, fi := range infos {
		obj, ok := fi.Fn.Object().(*types.Func)
		if !ok || fi.Fn.Parent() != nil {
			continue
		}
		sum := *fi.Summary
		sum.ReturnedAliases = aliases.returned(fi)
		sum.Waits = !standard && a.prog.MayWait(fi.Fn)
		sum.Claims = !standard && a.prog.Claims(fi.Fn)
		facts.ExportLockSummary(a.pass, obj, &sum)
	}
}
