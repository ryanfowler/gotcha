package lockset

import (
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// valueEffect returns the effect of a call of the function value v, in the frame of fa.fn, which has v. It follows v to the functions that it
// can be, and joins their effects. The call graph often does not know them, or does not know which lock they release:
//
//	unlock := r.lock() // return r.mu.Unlock
//	defer func() { unlock() }()
//	unlock()
//	unlock = r.lockAll()
//
// The effect is nil if v can only be nil. isUnseen is true if v can be a function that the code does not show. This function has no effect, but
// if a call gives it and also acquires a lock, it most likely releases a lock. known has the results for the values that the search already
// examined.
func (fa *funcAnalysis) valueEffect(v ssa.Value, known map[ssa.Value]funcEffect) funcEffect {
	if e, ok := known[v]; ok || engine.IsNilConst(v) {
		return e
	}
	known[v] = funcEffect{}
	var e *Effect
	var from []ssa.Value // the values that v can be
	isShown := true
	hidden := &Effect{}
	inFrame := func(k engine.LockKey) (engine.LockKey, bool) { return k, k.IsGlobal() }
	switch x := v.(type) {
	case *ssa.Function:
		e = fa.effectOf(x, nil)
	case *ssa.MakeClosure:
		e = fa.effectOf(x.Fn.(*ssa.Function), x.Bindings)
	case *ssa.Phi:
		from = x.Edges
	case *ssa.ChangeType:
		from = []ssa.Value{x.X}
	case *ssa.Call, *ssa.Extract:
		if made, index := engine.CalledFor(v); made != nil && made.Call.StaticCallee() != nil {
			callee := engine.Declared(made.Call.StaticCallee())
			for _, b := range callee.Blocks {
				if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && index < len(ret.Results) {
					from = append(from, ret.Results[index])
				}
			}
			if fa.calleeEffect(made).acquires() {
				hidden = &Effect{UnknownReleased: true}
			}
			inFrame = func(k engine.LockKey) (engine.LockKey, bool) { return keyInCaller(k, &made.Call, callee, fa.fn) }
		}
		isShown = len(from) > 0
	default:
		if load, ok := v.(*ssa.UnOp); ok {
			from = engine.AssignedValues(load.X)
		}
		if from == nil {
			from, isShown = fa.pkg.prog.ValuesOf(v)
		}
	}
	for _, value := range from {
		in := fa.fn
		if parent := value.Parent(); parent != nil {
			in = parent
		}
		result := (&funcAnalysis{pkg: fa.pkg, fn: in}).valueEffect(value, known)
		next := result.effect
		isShown = isShown && !result.isUnseen
		if next == nil {
			continue
		}
		if engine.Frame(in) != engine.Frame(fa.fn) {
			moved := next.inFrame(inFrame)
			next = &moved
		}
		if e != nil {
			both := joinEffects(*e, *next)
			next = &both
		}
		e = next
	}
	if !isShown {
		if e != nil {
			both := joinEffects(*e, *hidden)
			hidden = &both
		}
		e = hidden
	}
	known[v] = funcEffect{e, !isShown}
	return known[v]
}

type funcEffect struct {
	effect   *Effect
	isUnseen bool
}

// effectOf returns the effect of a call of the function or the method value fn with these bindings.
func (fa *funcAnalysis) effectOf(fn *ssa.Function, bindings []ssa.Value) *Effect {
	fn = engine.Declared(engine.MethodOf(fn))
	call := &ssa.CallCommon{Value: fn, Args: bindings} // the binding of a method value is its receiver
	e := effectInCaller(fa.pkg.summary(fn), call, fn, fa.fn)
	if op, ok := classifyLockOp(call); ok && !op.try {
		e = fa.lockEffect(op)
	}
	return &e
}
