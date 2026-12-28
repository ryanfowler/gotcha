package races

import (
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// isCancelConstructor reports whether call is context.WithCancel or
// context.WithCancelCause and returns its parent context argument.
// WithTimeout and WithDeadline are excluded because timers can cancel them
// without an explicit cancel call.
func isCancelConstructor(call *ssa.Call) (ssa.Value, bool) {
	if call != nil && len(call.Call.Args) >= 1 &&
		engine.FuncIs(engine.CalleeOf(&call.Call), "context.WithCancel", "context.WithCancelCause") {
		return call.Call.Args[0], true
	}
	return nil, false
}

// isWithValueCall reports whether call is context.WithValue and returns its
// parent context argument.
func isWithValueCall(call *ssa.Call) (ssa.Value, bool) {
	if call != nil && len(call.Call.Args) >= 1 &&
		engine.FuncIs(engine.CalleeOf(&call.Call), "context.WithValue") {
		return call.Call.Args[0], true
	}
	return nil, false
}

// cancelTreeRoot returns the root local context.WithCancel(Background/TODO)
// call that governs v's cancellation tree, or nil if v's cancellation tree
// depends on an external/unknown context or timer.
func cancelTreeRoot(v ssa.Value) *ssa.Call {
	for range engine.MaxSteps {
		if v == nil {
			return nil
		}
		switch x := engine.Origin(v).(type) {
		case *ssa.Extract:
			if x.Index != 0 {
				return nil
			}
			call, ok := x.Tuple.(*ssa.Call)
			if !ok {
				return nil
			}
			parent, ok := isCancelConstructor(call)
			if !ok {
				return nil
			}
			if isUncancelableContext(parent) {
				return call
			}
			v = parent
		case *ssa.Call:
			if parent, ok := isWithValueCall(x); ok {
				v = parent
				continue
			}
			return nil
		case *ssa.ChangeInterface:
			v = x.X
		default:
			return nil
		}
	}
	return nil
}

// cancelDoneObject returns the root local cancellation tree call if ch is the
// result of ctx.Done() on a locally rooted cancellation tree.
func cancelDoneObject(ch ssa.Value) *ssa.Call {
	call, ok := ch.(*ssa.Call)
	if !ok || !call.Call.IsInvoke() {
		return nil
	}
	if !engine.IsNamed(call.Call.Value.Type(), "context", "Context") || call.Call.Method.Name() != "Done" {
		return nil
	}
	return cancelTreeRoot(call.Call.Value)
}

// cancelSignalers returns every function that can cancel any context in the
// locally rooted cancellation tree starting at root. ok is false if any context
// or cancel func in the tree escapes to unknown code or derives a timed child.
func (c *checker) cancelSignalers(root *ssa.Call) (map[*ssa.Function]bool, bool) {
	users := make(map[*ssa.Function]bool)
	seenCtx := make(map[ssa.Value]bool)
	seenCancel := make(map[ssa.Value]bool)

	var visitCtx func(v ssa.Value) bool
	var visitCancel func(v ssa.Value) bool

	visitTreeCall := func(call *ssa.Call) bool {
		if call.Referrers() == nil {
			return false
		}
		for _, ref := range *call.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef:
			case *ssa.Extract:
				switch x.Index {
				case 0:
					if !visitCtx(x) {
						return false
					}
				case 1:
					if !visitCancel(x) {
						return false
					}
				default:
					return false
				}
			default:
				return false
			}
		}
		return true
	}

	visitCtx = func(v ssa.Value) bool {
		if seenCtx[v] {
			return true
		}
		seenCtx[v] = true
		if v.Referrers() == nil {
			return false
		}
		for _, ref := range *v.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
			case *ssa.ChangeInterface, *ssa.ChangeType:
				if !visitCtx(x.(ssa.Value)) {
					return false
				}
			case *ssa.Store:
				alloc, ok := x.Addr.(*ssa.Alloc)
				if !ok || x.Val != v {
					return false
				}
				if !visitCell(alloc, visitCtx) {
					return false
				}
			case *ssa.MakeClosure:
				fn, ok := x.Fn.(*ssa.Function)
				if !ok {
					return false
				}
				for i, b := range x.Bindings {
					if b == v && !visitCtx(fn.FreeVars[i]) {
						return false
					}
				}
			case ssa.CallInstruction:
				common := x.Common()
				if common.IsInvoke() {
					if common.Value == v && engine.IsNamed(v.Type(), "context", "Context") {
						switch common.Method.Name() {
						case "Done", "Err", "Value", "Deadline":
							continue
						}
					}
					return false
				}
				if call, ok := x.(*ssa.Call); ok {
					if parent, isChild := isCancelConstructor(call); isChild && parent == v {
						if !visitTreeCall(call) {
							return false
						}
						continue
					}
					if parent, isWV := isWithValueCall(call); isWV && parent == v {
						if !visitCtx(call) {
							return false
						}
						continue
					}
				}
				callee := common.StaticCallee()
				if callee == nil || !c.isLocal(callee) || len(common.Args) != len(callee.Params) {
					return false
				}
				for i, arg := range common.Args {
					if arg == v && !visitCtx(callee.Params[i]) {
						return false
					}
				}
			default:
				return false
			}
		}
		return true
	}

	visitCancel = func(v ssa.Value) bool {
		if seenCancel[v] {
			return true
		}
		seenCancel[v] = true
		if v.Referrers() == nil {
			return false
		}
		for _, ref := range *v.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
			case *ssa.ChangeType:
				if !visitCancel(x) {
					return false
				}
			case *ssa.Store:
				alloc, ok := x.Addr.(*ssa.Alloc)
				if !ok || x.Val != v {
					return false
				}
				if !visitCell(alloc, visitCancel) {
					return false
				}
			case *ssa.MakeClosure:
				fn, ok := x.Fn.(*ssa.Function)
				if !ok {
					return false
				}
				for i, b := range x.Bindings {
					if b == v && !visitCancel(fn.FreeVars[i]) {
						return false
					}
				}
			case ssa.CallInstruction:
				common := x.Common()
				if !common.IsInvoke() && common.Value == v {
					users[x.Parent()] = true
					continue
				}
				callee := common.StaticCallee()
				if callee == nil || !c.isLocal(callee) || len(common.Args) != len(callee.Params) {
					return false
				}
				for i, arg := range common.Args {
					if arg == v && !visitCancel(callee.Params[i]) {
						return false
					}
				}
			default:
				return false
			}
		}
		return true
	}

	return users, visitTreeCall(root)
}

// visitCell follows loads and closure captures of cell. Stores are allowed
// only into a local Alloc, not through a closure FreeVar.
func visitCell(cell ssa.Value, visit func(ssa.Value) bool) bool {
	if cell.Referrers() == nil {
		return false
	}
	for _, ref := range *cell.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.Store:
			if _, local := cell.(*ssa.Alloc); !local || x.Addr != cell {
				return false
			}
		case *ssa.UnOp:
			if !isLoad(x) || !visit(x) {
				return false
			}
		case *ssa.MakeClosure:
			fn, ok := x.Fn.(*ssa.Function)
			if !ok {
				return false
			}
			for i, b := range x.Bindings {
				if b == cell && !visitCell(fn.FreeVars[i], visit) {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// isCancelErrCall reports whether call is ctx.Err() on a locally rooted
// cancellation tree and returns that tree's root call.
func isCancelErrCall(call *ssa.Call) *ssa.Call {
	if call == nil || !call.Call.IsInvoke() {
		return nil
	}
	if !engine.IsNamed(call.Call.Value.Type(), "context", "Context") || call.Call.Method.Name() != "Err" {
		return nil
	}
	return cancelTreeRoot(call.Call.Value)
}

// contextParent returns the parent context argument of a standard
// context.With* constructor call if x extracts result idx from it.
func contextParent(x *ssa.Extract, idx int) (ssa.Value, bool) {
	if x.Index != idx {
		return nil, false
	}
	call, ok := x.Tuple.(*ssa.Call)
	if !ok || call.Call.IsInvoke() || len(call.Call.Args) < 1 {
		return nil, false
	}
	callee := call.Call.StaticCallee()
	if callee == nil || callee.Object() == nil || callee.Object().Pkg() == nil || callee.Object().Pkg().Path() != "context" {
		return nil, false
	}
	switch callee.Object().Name() {
	case "WithCancel", "WithCancelCause", "WithTimeout", "WithTimeoutCause", "WithDeadline", "WithDeadlineCause":
		return call.Call.Args[0], true
	}
	return nil, false
}

// canEnd reports whether the function cancel possibly ends ctx. The answer is no if cancel comes from a constructor that did not make ctx or a
// parent of ctx.
func canEnd(cancel, ctx ssa.Value) bool {
	made, ok := engine.Origin(cancel).(*ssa.Extract)
	for range engine.MaxSteps {
		if !ok {
			break
		}
		switch x := engine.Origin(ctx).(type) {
		case *ssa.Extract:
			if x.Tuple == made.Tuple {
				return true
			}
			ctx, ok = contextParent(x, 0)
		case *ssa.Call:
			if isUncancelableContext(x) {
				return false
			}
			ctx, ok = isWithValueCall(x)
		case *ssa.ChangeInterface:
			ctx = x.X
		case *ssa.Parameter:
			return x.Parent() != made.Parent() // the context was there before the call of the constructor
		default:
			return true
		}
	}
	return true
}

// isStandardContextTree reports whether ctx is rooted at context.Background()
// or context.TODO() via standard context constructors only (so no custom
// parent context can inject a blocking AfterFunc stop callback).
func isStandardContextTree(v ssa.Value) bool {
	for range engine.MaxSteps {
		if v == nil {
			return false
		}
		v = engine.Origin(v)
		if isUncancelableContext(v) {
			return true
		}
		switch x := v.(type) {
		case *ssa.Extract:
			parent, ok := contextParent(x, 0)
			if !ok {
				return false
			}
			v = parent
		case *ssa.Call:
			parent, ok := isWithValueCall(x)
			if !ok {
				return false
			}
			v = parent
		case *ssa.ChangeInterface:
			v = x.X
		default:
			return false
		}
	}
	return false
}

// cancelFuncOriginatesFromContext reports whether v is a cancel function
// directly returned by a standard context.With* constructor whose parent chain
// is rooted at context.Background() or context.TODO() (so calling it only
// signals cancellation and cannot invoke a custom parent's blocking stop hook).
func cancelFuncOriginatesFromContext(v ssa.Value) bool {
	if v == nil {
		return false
	}
	x, ok := engine.Origin(v).(*ssa.Extract)
	if !ok {
		return false
	}
	parent, ok := contextParent(x, 1)
	return ok && isStandardContextTree(parent)
}

// isContextSelectState checks whether st receives from a locally rooted
// cancellation tree's Done() channel.
func cancelSelectObject(st *ssa.SelectState) *ssa.Call {
	if st == nil || st.Dir != types.RecvOnly {
		return nil
	}
	return cancelDoneObject(st.Chan)
}
