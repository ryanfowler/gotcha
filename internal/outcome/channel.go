package outcome

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// channelUses holds the operations of the code on a channel that only one function, and its function literals, can use.
type channelUses struct {
	sends    []ssa.Instruction // also the select statements
	receives []ssa.Instruction
	closes   []ssa.Instruction
}

// usesOf returns the operations on the channel that made makes. ok is false if other code can get the channel.
func usesOf(made *ssa.MakeChan) (uses channelUses, ok bool) {
	return uses, uses.add(made, make(map[ssa.Value]bool))
}

func (u *channelUses) add(ch ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[ch] {
		return true
	}
	seen[ch] = true
	for _, ref := range *ch.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.ChangeType:
			if !u.add(x, seen) {
				return false
			}
		case *ssa.UnOp:
			if x.Op != token.ARROW {
				return false
			}
			u.receives = append(u.receives, x)
		case *ssa.Send:
			if x.X == ch {
				return false
			}
			u.sends = append(u.sends, x)
		case *ssa.Select:
			for _, state := range x.States {
				switch {
				case state.Send == ch:
					return false
				case state.Chan != ch:
				case state.Dir == types.SendOnly:
					u.sends = append(u.sends, x)
				default:
					u.receives = append(u.receives, x)
				}
			}
		case ssa.CallInstruction:
			if !u.addCall(x, ch, seen) {
				return false
			}
		case *ssa.MakeClosure:
			for i, bound := range x.Bindings {
				if bound == ch && !u.add(x.Fn.(*ssa.Function).FreeVars[i], seen) {
					return false
				}
			}
		case *ssa.Store:
			// A function literal that uses a variable keeps it in memory.
			variable, ok := x.Addr.(*ssa.Alloc)
			if !ok || x.Val != ch || !u.addVariable(variable, x, seen) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (u *channelUses) addCall(call ssa.CallInstruction, ch ssa.Value, seen map[ssa.Value]bool) bool {
	common := call.Common()
	if builtin, ok := common.Value.(*ssa.Builtin); ok {
		switch builtin.Name() {
		case "close":
			u.closes = append(u.closes, call)
		case "len", "cap":
		default:
			return false
		}
		return true
	}
	callee := common.StaticCallee()
	if callee == nil || len(callee.Blocks) == 0 {
		if engine.SSAFuncIs(callee, "os/signal.Notify") {
			u.sends = append(u.sends, call)
			return true
		}
		return engine.SSAFuncIs(callee, "os/signal.Stop")
	}
	for i, arg := range common.Args {
		if arg == ch && (i >= len(callee.Params) || !u.add(callee.Params[i], seen)) {
			return false
		}
	}
	return true
}

// addVariable adds the operations on the channel in variable, which gets no other value than the one of store.
func (u *channelUses) addVariable(variable ssa.Value, store *ssa.Store, seen map[ssa.Value]bool) bool {
	return !slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef:
			return false
		case *ssa.Store:
			return x != store
		case *ssa.UnOp:
			return !u.add(x, seen)
		case *ssa.MakeClosure:
			for i, bound := range x.Bindings {
				if bound == variable && !u.addVariable(x.Fn.(*ssa.Function).FreeVars[i], store, seen) {
					return true
				}
			}
			return false
		}
		return true
	})
}

// localChannel returns the operations on the channel ch, if only its function can use it.
func localChannel(ch ssa.Value) (made *ssa.MakeChan, uses channelUses, ok bool) {
	made, ok = engine.Origin(ch).(*ssa.MakeChan)
	if !ok {
		return nil, uses, false
	}
	uses, ok = usesOf(made)
	return made, uses, ok
}

// NeverReady reports whether the case state of sel can never run: its channel is nil, no code does the opposite operation, or the context
// of the channel never ends before sel. It returns false if the code does not show this.
func NeverReady(sel *ssa.Select, state *ssa.SelectState) bool {
	if engine.IsNilConst(state.Chan) || neverDone(sel, state.Chan) {
		return true
	}
	made, uses, ok := localChannel(state.Chan)
	switch {
	case !ok:
		return false
	case state.Dir == types.RecvOnly:
		return len(uses.sends) == 0 && len(uses.closes) == 0
	}
	size, isConst := made.Size.(*ssa.Const)
	return isConst && size.Int64() == 0 && len(uses.receives) == 0 && len(uses.closes) == 0
}

// neverDone reports whether ch is the channel of a context that never ends before sel.
func neverDone(sel *ssa.Select, ch ssa.Value) bool {
	call, ok := engine.Origin(ch).(*ssa.Call)
	return ok && isDone(&call.Call) && engine.TypeIs(call.Call.Value.Type(), "context.Context") && neverEnds(call.Call.Value, sel)
}

// neverEnds reports whether the context ctx never ends before sel: it has no time limit, and only the function of sel can cancel it, but does
// this later:
//
//	ctx, cancel := context.WithCancel(context.Background())
//	defer cancel()
//	select {
//	case <-ctx.Done(): // never runs
func neverEnds(ctx ssa.Value, sel *ssa.Select) bool {
	switch x := engine.Origin(ctx).(type) {
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		return engine.SSAFuncIs(callee, "context.Background", "context.TODO", "context.WithoutCancel") ||
			engine.SSAFuncIs(callee, "context.WithValue") && neverEnds(x.Call.Args[0], sel)
	case *ssa.Extract:
		made, ok := x.Tuple.(*ssa.Call)
		return ok && x.Index == 0 && engine.SSAFuncIs(made.Call.StaticCallee(), "context.WithCancel", "context.WithCancelCause") &&
			every(*made.Referrers(), func(ref ssa.Instruction) bool {
				cancel, ok := ref.(*ssa.Extract)
				return !ok || cancel.Index == 0 || every(*cancel.Referrers(), func(use ssa.Instruction) bool { return isCallAfter(use, cancel, sel) })
			}) && neverEnds(made.Call.Args[0], sel)
	}
	return false
}

// isCallAfter reports whether use only calls the function cancel, and never before sel.
func isCallAfter(use ssa.Instruction, cancel *ssa.Extract, sel *ssa.Select) bool {
	switch x := use.(type) {
	case *ssa.DebugRef:
		return true
	case *ssa.Call:
		return x.Call.Value == cancel && x.Parent() == sel.Parent() && !engine.MayPrecede(x, sel, cancel)
	case *ssa.Defer:
		return x.Call.Value == cancel && x.Parent() == sel.Parent()
	}
	return false
}

// surelyReady reports whether the case state of sel can run each time that the function gets to sel, so that the default case does
// not run: the function closed the channel before, or the channel has a value or a free place that no other code uses. For the second
// condition, the same run of the function makes the channel: a function literal can run more than one time with one channel.
func surelyReady(sel *ssa.Select, state *ssa.SelectState) bool {
	made, uses, ok := localChannel(state.Chan)
	if !ok {
		return false
	}
	before := func(instr ssa.Instruction) bool {
		_, isDefer := instr.(*ssa.Defer)
		_, isGo := instr.(*ssa.Go)
		return !isDefer && !isGo && instr.Parent() == sel.Parent() && engine.Dominates(instr, sel)
	}
	once := made.Parent() == sel.Parent() && !engine.Reaches(sel, sel, func(instr ssa.Instruction) bool { return instr == made }, nil)
	if state.Dir == types.SendOnly {
		size, isConst := made.Size.(*ssa.Const)
		return isConst && size.Int64() > 0 && once && len(uses.sends) == 1 && len(uses.closes) == 0
	}
	if slices.ContainsFunc(uses.closes, before) {
		return true
	}
	return once && len(uses.receives) == 1 && slices.ContainsFunc(uses.sends, func(instr ssa.Instruction) bool {
		_, isSend := instr.(*ssa.Send)
		return isSend && before(instr)
	})
}

// received tells what the receive get of the form v, ok := <-ch gives for ok: always tells that ok is always true, because no code closes
// the channel. never tells that ok is always false, because no code sends. The receive then waits until code closes the channel.
func received(get *ssa.UnOp) (always, never bool) {
	_, uses, ok := localChannel(get.X)
	if !ok {
		return false, false
	}
	if len(uses.closes) == 0 {
		return true, false
	}
	return false, len(uses.sends) == 0
}
