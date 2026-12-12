package races

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/goguard/internal/engine"
)

// hearing decides whether a wait in the function of a summary can be a
// wait for one of its goroutines, speaker. A wait on a channel that the
// goroutine does not use orders nothing:
//
//	go func() { n = 1; close(first) }()
//	go func() { close(second) }()
//	<-second
//	use(n)
//
// Another goroutine can pass a signal on. The wait is deaf to the speaker
// only if this is not possible either. The check covers the channels and
// wait groups that the function creates and whose uses are all known. Any
// other wait can be for the speaker.
type hearing struct {
	c       *checker
	s       *summary
	speaker spawn
	// deafTo holds the objects that have an answer. An object in progress
	// counts as deaf: a signal must come from the speaker, and not from a
	// cycle of goroutines.
	deafTo map[ssa.Value]bool
}

func (c *checker) hearing(s *summary, g spawn) *hearing {
	return &hearing{c: c, s: s, speaker: g, deafTo: make(map[ssa.Value]bool)}
}

// deaf reports whether an instruction that waits cannot wait for the
// speaker.
func (h *hearing) deaf(instr ssa.Instruction) bool {
	if h == nil {
		return false
	}
	objects, ok := waitsOn(instr)
	if !ok {
		return false
	}
	for _, object := range objects {
		if !h.deafObject(object) {
			return false
		}
	}
	return true
}

// deafCase is deaf for one case of a select statement.
func (h *hearing) deafCase(st *ssa.SelectState) bool {
	return h != nil && h.deafObject(channelObject(st.Chan))
}

func (h *hearing) deafObject(object ssa.Value) bool {
	if object == nil || object.Parent() != h.s.fn || len(h.s.spawns) >= maxSpawns {
		return false
	}
	if deaf, ok := h.deafTo[object]; ok {
		return deaf
	}
	h.deafTo[object] = true
	deaf := h.allDeaf(object)
	h.deafTo[object] = deaf
	return deaf
}

// allDeaf reports whether no goroutine that signals on the object can be,
// or can hear, the speaker.
func (h *hearing) allDeaf(object ssa.Value) bool {
	users, ok := h.c.signalers(object)
	if !ok {
		return false
	}
	for user := range users {
		if user == h.s.fn {
			continue
		}
		if h.c.runs(h.speaker)[user] {
			return false
		}
		known := false
		for _, g := range h.s.spawns {
			fns := h.c.runs(g)
			if !fns[user] {
				continue
			}
			known = true
			for fn := range fns {
				for _, b := range fn.Blocks {
					for _, instr := range b.Instrs {
						if h.c.calleeIn(instr, fns) {
							continue // its instructions have their own check
						}
						if h.c.orders.of(instr).acquire != 0 && !h.deaf(instr) {
							return false
						}
					}
				}
			}
		}
		if !known {
			return false
		}
	}
	return true
}

// calleeIn reports whether an instruction is a call of one of the
// functions.
func (c *checker) calleeIn(instr ssa.Instruction, fns map[*ssa.Function]bool) bool {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return false
	}
	callee := c.callee(call)
	return callee != nil && fns[callee]
}

// runs returns the functions that can run in a goroutine, or in a
// goroutine that it starts, as far as the package is known.
func (c *checker) runs(g spawn) map[*ssa.Function]bool {
	key := summaryKey{g.body, g.ctx.key()}
	if out, ok := c.reached[key]; ok {
		return out
	}
	out := make(map[*ssa.Function]bool)
	var visit func(fn *ssa.Function)
	visit = func(fn *ssa.Function) {
		if fn == nil || out[fn] || !c.isLocal(fn) {
			return
		}
		out[fn] = true
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				for _, op := range instr.Operands(nil) {
					if cb, ok := c.resolve(*op, nil); ok {
						visit(cb.fn)
					}
				}
				if call, ok := instr.(ssa.CallInstruction); ok {
					for _, callee := range c.prog.Callees(call) {
						visit(callee)
					}
				}
			}
		}
	}
	visit(g.body)
	for _, cb := range g.ctx {
		visit(cb.fn)
	}
	c.reached[key] = out
	return out
}

// waitsOn returns the objects on which an instruction waits. An object is
// nil if it is not known. ok is false if the instruction is not a direct
// wait.
func waitsOn(instr ssa.Instruction) (objects []ssa.Value, ok bool) {
	switch x := instr.(type) {
	case *ssa.UnOp:
		if x.Op == token.ARROW {
			return []ssa.Value{channelObject(x.X)}, true
		}
	case *ssa.Send:
		return []ssa.Value{channelObject(x.Chan)}, true
	case *ssa.Select:
		for _, st := range x.States {
			if !isTimer(st.Chan) {
				objects = append(objects, channelObject(st.Chan))
			}
		}
		return objects, true
	case *ssa.Call:
		if callee := x.Call.StaticCallee(); callee != nil && len(x.Call.Args) == 1 {
			if m, ok := callee.Object().(*types.Func); ok && isWaitGroupMethod(m) && m.Name() == "Wait" {
				return []ssa.Value{groupObject(x.Call.Args[0])}, true
			}
		}
	}
	return nil, false
}

func isWaitGroupMethod(m *types.Func) bool {
	return m.Pkg() != nil && m.Pkg().Path() == "sync" && recvName(m) == "WaitGroup"
}

// channelObject returns the instruction that makes a channel, or nil.
func channelObject(v ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.MakeChan:
			return x
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.UnOp:
			if value, ok := engine.SoleValue(x.X); ok && isLoad(x) {
				v = value
				continue
			}
		}
		break
	}
	return nil
}

// groupObject returns the variable that holds a wait group, or nil.
func groupObject(v ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		var ok bool
		switch x := v.(type) {
		case *ssa.Alloc:
			return x
		case *ssa.FreeVar:
			v, ok = engine.CapturedValue(x)
		case *ssa.UnOp:
			v, ok = engine.SoleValue(x.X)
		}
		if !ok {
			break
		}
	}
	return nil
}

// signalers returns the functions that can signal on a channel or a wait
// group. ok is false if code that is not known can use the object.
func (c *checker) signalers(object ssa.Value) (users map[*ssa.Function]bool, ok bool) {
	users = make(map[*ssa.Function]bool)
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value) bool
	visit = func(v ssa.Value) bool {
		if seen[v] {
			return true
		}
		seen[v] = true
		if v.Referrers() == nil {
			return false
		}
		for _, ref := range *v.Referrers() {
			ok := false
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
				ok = true
			case *ssa.Send:
				users[x.Parent()] = true
				ok = x.X != v
			case *ssa.Select:
				users[x.Parent()] = true
				ok = true
				for _, st := range x.States {
					ok = ok && st.Send != v
				}
			case *ssa.UnOp:
				if ok = true; x.Op == token.ARROW {
					users[x.Parent()] = true
				} else {
					ok = visit(x)
				}
			case *ssa.ChangeType:
				ok = visit(x)
			case *ssa.Store:
				if ok = x.Addr == v; !ok {
					// The object is the value of a variable.
					if value, sole := engine.SoleValue(x.Addr); sole && value == v {
						ok = visit(x.Addr)
					}
				}
			case *ssa.MakeClosure:
				fn := x.Fn.(*ssa.Function)
				ok = true
				for i, b := range x.Bindings {
					if b == v {
						ok = ok && c.isLocal(fn) && visit(fn.FreeVars[i])
					}
				}
			case ssa.CallInstruction:
				ok = c.signalsInCall(x, v, users, visit)
			}
			if !ok {
				return false
			}
		}
		return true
	}
	return users, visit(object)
}

// signalsInCall handles a call that gets the object v; see signalers.
func (c *checker) signalsInCall(call ssa.CallInstruction, v ssa.Value, users map[*ssa.Function]bool, visit func(ssa.Value) bool) bool {
	common := call.Common()
	if b, ok := common.Value.(*ssa.Builtin); ok {
		if b.Name() == "close" {
			users[call.Parent()] = true
		}
		return true
	}
	callee := common.StaticCallee()
	if callee == nil || common.IsInvoke() {
		return false
	}
	if m, ok := callee.Object().(*types.Func); ok && isWaitGroupMethod(m) {
		switch m.Name() {
		case "Wait":
		case "Go":
			cb, known := c.resolve(common.Args[1], nil)
			if !known {
				return false
			}
			users[cb.fn] = true
		default:
			users[call.Parent()] = true
		}
		return true
	}
	if !c.isLocal(callee) || len(common.Args) != len(callee.Params) {
		return false
	}
	for i, arg := range common.Args {
		if arg == v && !visit(callee.Params[i]) {
			return false
		}
	}
	return true
}
