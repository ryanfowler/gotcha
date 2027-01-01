package locks

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// This file finds the channels that work as a mutex. A channel with room for one value gives a turn to the goroutine that sends on it,
// until this goroutine receives the value:
//
//	s.turn <- struct{}{}
//	defer func() { <-s.turn }()
//
// Only one goroutine has the turn if each receive in the package comes from a goroutine that has it. A receive of other code would
// let a second goroutine send. Each doubt thus means that the channel gives no turn.

// turn is a field with a channel, and what the package does with it.
type turn struct {
	r     *runner
	field *types.Var
	funcs []*ssa.Function // all the functions of the package
	// ops has the sends and the receives on the channel, and releases has the functions that only receive for their callers.
	ops      map[*ssa.Function][]turnOp
	releases map[*ssa.Function]engine.LockKey
	called   map[*ssa.Function]bool   // the functions that the package calls by name
	known    map[turnFlow]*turnStates // see flow; nil during the search
	broken   bool                     // a goroutine without the turn possibly receives
}

// turnOp is a send or a receive. at is a select statement if the operation is one of its cases.
type turnOp struct {
	at       ssa.Instruction
	state    *ssa.SelectState // nil without a select statement
	key      engine.LockKey   // the channel; not valid if stable is false
	stable   bool             // key names the same channel in the complete function
	receives bool
}

// turnState is a set of the states in which a run can be.
type turnState uint8

const (
	turnFree turnState = 1 << iota
	turnHeld
	turnOwed // the run has the turn, and a deferred call releases it
)

type turnFlow struct {
	fn  *ssa.Function
	key engine.LockKey
}

// turnStates has the states at the start of each block of a function, and at its return statements.
type turnStates struct {
	blocks  []turnState
	returns turnState
}

// takeTurns reports whether the goroutines at a and b must both have the turn of one channel. The two places have a lock in common:
// one waits for the lock that the other one holds. If the channel is in the object that contains the locks, it is thus the same channel.
func (ds *deadlockState) takeTurns(a, b *lockOrder) bool {
	if a.paramIdx < 0 || b.paramIdx < 0 || a.to.id != b.from.id && b.to.id != a.from.id {
		return false
	}
	object, ok := engine.Deref(a.fn.Params[a.paramIdx].Type()).Underlying().(*types.Struct)
	if !ok {
		return false
	}
	other, ok := engine.Deref(b.fn.Params[b.paramIdx].Type()).Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for field := range object.Fields() {
		if !engine.IsChan(field.Type()) || !slices.Contains(slices.Collect(other.Fields()), field) {
			continue
		}
		if t := ds.turnOf(field); t.heldAt(a) && t.heldAt(b) {
			return true
		}
	}
	return false
}

// turnOf examines the channel in field. The state keeps the result.
func (ds *deadlockState) turnOf(field *types.Var) *turn {
	if t, ok := ds.turns[field]; ok {
		return t
	}
	t := &turn{
		r: ds.r, field: field, ops: make(map[*ssa.Function][]turnOp),
		releases: make(map[*ssa.Function]engine.LockKey), called: make(map[*ssa.Function]bool), known: make(map[turnFlow]*turnStates),
	}
	if initial := ds.r.prog.SSA.Pkg.Func("init"); initial != nil { // it gives the package variables their values
		t.funcs = append(t.funcs, initial)
	}
	t.funcs = append(t.funcs, ds.r.prog.Funcs...)
	if ds.turns == nil {
		ds.turns = make(map[*types.Var]*turn)
	}
	ds.turns[field] = t
	// Other packages can use an exported field. The fields of a generic type have a different variable for each instance.
	t.broken = field.Exported() || field.Pkg() != ds.r.pass.Pkg || field.Origin() != field || !t.findOps()
	if !t.broken {
		t.findReleases()
		t.checkReceives()
	}
	return t
}

// heldAt reports whether the function of o has the turn when it waits for the second lock.
func (t *turn) heldAt(o *lockOrder) bool {
	key := engine.LockKey{Origin: engine.LockOriginParamField, ParamIdx: o.paramIdx, FieldPath: t.field.Name()}
	call, ok := o.instr.(*ssa.Call)
	if t.broken || !ok {
		return false
	}
	if _, releases := t.releases[call.Call.StaticCallee()]; releases {
		return false
	}
	return t.before(call, key)&turnFree == 0
}

// findOps finds the operations on the channel. It returns false if the package can use the channel in a way that the analysis does not
// follow, or if the channel does not always have room for exactly one value.
func (t *turn) findOps() bool {
	made := false
	for _, fn := range t.funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case ssa.CallInstruction:
					t.called[x.Common().StaticCallee()] = true
				case *ssa.Field:
					if st, ok := x.X.Type().Underlying().(*types.Struct); ok && st.Field(x.Field) == t.field {
						return false
					}
				case *ssa.Store:
					if containsField(x.Val.Type(), t.field) {
						return false // possibly replaces the channel
					}
				case *ssa.FieldAddr:
					if fieldVarOf(x) != t.field {
						continue
					}
					for _, ref := range *x.Referrers() {
						switch use := ref.(type) {
						case *ssa.DebugRef:
						case *ssa.Store:
							if use.Addr != x || !initializes(use, x) || !makesTurn(use) {
								return false
							}
							made = true
						case *ssa.UnOp:
							if !t.noteUses(use) {
								return false
							}
						default:
							return false
						}
					}
				}
			}
		}
	}
	return made
}

// makesTurn reports whether store is the only use of a new channel with room for one value.
func makesTurn(store *ssa.Store) bool {
	made, ok := store.Val.(*ssa.MakeChan)
	if !ok {
		return false
	}
	size, ok := made.Size.(*ssa.Const)
	return ok && size.Int64() == 1 && !slices.ContainsFunc(*made.Referrers(), func(ref ssa.Instruction) bool {
		_, debug := ref.(*ssa.DebugRef)
		return ref != store && !debug
	})
}

// containsField reports whether a value of type t has the field in it, and not behind a pointer.
func containsField(t types.Type, field *types.Var) bool {
	switch x := t.Underlying().(type) {
	case *types.Array:
		return containsField(x.Elem(), field)
	case *types.Struct:
		for f := range x.Fields() {
			if f == field || containsField(f.Type(), field) {
				return true
			}
		}
	}
	return false
}

// noteUses records the operations on the channel ch, a load of the field. It returns false for a use that is not such an operation.
func (t *turn) noteUses(ch *ssa.UnOp) bool {
	fn := ch.Parent()
	key, ok := engine.ResolveLockKey(ch, fn)
	op := turnOp{key: key, stable: ok && t.isStable(key)}
	for _, ref := range *ch.Referrers() {
		op.at, op.state, op.receives = ref, nil, false
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.BinOp:
			continue
		case *ssa.Send:
			if x.X == ch {
				return false
			}
		case *ssa.UnOp:
			op.receives = true
		case *ssa.Select:
			for _, state := range x.States {
				if state.Send == ch {
					return false
				}
				if state.Chan == ch {
					op.state, op.receives = state, state.Dir == types.RecvOnly
					t.ops[fn] = append(t.ops[fn], op)
				}
			}
			continue
		case *ssa.Call:
			if b, ok := x.Call.Value.(*ssa.Builtin); !ok || b.Name() != "len" && b.Name() != "cap" {
				return false
			}
			continue
		default:
			return false
		}
		t.ops[fn] = append(t.ops[fn], op)
	}
	return true
}

// isStable reports whether key names the channel of an object that a parameter points to. Other code can change a longer path, and then
// the path leads to a different channel.
func (t *turn) isStable(key engine.LockKey) bool {
	return key.Origin == engine.LockOriginParamField && key.FieldPath == t.field.Name()
}

// findReleases finds the functions that release the turn of their caller. Their only operation is one receive, and only the package
// calls them. A function without a known call starts without the turn.
func (t *turn) findReleases() {
	for fn, ops := range t.ops {
		if len(ops) == 1 && ops[0].receives && ops[0].stable && t.called[fn] && (fn.Parent() == nil && !token.IsExported(fn.Name()) || runsInParent(fn)) {
			t.releases[fn] = ops[0].key
		}
	}
}

// runsInParent reports whether fn is a function literal that runs only in calls and defer statements of its parent.
func runsInParent(fn *ssa.Function) bool {
	return fn.Parent() != nil && !slices.ContainsFunc(*fn.Referrers(), func(ref ssa.Instruction) bool {
		closure, ok := ref.(*ssa.MakeClosure)
		return !ok || slices.ContainsFunc(*closure.Referrers(), func(use ssa.Instruction) bool {
			_, debug := use.(*ssa.DebugRef)
			return !debug && !callsOnly(use, closure)
		})
	})
}

// callsOnly reports whether instr calls or defers fn, and does not use it in a different way.
func callsOnly(instr ssa.Instruction, fn ssa.Value) bool {
	switch x := instr.(type) {
	case *ssa.Call:
		return x.Call.Value == fn && !slices.Contains(x.Call.Args, fn)
	case *ssa.Defer:
		return x.Call.Value == fn && !slices.Contains(x.Call.Args, fn)
	}
	return false
}

// checkReceives sets broken if a receive is possibly not from a goroutine that has the turn.
func (t *turn) checkReceives() {
	for fn, ops := range t.ops {
		for _, op := range ops {
			if op.receives {
				t.checkReceive(fn, op.key, op.stable)
			}
		}
	}
	// The object of a method also names the functions that the compiler makes for a method value and a method expression.
	methods, names := make(map[types.Object]*ssa.Function), make(map[string]bool)
	for fn := range t.releases {
		if fn.Parent() == nil {
			methods[fn.Object()], names[fn.Name()] = fn, true
		}
	}
	var operands []*ssa.Value
	for _, fn := range t.funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				operands = instr.Operands(operands[:0])
				for _, operand := range operands {
					if used, ok := (*operand).(*ssa.Function); ok && used.Object() != nil {
						if release := methods[used.Object()]; release != nil && (used != release || !callsOnly(instr, used)) {
							t.broken = true
						}
					}
				}
				call, ok := instr.(ssa.CallInstruction)
				if !ok {
					continue
				}
				if call.Common().IsInvoke() && names[call.Common().Method.Name()] {
					t.broken = true
				}
				callee := call.Common().StaticCallee()
				if released, ok := t.releases[callee]; ok {
					key, ok := lockset.KeyInCaller(released, call.Common(), callee, fn)
					t.checkReceive(fn, key, ok && t.isStable(key))
				}
			}
		}
	}
}

// checkReceive examines a receive from the channel key in fn, or a call of a function that receives for fn.
func (t *turn) checkReceive(fn *ssa.Function, key engine.LockKey, stable bool) {
	if !stable {
		t.broken = true
		return
	}
	t.flow(fn, key)
}

// flow returns the states of a run of fn, for the channel key. It sets broken if fn receives without the turn. The
// result is nil if fn calls itself and the search is not complete.
func (t *turn) flow(fn *ssa.Function, key engine.LockKey) *turnStates {
	id := turnFlow{fn, key}
	if known, ok := t.known[id]; ok {
		return known
	}
	t.known[id] = nil
	out := &turnStates{blocks: make([]turnState, len(fn.Blocks))}
	in := out.blocks
	in[0] = turnFree
	if released, ok := t.releases[fn]; ok && released == key {
		in[0] = turnHeld
	}
	for work := []*ssa.BasicBlock{fn.Blocks[0]}; len(work) > 0; {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		state := in[b.Index]
		for _, instr := range b.Instrs {
			if _, ok := instr.(*ssa.Return); ok {
				out.returns |= state
			}
			state = t.after(instr, key, state)
		}
		for _, next := range b.Succs {
			now := state
			if at, chosen := engine.Selected(b, next); chosen != nil && t.sends(at, chosen, key) {
				now = take(now)
			}
			if in[next.Index]|now != in[next.Index] {
				in[next.Index] |= now
				work = append(work, next)
			}
		}
	}
	t.known[id] = out
	return out
}

// before returns the states just before instr.
func (t *turn) before(instr ssa.Instruction, key engine.LockKey) turnState {
	b := instr.Block()
	known := t.flow(b.Parent(), key)
	if known == nil || known.blocks[b.Index] == 0 {
		return turnFree
	}
	state := known.blocks[b.Index]
	for _, other := range b.Instrs {
		if other == instr {
			break
		}
		state = t.after(other, key, state)
	}
	return state
}

// after returns the states after instr, for a run that is in one of the states before it.
func (t *turn) after(instr ssa.Instruction, key engine.LockKey, state turnState) turnState {
	release := func(to turnState) turnState {
		if state&^turnHeld != 0 {
			t.broken = true
		}
		return to
	}
	switch instr.(type) {
	case *ssa.Send, *ssa.UnOp, *ssa.Select:
		for _, op := range t.ops[instr.Parent()] {
			if op.at == instr && op.stable && op.key == key {
				if op.receives {
					return release(turnFree)
				} else if op.state == nil {
					return take(state)
				}
			}
		}
	case *ssa.Call, *ssa.Defer:
		call := instr.(ssa.CallInstruction).Common()
		callee := call.StaticCallee()
		if len(t.ops[callee]) == 0 {
			return state
		}
		_, deferred := instr.(*ssa.Defer)
		if released, ok := t.releases[callee]; ok {
			if in, ok := lockset.KeyInCaller(released, call, callee, instr.Parent()); !ok || in != key {
				return state
			}
			if deferred {
				return release(turnOwed)
			}
			return release(turnFree)
		}
		if !deferred && t.takenBy(callee, call, key, instr.Parent()) {
			return take(state)
		}
	case *ssa.RunDefers:
		if state&turnOwed != 0 {
			return state&^turnOwed | turnFree
		}
	}
	return state
}

// take returns the states after a send. A goroutine that has the turn and sends again waits forever.
func take(state turnState) turnState {
	if state&turnFree != 0 {
		return state&^turnFree | turnHeld
	}
	return state
}

// sends reports whether the case state of the select statement at sends on the channel key.
func (t *turn) sends(at *ssa.Select, state *ssa.SelectState, key engine.LockKey) bool {
	return slices.ContainsFunc(t.ops[at.Parent()], func(op turnOp) bool {
		return op.at == at && op.state == state && !op.receives && op.stable && op.key == key
	})
}

// takenBy reports whether callee always returns with the turn of the channel that its caller names key.
func (t *turn) takenBy(callee *ssa.Function, call *ssa.CallCommon, key engine.LockKey, caller *ssa.Function) bool {
	if callee.Recover != nil {
		return false // callee can return after a panic
	}
	return slices.ContainsFunc(t.ops[callee], func(op turnOp) bool {
		if op.receives || !op.stable {
			return false
		}
		if in, ok := lockset.KeyInCaller(op.key, call, callee, caller); !ok || in != key {
			return false
		}
		known := t.flow(callee, op.key)
		return known != nil && known.returns == turnHeld
	})
}
