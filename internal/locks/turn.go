package locks

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the channels that work as a mutex. A channel with room for one value gives a turn to the goroutine that sends on it,
// until this goroutine receives the value:
//
//	s.turn <- struct{}{}
//	defer func() { <-s.turn }()
//
// Only one goroutine has the turn if each receive in the package comes from a goroutine that has it. A receive of other code would
// let a second goroutine send. Each doubt thus means that the channel gives no turn.
//
// A function gets the turn and releases it itself, or in a function literal that runs in it. The search does not follow other calls.

// turn is a field with a channel, and the operations of each function on it.
type turn struct {
	field *types.Var
	ops   map[*ssa.Function][]turnOp
	valid bool // only a goroutine that has the turn receives
}

// turnOp is a send or a receive. at is a select statement if the operation is one of its cases, and a call or a defer statement if a
// function literal does the operation.
type turnOp struct {
	at       ssa.Instruction
	state    *ssa.SelectState // nil without a select statement
	key      engine.LockKey
	receives bool
}

// turnState is a set of the states in which a run can be. The empty set means that no run gets to a place.
type turnState uint8

const (
	turnFree turnState = 1 << iota
	turnHeld
	turnOwed // the run has the turn, and a deferred call releases it
)

// takeTurns reports whether the goroutines at a and b must both have the turn of one channel. The two places have a lock in common:
// one waits for the lock that the other one holds. If the channel is in the object that contains the locks, it is thus the same channel.
func (ds *deadlockState) takeTurns(a, b *lockOrder) bool {
	if a.paramIdx < 0 || b.paramIdx < 0 || a.to.id != b.from.id && b.to.id != a.from.id {
		return false
	}
	object, other := structOfParam(a), structOfParam(b)
	if object == nil || other == nil {
		return false
	}
	for i := range min(object.NumFields(), other.NumFields()) {
		// Two types with a common field variable have the same fields.
		field := object.Field(i)
		if field != other.Field(i) || !engine.IsChan(field.Type()) {
			continue
		}
		if t := ds.turnOf(field); t.heldAt(a) && t.heldAt(b) {
			return true
		}
	}
	return false
}

// structOfParam returns the struct that contains the two locks of o. It returns nil for a struct type without a name: each place that
// writes such a type has different field variables for it, without a conversion between them.
func structOfParam(o *lockOrder) *types.Struct {
	named, ok := types.Unalias(engine.Deref(o.fn.Params[o.paramIdx].Type())).(*types.Named)
	if !ok {
		return nil
	}
	st, _ := named.Underlying().(*types.Struct)
	return st
}

// turnOf examines the channel in field. The state keeps the result.
func (ds *deadlockState) turnOf(field *types.Var) *turn {
	if t, ok := ds.turns[field]; ok {
		return t
	}
	t := &turn{field: field, ops: make(map[*ssa.Function][]turnOp)}
	if ds.turns == nil {
		ds.turns = make(map[*types.Var]*turn)
	}
	ds.turns[field] = t
	// Other packages can use an exported field. The fields of a generic type have a different variable for each instance.
	if field.Exported() || field.Pkg() != ds.r.pass.Pkg || field.Origin() != field {
		return t
	}
	funcs := ds.r.prog.Funcs
	if initial := ds.r.prog.SSA.Pkg.Func("init"); initial != nil { // it gives the package variables their values
		funcs = append(slices.Clip(funcs), initial)
	}
	t.valid = t.findOps(funcs)
	for _, fn := range slices.Backward(funcs) { // a literal comes after the function that contains it
		t.moveToParent(fn)
	}
	for fn, ops := range t.ops {
		for _, op := range ops {
			if !op.receives {
				continue
			}
			if _, ok := t.flow(fn, op.key); !ok {
				t.valid = false
			}
		}
	}
	return t
}

// heldAt reports whether the function of o has the turn when it waits for the second lock.
func (t *turn) heldAt(o *lockOrder) bool {
	call, ok := o.instr.(*ssa.Call)
	if !t.valid || !ok || slices.ContainsFunc(t.ops[o.fn], func(op turnOp) bool { return op.at == call }) {
		return false // a literal with an operation possibly releases the turn before it takes the lock
	}
	key := engine.LockKey{Origin: engine.LockOriginParamField, ParamIdx: o.paramIdx, FieldPath: t.field.Name()}
	starts, _ := t.flow(o.fn, key)
	state := starts[call.Block().Index]
	for _, instr := range call.Block().Instrs[:slices.Index(call.Block().Instrs, ssa.Instruction(call))] {
		state, _ = t.after(instr, key, state)
	}
	// The set is empty for a block that the search does not reach. This shows no turn.
	return state != 0 && state&turnFree == 0
}

// findOps finds the operations on the channel. It returns false if the package can use the channel in a way that the analysis does not
// follow, or if the channel does not always have room for exactly one value.
func (t *turn) findOps(funcs []*ssa.Function) bool {
	made := false
	var operands []*ssa.Value
	for _, fn := range funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				operands = instr.Operands(operands[:0])
				if t.hides(instr, operands) {
					return false
				}
				address, ok := instr.(*ssa.FieldAddr)
				if !ok || fieldVarOf(address) != t.field {
					continue
				}
				for _, ref := range *address.Referrers() {
					switch use := ref.(type) {
					case *ssa.Store:
						if use.Addr != address || !initializes(use, address) || !makesTurn(use.Val) {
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
	return made
}

// hides reports whether instr possibly lets code use or replace the channel without the address of the field. These are:
//
//   - a read of the field of a struct value, or a store of a complete struct;
//   - a conversion to or from a different type with the same fields, as in (*other)(s).turn: each type has its own field variables;
//   - a generic function for the struct, such as func set[T any](p *T, v T) { *p = v };
//   - a builtin function that writes to the elements of a slice.
func (t *turn) hides(instr ssa.Instruction, operands []*ssa.Value) bool {
	has := func(typ types.Type) bool { return containsField(engine.Deref(typ), t.field) }
	switch x := instr.(type) {
	case *ssa.Field:
		st, ok := x.X.Type().Underlying().(*types.Struct)
		return ok && st.Field(x.Field) == t.field
	case *ssa.Store:
		if containsField(x.Val.Type(), t.field) {
			return true
		}
	case *ssa.ChangeType:
		return has(x.Type()) || has(x.X.Type())
	case *ssa.Convert: // with package unsafe
		return has(x.Type()) || has(x.X.Type())
	case *ssa.MultiConvert:
		return has(x.Type()) || has(x.X.Type())
	case ssa.CallInstruction:
		if b, ok := x.Common().Value.(*ssa.Builtin); ok && (b.Name() == "append" || b.Name() == "copy" || b.Name() == "clear") {
			list, ok := x.Common().Args[0].Type().Underlying().(*types.Slice)
			return ok && containsField(list.Elem(), t.field)
		}
	}
	return slices.ContainsFunc(operands, func(operand *ssa.Value) bool {
		fn, ok := (*operand).(*ssa.Function)
		return ok && slices.ContainsFunc(fn.TypeArgs(), has)
	})
}

// makesTurn reports whether v is a new channel with room for one value, and has no other use.
func makesTurn(v ssa.Value) bool {
	made, ok := v.(*ssa.MakeChan)
	if !ok {
		return false
	}
	size, ok := made.Size.(*ssa.Const)
	return ok && size.Int64() == 1 && len(*made.Referrers()) == 1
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

// noteUses records the operations on the channel ch, a load of the field. It returns false for a use that is not such an operation, and
// for a receive from the channel of an object that does not have a fixed name: other code can change a path such as s.next, and then it
// leads to a different channel.
func (t *turn) noteUses(ch *ssa.UnOp) bool {
	fn := ch.Parent()
	key, ok := engine.ResolveLockKey(ch, fn)
	fixed := ok && key.Origin == engine.LockOriginParamField && key.FieldPath == t.field.Name()
	note := func(at ssa.Instruction, state *ssa.SelectState, receives bool) bool {
		if fixed {
			t.ops[fn] = append(t.ops[fn], turnOp{at: at, state: state, key: key, receives: receives})
		}
		return fixed || !receives // a send that the analysis ignores lets no other goroutine send
	}
	for _, ref := range *ch.Referrers() {
		known := false
		switch x := ref.(type) {
		case *ssa.BinOp:
			known = true
		case *ssa.Send:
			known = x.X != ch && note(x, nil, false)
		case *ssa.UnOp:
			known = note(x, nil, true)
		case *ssa.Select:
			known = !slices.ContainsFunc(x.States, func(s *ssa.SelectState) bool {
				return s.Send == ch || s.Chan == ch && !note(x, s, s.Dir == types.RecvOnly)
			})
		case *ssa.Call:
			b, ok := x.Call.Value.(*ssa.Builtin)
			known = ok && (b.Name() == "len" || b.Name() == "cap")
		}
		if !known {
			return false
		}
	}
	return true
}

// moveToParent gives the only operation of the literal fn to the function that runs it, such as the receive in
//
//	defer func() { <-s.turn }()
//
// Other literals keep their operations. They then start without the turn, as each function does.
func (t *turn) moveToParent(fn *ssa.Function) {
	if fn.Parent() == nil || len(t.ops[fn]) != 1 {
		return
	}
	op := t.ops[fn][0]
	never := func(ssa.Instruction) bool { return false }
	if engine.Reaches(op.at, op.at, never, nil) || !op.receives && (op.state != nil || fn.Recover != nil || !dominatesReturns(fn, op.at)) {
		return // more than one operation, or possibly no send
	}
	var runs []turnOp
	for _, ref := range *fn.Referrers() {
		literal, ok := ref.(*ssa.MakeClosure)
		if !ok {
			return
		}
		for _, use := range *literal.Referrers() {
			call, ok := use.(ssa.CallInstruction)
			_, starts := use.(*ssa.Go)
			if !ok || starts || call.Common().Value != literal || slices.Contains(call.Common().Args, ssa.Value(literal)) {
				return
			}
			runs = append(runs, turnOp{at: use, key: op.key, receives: op.receives})
		}
	}
	delete(t.ops, fn)
	t.ops[fn.Parent()] = append(t.ops[fn.Parent()], runs...)
}

// flow returns the states at the start of each block of fn, for the channel key. ok is false if fn possibly receives without the turn.
func (t *turn) flow(fn *ssa.Function, key engine.LockKey) (starts []turnState, ok bool) {
	starts, ok = make([]turnState, len(fn.Blocks)), true
	starts[0] = turnFree
	for work := []*ssa.BasicBlock{fn.Blocks[0]}; len(work) > 0; {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		end := starts[b.Index]
		for _, instr := range b.Instrs {
			next, allowed := t.after(instr, key, end)
			end, ok = next, ok && allowed
		}
		for _, next := range b.Succs {
			state := end
			if at, chosen := engine.Selected(b, next); chosen != nil && slices.ContainsFunc(t.ops[fn], func(op turnOp) bool {
				return op.at == at && op.state == chosen && op.key == key && !op.receives
			}) {
				state = take(state)
			}
			if starts[next.Index]|state != starts[next.Index] {
				starts[next.Index] |= state
				work = append(work, next)
			}
		}
	}
	return starts, ok
}

// after returns the states after instr, for a run that is in one of the states before it. ok is false if instr receives, or defers a
// receive, and a run possibly does not have the turn.
func (t *turn) after(instr ssa.Instruction, key engine.LockKey, state turnState) (next turnState, ok bool) {
	if _, ends := instr.(*ssa.RunDefers); ends && state&turnOwed != 0 {
		return state&^turnOwed | turnFree, true
	}
	_, deferred := instr.(*ssa.Defer)
	for _, op := range t.ops[instr.Parent()] {
		switch {
		case op.at != instr || op.key != key:
		case op.receives && deferred:
			return turnOwed, state&^turnHeld == 0
		case op.receives: // a select statement possibly does not receive, but then the run also does not use the turn again
			return turnFree, state&^turnHeld == 0
		case op.state == nil && !deferred:
			return take(state), true
		}
	}
	return state, true
}

// take returns the states after a send. A goroutine that has the turn and sends again waits forever.
func take(state turnState) turnState {
	if state&turnFree != 0 {
		return state&^turnFree | turnHeld
	}
	return state
}
