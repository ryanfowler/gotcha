package engine

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// Turn tells whether a run needs a turn, and of what.
type Turn struct {
	Wait Wait
	// Of names the variable whose state gives the turn. It is nil if the code does not show one. The variables of two objects have
	// one name.
	Of any
}

// Excludes tells whether only one of two runs with these turns can go on at a time. Turns of different variables exclude nothing.
func (t Turn) Excludes(o Turn) Wait {
	if t.Of != nil && o.Of != nil && t.Of != o.Of {
		return NoWait
	}
	return min(t.Wait, o.Wait)
}

// And returns the turn of a run that needs both t and o.
func (t Turn) And(o Turn) Turn {
	switch {
	case t.Wait == NoWait:
		return o
	case o.Wait != NoWait && t.Of != o.Of:
		t.Of = nil // either of the two can exclude another run
	}
	t.Wait = max(t.Wait, o.Wait)
	return t
}

// Weak returns the turn if the code does not show that two runs use the same object.
func (t Turn) Weak() Turn { return Turn{min(t.Wait, MayWait), t.Of} }

// stateOf names the variable at an address, or the variable that has a channel.
func stateOf(v ssa.Value) any {
	switch name := nameOfLock(v).is.(type) {
	case FieldKey, *ssa.Global:
		return name
	}
	return nil
}

// maxClaimDepth is the number of functions that Claimed follows.
const maxClaimDepth = 2

// blockClaimKey identifies a cached Claimed/claimedAt result for a block at a
// non-default lock state or call depth.
type blockClaimKey struct {
	b      *ssa.BasicBlock
	locked bool
	depth  int
}

// Claimed tells whether instr runs only for a run that got a turn, and told this with a result:
//
//	func (s *server) begin() error {
//		s.mu.Lock()
//		defer s.mu.Unlock()
//		if s.busy {
//			return errBusy
//		}
//		s.busy = true
//		return nil
//	}
//
//	if err := s.begin(); err != nil {
//		return
//	}
//
// The turn has the value Waits if the change of the state refuses each later run, until other code changes the state again. It is MayWait
// if the code does not show this: the state is not a flag, or a run gets a token from a channel or an atomic operation. The state
// can then also permit several runs.
//
// Several analyzers can call Claimed at the same time.
func (p *Program) Claimed(instr ssa.Instruction) Turn {
	return p.claimedAt(instr, false, 0)
}

// claimedAt is Claimed at a number of calls. locked is true if a caller holds a lock.
func (p *Program) claimedAt(instr ssa.Instruction, locked bool, depth int) Turn {
	b := instr.Block()
	if b == nil {
		return Turn{}
	}
	Work(b.Parent(), 1)
	return p.claimedBlock(b, locked, depth)
}

// claimedBlock is claimedAt for each instruction of b. The turn of a block has the turn of the block that dominates it.
func (p *Program) claimedBlock(b *ssa.BasicBlock, locked bool, depth int) Turn {
	var key any = b
	if locked || depth != 0 {
		key = blockClaimKey{b, locked, depth}
	}
	if known, ok := p.claimed.Load(key); ok {
		return known.(Turn)
	}
	var found Turn
	if idom := b.Idom(); idom != nil && idom != b {
		found = p.claimedBlock(idom, locked, depth)
	}
	if branch, holds := entryCondition(b); branch != nil {
		found = found.And(p.wins(needBool(branch.Cond, holds), locked, depth))
	}
	if b.Idom() != nil && len(b.Preds) == 1 {
		if at, state := Selected(b.Preds[0], b); state != nil && !at.Blocking && p.forOthers(state.Chan) {
			found = found.And(Turn{MayWait, stateOf(state.Chan)})
		}
	}
	p.claimed.Store(key, found)
	return found
}

// need is a condition on a value: v is equal to k, or it is not.
type need struct {
	v     ssa.Value
	k     *ssa.Const
	equal bool
}

var trueConst = ssa.NewConst(constant.MakeBool(true), types.Typ[types.Bool])

// needBool returns the condition that v is holds. A comparison with a constant is a condition on the other value.
func needBool(v ssa.Value, holds bool) need {
	v, holds = PeelNot(v, holds)
	if cmp, ok := v.(*ssa.BinOp); ok && (cmp.Op == token.EQL || cmp.Op == token.NEQ) {
		if k, ok := cmp.Y.(*ssa.Const); ok {
			return need{cmp.X, k, (cmp.Op == token.EQL) == holds}
		}
	}
	return need{v, trueConst, holds}
}

// of returns the same condition on the value v.
func (n need) of(v ssa.Value) need {
	if IsTrue(n.k) {
		return needBool(v, n.equal)
	}
	return need{v, n.k, n.equal}
}

// decided tells whether the condition holds for a value at an instruction, if the code shows this.
func (n need) decided(at ssa.Instruction) (holds, known bool) {
	if c, ok := n.v.(*ssa.Const); ok {
		same := c.Value == nil && n.k.Value == nil
		if c.Value != nil && n.k.Value != nil {
			same = constant.Compare(c.Value, token.EQL, n.k.Value)
		}
		return same == n.equal, true
	}
	if n.k.IsNil() && NeverNil(n.v, at) {
		return !n.equal, true
	}
	return false, false
}

// wins tells whether n is the result of a call that gave the run its turn; see Claimed.
func (p *Program) wins(n need, locked bool, depth int) Turn {
	call, i := CalledFor(n.v)
	if call == nil {
		return Turn{}
	}
	callee := call.Call.StaticCallee()
	if callee == nil {
		return Turn{}
	}
	p.needWaiters()
	if IsExchange(&call.Call) {
		return Turn{MayWait, stateOf(call.Call.Args[0])}
	}
	if obj, ok := callee.Object().(*types.Func); ok && len(callee.Blocks) == 0 && p.waiters.foreign(obj).Claims {
		return Turn{Wait: MayWait}
	}
	if depth == maxClaimDepth || callee.Pkg != call.Parent().Pkg {
		return Turn{}
	}
	locks := p.lockCallsOf(call.Parent())
	return p.givesTurnWith(callee, n, i, locks.heldAt(call) || locked && len(locks.takes) == 0, depth)
}

// Claims reports whether a result of fn possibly tells the caller that it has its turn.
func (p *Program) Claims(fn *ssa.Function) bool {
	results := fn.Signature.Results()
	for i := range results.Len() {
		k := ssa.NewConst(nil, results.At(i).Type())
		if types.Identical(results.At(i).Type().Underlying(), types.Typ[types.Bool]) {
			k = trueConst
		} else if !k.IsNil() {
			continue
		}
		for _, equal := range []bool{true, false} {
			if p.givesTurnWith(fn, need{k: k, equal: equal}, i, false, 0).Wait != NoWait {
				return true
			}
		}
	}
	return false
}

// givesTurnWith tells whether callee gave the run its turn if n holds for its result i.
func (p *Program) givesTurnWith(callee *ssa.Function, n need, i int, locked bool, depth int) Turn {
	key := claimKey{callee, n.k.String(), n.equal, i, locked, depth}
	if known, ok := p.claimed.Load(key); ok {
		return known.(Turn)
	}
	var found Turn
	any, unsure := false, false
	for _, b := range callee.Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && b != callee.Recover {
			p.gives(n.of(ReturnedValue(ret, i)), ret, locked, depth+1, make(map[*ssa.Phi]bool), func(t Turn, known bool) {
				switch {
				case t.Wait == NoWait && !known:
					unsure = true // perhaps n never holds here
				case !any:
					found, any = t, true
				default:
					if found.Of != t.Of {
						found.Of = nil
					}
					found.Wait = min(found.Wait, t.Wait)
				}
			})
		}
	}
	if unsure {
		found = found.Weak()
	}
	p.claimed.Store(key, found)
	return found
}

// claimKey has the arguments of givesTurnWith.
type claimKey struct {
	callee *ssa.Function
	k      string
	equal  bool
	i      int
	locked bool
	depth  int
}

// gives calls yield for each way to at on which n can hold, and tells whether the run then got its turn. known is false if the code does
// not show that n holds.
func (p *Program) gives(n need, at ssa.Instruction, locked bool, depth int, seen map[*ssa.Phi]bool, yield func(turn Turn, known bool)) {
	if phi, ok := n.v.(*ssa.Phi); ok {
		if !seen[phi] {
			seen[phi] = true
			for i, pred := range phi.Block().Preds {
				p.gives(n.of(phi.Edges[i]), lastInstr(pred), locked, depth, seen, yield)
			}
		}
		return
	}
	holds, known := n.decided(at)
	if known && !holds {
		return
	}
	found := p.claimedAt(at, locked, depth).And(p.changesState(n, at, locked))
	if !known {
		found = found.And(p.wins(n, locked, depth))
	}
	yield(found, known)
}

// changesState tells whether each run to at changes a state under the lock with which it examined the state. The state decides
// if the run gets to at, or if n holds. A change that the function takes back does not count.
func (p *Program) changesState(n need, at ssa.Instruction, locked bool) (found Turn) {
	locks := p.lockCallsOf(at.Parent())
	if !locked && len(locks.takes) == 0 {
		return found
	}
	var examined []need
	Conditions(at, func(branch *ssa.If, holds bool) { examined = append(examined, needBool(branch.Cond, holds)) })
	if _, ok := n.v.(*ssa.Const); !ok {
		examined = append(examined, n)
	}
	for b := at.Block(); b != nil; b = b.Idom() {
		for _, change := range b.Instrs {
			addr, val := changedState(change)
			if addr == nil {
				continue
			}
			for _, e := range examined {
				for _, read := range loadsFor(e.v) {
					if !sameObject(read.X, addr) || !MayPrecede(read, change, nil) || !locks.both(read, change, locked) {
						continue
					}
					turn := Turn{MayWait, stateOf(addr)}
					if e.v == read && val != nil {
						again, known := e.of(val).decided(change)
						if known && again || p.takesBack(e, read, change, at) {
							continue
						}
						if known {
							turn.Wait = Waits
						}
					}
					found = found.And(turn)
				}
			}
		}
	}
	return found
}

// takesBack reports whether the function, or a function that it calls or defers, gives the variable of read a value with which e holds
// again. This must be after change and before at, or at the end of the function.
func (p *Program) takesBack(e need, read *ssa.UnOp, change, at ssa.Instruction) bool {
	resets := func(store *ssa.Store) bool {
		again, known := e.of(store.Val).decided(store)
		return known && again
	}
	beforeAt := Before(at)
	afterChange := After(change)
	return AnyInstr(at.Parent(), func(instr ssa.Instruction) bool {
		if store, ok := instr.(*ssa.Store); ok {
			return sameObject(read.X, store.Addr) && resets(store) && afterChange(store) && beforeAt(store)
		}
		call, ok := instr.(ssa.CallInstruction)
		if !ok {
			return false
		}
		callee := call.Common().StaticCallee()
		if callee == nil || callee.Pkg != at.Parent().Pkg || !beforeAt(instr) {
			return false
		}
		if _, deferred := instr.(*ssa.Defer); !deferred && !afterChange(instr) {
			return false
		}
		return AnyInstr(callee, func(instr ssa.Instruction) bool {
			store, ok := instr.(*ssa.Store)
			return ok && sameInCaller(store.Addr, call.Common(), read.X) && resets(store)
		})
	})
}

// sameInCaller reports whether the address addr in a called function is the address at in its caller.
func sameInCaller(addr ssa.Value, call *ssa.CallCommon, at ssa.Value) bool {
	callee := call.StaticCallee()
	inner, ok := addr.(*ssa.FieldAddr)
	outer, same := at.(*ssa.FieldAddr)
	if !ok || !same || callee.Parent() != nil {
		return sameObject(addr, at) // a function literal has the variables of its caller
	}
	param, ok := inner.X.(*ssa.Parameter)
	return ok && inner.Field == outer.Field && sameObject(call.Args[slices.Index(callee.Params, param)], outer.X)
}

// Swaps reports whether instr uses an object that a function of the package gave for a new object of this run:
//
//	func (s *server) swap(next *buffer) *buffer {
//		s.mu.Lock()
//		defer s.mu.Unlock()
//		b := s.cur
//		s.cur = next
//		return b
//	}
//
// Other runs get a different object if they also give new ones.
func (p *Program) Swaps(instr ssa.Instruction) bool {
	var addr ssa.Value
	switch x := instr.(type) {
	case *ssa.Store:
		addr = x.Addr
	case *ssa.UnOp:
		addr = x.X
	}
	field, ok := addr.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	call, i := CalledFor(field.X)
	if call == nil {
		return false
	}
	callee := call.Call.StaticCallee()
	return callee != nil && callee.Pkg == instr.Parent().Pkg && AnyInstr(callee, func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		if !ok {
			return false
		}
		param, ok := store.Val.(*ssa.Parameter)
		if !ok || !NeverNil(call.Call.Args[slices.Index(callee.Params, param)], call) {
			return false
		}
		return AnyInstr(callee, func(instr ssa.Instruction) bool {
			ret, ok := instr.(*ssa.Return)
			if !ok {
				return false
			}
			load, ok := ReturnedValue(ret, i).(*ssa.UnOp)
			return ok && load.Op == token.MUL && sameObject(load.X, store.Addr) && MayPrecede(load, store, nil)
		})
	})
}

// changedState returns the address of the variable that instr changes, and its new value. A change of an element of a map counts as
// a change of the variable that has the map, without a value.
func changedState(instr ssa.Instruction) (addr, val ssa.Value) {
	var m ssa.Value
	switch x := instr.(type) {
	case *ssa.Store:
		if _, local := x.Addr.(*ssa.Alloc); local {
			return nil, nil
		}
		return x.Addr, x.Val
	case *ssa.MapUpdate:
		m = x.Map
	case *ssa.Call:
		if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "delete" {
			m = x.Call.Args[0]
		}
	}
	if load, ok := m.(*ssa.UnOp); ok && load.Op == token.MUL {
		return load.X, nil
	}
	return nil, nil
}

// loadsFor returns the loads that give v its value in its function, also through the elements of a map and the length of a list.
func loadsFor(v ssa.Value) (loads []*ssa.UnOp) {
	seen := make(map[ssa.Value]bool)
	work := []ssa.Value{v}
	for len(work) > 0 {
		v := work[len(work)-1]
		work = work[:len(work)-1]
		instr, ok := v.(ssa.Instruction)
		if !ok || seen[v] {
			continue
		}
		seen[v] = true
		switch x := v.(type) {
		case *ssa.UnOp:
			if x.Op == token.MUL {
				loads = append(loads, x)
				continue
			}
		case *ssa.Call:
			if _, ok := x.Call.Value.(*ssa.Builtin); !ok {
				continue
			}
		}
		for _, op := range instr.Operands(nil) {
			if *op != nil {
				work = append(work, *op)
			}
		}
	}
	return loads
}

// CalledFor returns the call that gives v, and the number of its result, or nil.
func CalledFor(v ssa.Value) (*ssa.Call, int) {
	v = Origin(v)
	i := 0
	if part, ok := v.(*ssa.Extract); ok {
		v, i = part.Tuple, part.Index
	}
	call, _ := v.(*ssa.Call)
	return call, i
}

// lockCalls holds the calls of a function that take an exclusive lock, and that release one. A lock that each run makes for itself does
// not count.
type lockCalls struct{ takes, releases []ssa.Instruction }

func (p *Program) lockCallsOf(fn *ssa.Function) (out lockCalls) {
	if known, ok := p.lockCalls.Load(fn); ok {
		return known.(lockCalls)
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			switch callee := call.Call.StaticCallee(); {
			case SSAFuncIs(callee, "(*sync.Mutex).Lock", "(*sync.RWMutex).Lock"):
				if p.ownObject(call.Call.Args[0]) {
					continue
				}
				out.takes = append(out.takes, instr)
			case SSAFuncIs(callee, "(*sync.Mutex).Unlock", "(*sync.RWMutex).Unlock"):
				out.releases = append(out.releases, instr)
			}
		}
	}
	p.lockCalls.Store(fn, out)
	return out
}

// heldAt reports whether the function holds a lock at instr.
func (l lockCalls) heldAt(instr ssa.Instruction) bool { return l.both(instr, instr, false) }

// both reports whether one lock is held from first to last. locked is true if a caller holds a lock.
func (l lockCalls) both(first, last ssa.Instruction, locked bool) bool {
	return locked && len(l.takes) == 0 || slices.ContainsFunc(l.takes, func(take ssa.Instruction) bool {
		return Dominates(take, first) && !slices.ContainsFunc(l.releases, func(release ssa.Instruction) bool {
			return MayPrecede(take, release, nil) && MayPrecede(release, last, nil)
		})
	})
}

// IsExchange reports whether a call changes a value and returns the previous or the new one in one atomic step, so that each goroutine
// gets another result.
func IsExchange(call *ssa.CallCommon) bool {
	callee := call.StaticCallee()
	if callee == nil {
		return false
	}
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Pkg() == nil {
		return false
	}
	switch obj.Pkg().Path() {
	case "sync/atomic":
		return slices.ContainsFunc([]string{"CompareAndSwap", "Swap", "Add"}, func(prefix string) bool { return strings.HasPrefix(obj.Name(), prefix) })
	case "sync":
		switch obj.Name() {
		case "LoadOrStore", "LoadAndDelete", "CompareAndSwap", "CompareAndDelete", "Swap":
			return true
		}
	}
	return false
}
