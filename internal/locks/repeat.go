package locks

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkRepeatedLocks reports a lock that one iteration of a loop still holds when it ends, and
// that the next iteration acquires again:
//
//	for _, k := range keys {
//		s.mu.Lock()
//		defer s.mu.Unlock() // runs only when the function returns
//		...
//	}
//
// An iteration that ends with a continue statement before the call of Unlock has the same
// result. The name of a lock starts at a parameter or a package variable, thus it is the same
// lock in each iteration.
func (ds *deadlockState) checkRepeatedLocks(fi *lockset.FuncInfo) {
	for _, repeat := range fi.Repeats {
		for _, acq := range fi.Acquires {
			if acq.InTest && !ds.r.cfg.IncludeTests || !ds.locksAgain(fi, repeat, acq) {
				continue
			}
			name := lockDisplayName(fi.Fn, acq.Key)
			end := report.Evidence{Pos: endOf(repeat), Label: "the iteration ends here and still holds the lock"}
			why := "an iteration of the loop can end without a release of the lock"
			if release := deferredRelease(fi, repeat, acq); release != nil {
				end = report.Evidence{Pos: release.Pos, Label: "this call runs only when the function returns"}
				why = fmt.Sprintf("the deferred release at %s runs only when the function returns, not at the end of the iteration", ds.r.atPos(release.Pos))
			} else if end.Pos.IsValid() {
				why = fmt.Sprintf("the iteration that ends at %s does not release the lock", ds.r.atPos(end.Pos))
			}
			assumptions, possible := ds.r.outcomes.Again(acq.Instr, releases(fi, acq.Key))
			if !possible {
				continue
			}
			open, held := ds.heldUntil(fi.Fn, acq.Key, acq.Instr, false)
			if !held {
				continue
			}
			if len(assumptions) == 0 {
				assumptions = open
			}
			f := ds.emit(fi.Fn, report.RuleSelfDeadlock, acq.Pos, name, fmt.Sprintf("%s is locked again in the next iteration", name),
				fmt.Sprintf("lock %s is acquired in a loop, and the next iteration acquires it again while it is held: %s", name, why),
				[]report.Evidence{{Pos: acq.Pos, Label: fmt.Sprintf("%s acquired here in each iteration", name), Kind: report.StepConflict}, end})
			assume(f, append(assumptions, ds.heldAssumption(fi.Fn, acq.Key)...))
		}
	}
}

// releases returns a function that reports whether an instruction of fi releases the lock key at once.
func releases(fi *lockset.FuncInfo, key engine.LockKey) func(ssa.Instruction) bool {
	return func(instr ssa.Instruction) bool {
		return slices.ContainsFunc(slices.Concat(fi.Releases, fi.CallReleases), func(rel *lockset.LockRelease) bool {
			return rel.Key == key && rel.Instr == instr && !rel.IsDefer
		})
	}
}

// locksAgain reports whether the iteration after repeat always blocks at acq, if it does not
// leave the loop first.
func (ds *deadlockState) locksAgain(fi *lockset.FuncInfo, repeat *lockset.LoopRepeat, acq *lockset.LockAcquire) bool {
	mode, held := repeat.HeldState().LocalMode(acq.Key)
	if !held || mode == facts.LockShared && acq.Mode == facts.LockShared {
		return false
	}
	body, ends := engine.NaturalLoop(repeat.Header)
	if !body[acq.Instr.Block()] || slices.ContainsFunc(ends, func(end *ssa.BasicBlock) bool { return !acq.Instr.Block().Dominates(end) }) {
		return false // an iteration can continue without this call
	}
	if repeat.From != repeat.Back && !onlyCounts(repeat, body, acq) {
		return false
	}
	return !ds.isHandoffLock(fi.Fn, acq.Key) && !ds.hasReassignedLink(acq.Recv) &&
		!ds.leavesNext(repeat, body) && !releasedElsewhere(fi, acq)
}

// leavesNext reports whether the iteration after repeat possibly always leaves the loop: the loop
// has only one iteration, or a condition that leaves the loop examines a state that the
// iteration changed:
//
//	for !done {
//		mu.Lock()
//		done = true
//	}
func (ds *deadlockState) leavesNext(repeat *lockset.LoopRepeat, body map[*ssa.BasicBlock]bool) bool {
	for b := range body {
		if len(b.Instrs) == 0 {
			continue
		}
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok || body[b.Succs[0]] && body[b.Succs[1]] {
			continue
		}
		if ds.endsAfterFirst(branch, repeat, body) || isState(branch.Cond, repeat, body, make(map[ssa.Value]bool)) {
			return true
		}
	}
	return false
}

// isState reports whether a condition examines a variable to which the end of the iteration gives a value that does not depend on
// the iteration, a field that each such iteration sets, also through a method, or a local variable in memory that has more than
// one value, because a closure can change it. seen has the parts of the condition that the search already examined: they are not such a state.
func isState(cond ssa.Value, repeat *lockset.LoopRepeat, body map[*ssa.BasicBlock]bool, seen map[ssa.Value]bool) bool {
	if seen[cond] {
		return false
	}
	seen[cond] = true
	switch x := cond.(type) {
	case *ssa.Phi:
		if x.Block() != repeat.Header {
			return false
		}
		next := x.Edges[slices.Index(repeat.Header.Preds, repeat.Back)]
		if joined, ok := next.(*ssa.Phi); ok && joined.Block() == repeat.Back && repeat.From != repeat.Back {
			next = joined.Edges[slices.Index(repeat.Back.Preds, repeat.From)]
		}
		return isFixed(next, body)
	case *ssa.UnOp:
		if x.Op == token.MUL {
			switch x.X.(type) {
			case *ssa.Alloc, *ssa.FreeVar:
				_, constant := engine.SoleValue(x.X)
				return !constant
			}
			return setsField(repeat, body, x.X)
		}
		return isState(x.X, repeat, body, seen)
	case *ssa.BinOp:
		return isState(x.X, repeat, body, seen) || isState(x.Y, repeat, body, seen)
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		return callee != nil && engine.AnyInstr(callee, func(instr ssa.Instruction) bool {
			load, ok := instr.(*ssa.UnOp)
			return ok && load.Op == token.MUL && setsField(repeat, body, load.X)
		})
	}
	return false
}

// isFixed reports whether v has the same value in each iteration of the loop with the blocks body.
func isFixed(v ssa.Value, body map[*ssa.BasicBlock]bool) bool {
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value) bool
	visit = func(v ssa.Value) bool {
		instr, ok := v.(ssa.Instruction)
		if !ok || !body[instr.Block()] || seen[v] { // the first value that is not fixed ends the search
			return true
		}
		seen[v] = true
		sum, ok := v.(*ssa.BinOp)
		return ok && visit(sum.X) && visit(sum.Y)
	}
	return visit(v)
}

// setsField reports whether each iteration that ends as repeat does gives the same value to the package variable or the field
// that addr refers to. The object of the field can be a different one.
func setsField(repeat *lockset.LoopRepeat, body map[*ssa.BasicBlock]bool, addr ssa.Value) bool {
	field, isField := addr.(*ssa.FieldAddr)
	return slices.ContainsFunc(repeat.Header.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return body[b] && b.Dominates(repeat.From) && slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			store, ok := instr.(*ssa.Store)
			if !ok || !isFixed(store.Val, body) {
				return false
			}
			set, ok := store.Addr.(*ssa.FieldAddr)
			if !ok || !isField {
				return store.Addr == addr
			}
			v, ok := engine.FieldVar(set)
			w, ok2 := engine.FieldVar(field)
			return ok && ok2 && v == w
		})
	})
}

// endsAfterFirst reports whether branch, a condition of the loop of repeat, leaves the loop after its first iteration, as in
// for i := 0; i < 1; i++, and in a loop over an array with one element. Only constants show this, also as the argument of
// each call.
func (ds *deadlockState) endsAfterFirst(branch *ssa.If, repeat *lockset.LoopRepeat, body map[*ssa.BasicBlock]bool) bool {
	cond, ok := branch.Cond.(*ssa.BinOp)
	if !ok || branch.Block() != repeat.Header && branch.Block() != repeat.Back {
		return false
	}
	back := slices.Index(repeat.Header.Preds, repeat.Back)
	entry := slices.IndexFunc(repeat.Header.Preds, func(b *ssa.BasicBlock) bool { return !body[b] })
	overflows := false
	type sumIn struct {
		*ssa.BinOp
		second bool // in the second iteration, and not in the first one
	}
	sums := make(map[sumIn]constant.Value) // the results that are known
	var valueOf func(v ssa.Value, second bool) constant.Value
	valueOf = func(v ssa.Value, second bool) constant.Value {
		switch x := v.(type) {
		case *ssa.Const:
			if x.Value != nil && x.Value.Kind() == constant.Int {
				return x.Value
			}
		case *ssa.Parameter:
			args, known := ds.r.prog.ValuesOf(x)
			if !known || len(args) == 0 {
				return nil
			}
			first, ok := args[0].(*ssa.Const)
			if ok && first.Value != nil && !slices.ContainsFunc(args, func(arg ssa.Value) bool {
				other, ok := arg.(*ssa.Const)
				return !ok || other.Value == nil || !constant.Compare(other.Value, token.EQL, first.Value)
			}) {
				return valueOf(first, second)
			}
		case *ssa.Phi:
			if x.Block() != repeat.Header || entry < 0 {
				return nil
			}
			if second {
				return valueOf(x.Edges[back], false)
			}
			return valueOf(x.Edges[entry], false)
		case *ssa.BinOp:
			if x.Op != token.ADD && x.Op != token.SUB {
				return nil
			}
			sum, ok := sums[sumIn{x, second}]
			if ok {
				return sum
			}
			if a, b := valueOf(x.X, second), valueOf(x.Y, second); a != nil && b != nil {
				sum = constant.BinaryOp(a, x.Op, b)
				overflows = overflows || !fits(sum, x.Type())
			}
			sums[sumIn{x, second}] = sum
			return sum
		case *ssa.Call:
			if n, ok := arrayLength(x); ok {
				return constant.MakeInt64(n)
			}
		}
		return nil
	}
	// The header examines the second iteration at its start. A condition at the end of the first iteration examines it there.
	second := branch.Block() == repeat.Header
	a, b := valueOf(cond.X, second), valueOf(cond.Y, second)
	if a == nil || b == nil {
		return false
	}
	switch cond.Op {
	case token.LSS, token.LEQ, token.GTR, token.GEQ, token.EQL, token.NEQ:
		next := 1
		if constant.Compare(a, cond.Op, b) {
			next = 0
		}
		return overflows || !body[branch.Block().Succs[next]]
	}
	return false
}

// fits reports whether the integer n is in the range of the type t. An int can have 32 bits.
func fits(n constant.Value, t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	if !ok || basic.Info()&types.IsInteger == 0 {
		return false
	}
	bits := uint((&types.StdSizes{WordSize: 4, MaxAlign: 4}).Sizeof(basic) * 8)
	low, high := constant.MakeInt64(0), constant.Shift(constant.MakeInt64(1), token.SHL, bits)
	if basic.Info()&types.IsUnsigned == 0 {
		high = constant.Shift(constant.MakeInt64(1), token.SHL, bits-1)
		low = constant.UnaryOp(token.SUB, high, 0)
	}
	return constant.Compare(low, token.LEQ, n) && constant.Compare(n, token.LSS, high)
}

// onlyCounts reports whether only a counter ends the loop of repeat before the next iteration gets to acq. The body does not
// change the counter or its limit, so an iteration that keeps the lock does not end the loop on purpose.
func onlyCounts(repeat *lockset.LoopRepeat, body map[*ssa.BasicBlock]bool, acq *lockset.LockAcquire) bool {
	back := slices.Index(repeat.Header.Preds, repeat.Back)
	isCounter := func(v ssa.Value) bool {
		return slices.ContainsFunc(repeat.Header.Instrs, func(instr ssa.Instruction) bool {
			counter, ok := instr.(*ssa.Phi)
			if !ok {
				return false
			}
			next, ok := counter.Edges[back].(*ssa.BinOp)
			if !ok || next.Block() != repeat.Back || next.Op != token.ADD && next.Op != token.SUB || next.X != counter {
				return false
			}
			_, ok = next.Y.(*ssa.Const)
			return ok && (v == counter || v == next)
		})
	}
	isLimit := func(v ssa.Value) bool {
		if call, ok := v.(*ssa.Call); ok {
			if builtin, ok := call.Call.Value.(*ssa.Builtin); ok && builtin.Name() == "len" {
				v = call.Call.Args[0]
			}
		}
		switch v.Type().Underlying().(type) {
		case *types.Map, *types.Chan:
			return false // the body can change the length
		}
		return isFixed(v, body)
	}
	for b := range body {
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok || body[b.Succs[0]] && body[b.Succs[1]] || acq.Instr.Block().Dominates(b) && b != repeat.Back {
			continue
		}
		cond, ok := branch.Cond.(*ssa.BinOp)
		if !ok || !(isCounter(cond.X) && isLimit(cond.Y) || isCounter(cond.Y) && isLimit(cond.X)) {
			return false
		}
	}
	return true
}

// arrayLength returns the length of the array from which the code makes the argument of the call of len, as in
// len([]string{"a"}).
func arrayLength(call *ssa.Call) (int64, bool) {
	builtin, ok := call.Call.Value.(*ssa.Builtin)
	if !ok || builtin.Name() != "len" {
		return 0, false
	}
	all, ok := call.Call.Args[0].(*ssa.Slice)
	if !ok || all.Low != nil || all.High != nil {
		return 0, false
	}
	ptr, ok := all.X.Type().Underlying().(*types.Pointer)
	if !ok {
		return 0, false
	}
	array, ok := ptr.Elem().Underlying().(*types.Array)
	if !ok {
		return 0, false
	}
	return array.Len(), true
}

// releasedElsewhere reports whether a different part of the function can release the lock that acq
// took, such as code after the loop, or code before acq in the next iteration. The code then
// keeps the lock on purpose at the end of an iteration.
func releasedElsewhere(fi *lockset.FuncInfo, acq *lockset.LockAcquire) bool {
	elsewhere := func(rel *lockset.LockRelease) bool {
		return rel.Key == acq.Key && !engine.Dominates(acq.Instr, rel.Instr) && engine.MayPrecede(acq.Instr, rel.Instr, nil)
	}
	return slices.ContainsFunc(slices.Concat(fi.Releases, fi.InterfaceReleases, fi.CallReleases), elsewhere)
}

// deferredRelease returns the deferred release that follows acq in the iteration of repeat, or nil.
func deferredRelease(fi *lockset.FuncInfo, repeat *lockset.LoopRepeat, acq *lockset.LockAcquire) *lockset.LockRelease {
	for _, rel := range fi.Releases {
		if rel.IsDefer && rel.Key == acq.Key && engine.Dominates(acq.Instr, rel.Instr) && rel.Instr.Block().Dominates(repeat.From) {
			return rel
		}
	}
	return nil
}

// endOf returns the position of the last statement of the iteration, or of the condition that leads to its end if the last
// block has no position. It returns token.NoPos if no part of the iteration has one.
func endOf(repeat *lockset.LoopRepeat) token.Pos {
	for b := repeat.From; b != nil && repeat.Header.Dominates(b); b = b.Idom() {
		for _, instr := range slices.Backward(b.Instrs) {
			if branch, ok := instr.(*ssa.If); ok {
				instr, _ = branch.Cond.(ssa.Instruction)
			}
			if _, isPhi := instr.(*ssa.Phi); instr != nil && !isPhi && instr.Pos().IsValid() {
				return instr.Pos()
			}
		}
	}
	return token.NoPos
}
