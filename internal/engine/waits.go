package engine

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// maxWaitDepth is the largest number of calls that WaitsBefore follows to a wait.
const maxWaitDepth = 3

// WaitsBefore reports whether the function of instr, or a function of the package
// that it calls, can wait before instr for an event or for a lock that is not of
// package sync. The wait can put instr after the work of other goroutines. An
// operation on a channel in a loop handles events, and does not count, unless the
// event is the end of a goroutine or the channel is a semaphore; see
// isSemaphore.
//
// Several analyzers can call WaitsBefore at the same time.
func (p *Program) WaitsBefore(instr ssa.Instruction) bool {
	return afterEnd(instr) || slices.ContainsFunc(p.waitsOf(instr.Parent()), func(w ssa.Instruction) bool {
		return MayPrecede(w, instr, nil)
	})
}

// waitsOf returns the instructions of fn that can wait. The program keeps the result.
func (p *Program) waitsOf(fn *ssa.Function) []ssa.Instruction {
	if known, ok := p.waits.Load(fn); ok {
		return known.([]ssa.Instruction)
	}
	var out []ssa.Instruction
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if p.canWait(instr, 0) {
				out = append(out, instr)
			}
		}
	}
	known, _ := p.waits.LoadOrStore(fn, out)
	return known.([]ssa.Instruction)
}

// afterEnd reports whether instr is in the case of a select statement that
// receives the end of a goroutine:
//
//	case <-done:
//		use(s.result)
func afterEnd(instr ssa.Instruction) bool {
	for b := instr.Block(); b.Idom() != nil; b = b.Idom() {
		if len(b.Preds) != 1 {
			continue
		}
		st := SelectedCase(b.Preds[0], b)
		if st != nil && st.Dir == types.RecvOnly && tellsEnd(st.Chan, instr.Parent()) {
			return true
		}
	}
	return false
}

// tellsEnd reports whether fn makes the channel ch, and starts a goroutine whose
// last operation is a send on ch or a close of ch.
func tellsEnd(ch ssa.Value, fn *ssa.Function) bool {
	made := channelMade(ch)
	if made == nil {
		return false
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			start, ok := instr.(*ssa.Go)
			if !ok {
				continue
			}
			lit, ok := start.Call.Value.(*ssa.MakeClosure)
			if !ok {
				continue
			}
			for i, bound := range lit.Bindings {
				if (bound == ch || channelMade(bound) == made) && endsWith(lit.Fn.(*ssa.Function), lit.Fn.(*ssa.Function).FreeVars[i]) {
					return true
				}
			}
		}
	}
	return false
}

// channelMade returns the statement that makes a channel, for the channel or for a
// variable that always holds it. It returns nil if the code does not show it.
func channelMade(v ssa.Value) *ssa.MakeChan {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		v = load.X
	}
	if cell, ok := v.(*ssa.Alloc); ok {
		v = nil
		for _, ref := range *cell.Referrers() {
			if store, ok := ref.(*ssa.Store); ok && store.Addr == cell {
				if v != nil {
					return nil
				}
				v = store.Val
			}
		}
	}
	made, _ := v.(*ssa.MakeChan)
	return made
}

// endsWith reports whether fn sends on the channel ch, or closes it, and then
// returns. ch is the channel or its variable.
func endsWith(fn *ssa.Function, ch ssa.Value) bool {
	is := func(v ssa.Value) bool {
		load, ok := v.(*ssa.UnOp)
		return v == ch || ok && load.Op == token.MUL && load.X == ch
	}
	closes := func(call *ssa.CallCommon) bool {
		b, ok := call.Value.(*ssa.Builtin)
		return ok && b.Name() == "close" && is(call.Args[0])
	}
	for _, b := range fn.Blocks {
		told := false
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Send:
				told = is(x.Chan)
			case *ssa.Defer:
				if closes(&x.Call) {
					return true
				}
			case *ssa.Call:
				told = closes(&x.Call)
			case *ssa.Store, *ssa.MapUpdate, *ssa.Go:
				told = false // the goroutine still works
			case *ssa.Return:
				if told {
					return true
				}
			}
		}
	}
	return false
}

// canWait reports whether instr can wait, itself or in a function of the package that it
// calls. depth is the number of calls that lead to instr.
func (p *Program) canWait(instr ssa.Instruction, depth int) bool {
	switch x := instr.(type) {
	case *ssa.UnOp:
		return x.Op == token.ARROW && (!p.InLoop(x) || isSemaphore(x.Parent(), x.X, types.RecvOnly))
	case *ssa.Send:
		return !p.InLoop(x) || isSemaphore(x.Parent(), x.Chan, types.SendOnly)
	case *ssa.Select:
		// A select statement with a default case does not wait, but it can get a semaphore.
		return x.Blocking && !p.InLoop(x) ||
			slices.ContainsFunc(x.States, func(s *ssa.SelectState) bool { return isSemaphore(x.Parent(), s.Chan, s.Dir) })
	case *ssa.Call:
		if WorksAsLock(&x.Call) {
			return true
		}
		callee := x.Call.StaticCallee()
		if callee == nil || callee.Pkg == nil || callee.Pkg != instr.Parent().Pkg || depth == maxWaitDepth {
			return false
		}
		for _, b := range callee.Blocks {
			if !always(b) {
				continue // a wait on some paths can be for something else
			}
			for _, w := range b.Instrs {
				if p.canWait(w, depth+1) {
					return true
				}
			}
		}
	}
	return false
}

// isSemaphore reports whether fn, or a function literal in it, also does the
// opposite of the operation dir on the channel ch. The channel is then probably a
// semaphore, and the two operations get it and release it:
//
//	s.sem <- struct{}{}
//	defer func() { <-s.sem }()
func isSemaphore(fn *ssa.Function, ch ssa.Value, dir types.ChanDir) bool {
	key, named := ResolveLockKey(ch, fn)
	made := Origin(ch)
	opposite := func(other ssa.Value, otherDir types.ChanDir) bool {
		if otherDir == dir {
			return false
		}
		if Origin(other) == made {
			return true
		}
		otherKey, ok := ResolveLockKey(other, fn)
		return named && ok && otherKey == key
	}
	return AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.UnOp:
			return x.Op == token.ARROW && opposite(x.X, types.RecvOnly)
		case *ssa.Send:
			return opposite(x.Chan, types.SendOnly)
		case *ssa.Select:
			return slices.ContainsFunc(x.States, func(s *ssa.SelectState) bool { return opposite(s.Chan, s.Dir) })
		}
		return false
	}) || slices.ContainsFunc(fn.AnonFuncs, func(lit *ssa.Function) bool { return isSemaphore(lit, ch, dir) })
}

// always reports whether each call of the function of b that returns runs b.
func always(b *ssa.BasicBlock) bool {
	for _, end := range b.Parent().Blocks {
		if _, ok := end.Instrs[len(end.Instrs)-1].(*ssa.Return); ok && !b.Dominates(end) {
			return false
		}
	}
	return true
}

// WorksAsLock reports whether a call can have the effect of a lock. The lock
// sets know the locks of package sync.
func WorksAsLock(call *ssa.CallCommon) bool {
	name := ""
	if call.IsInvoke() {
		name = call.Method.Name()
	} else if callee := call.StaticCallee(); callee != nil {
		name = callee.Name()
		switch pkg := callee.Pkg; {
		case pkg == nil:
		case pkg.Pkg.Path() == "sync":
			return name == "Wait" && callee.Signature.Recv() != nil && strings.HasSuffix(callee.Signature.Recv().Type().String(), "sync.WaitGroup")
		case pkg.Pkg.Path() == "sync/atomic":
			return strings.Contains(name, "Swap")
		case pkg.Pkg.Path() == "runtime":
			return strings.HasPrefix(name, "Caller")
		}
	}
	return StartsWithWord(name, "lock", "rlock", "trylock", "tryrlock", "acquire", "tryacquire", "getlock", "wait")
}

// StartsWithWord reports whether name starts with one of the words, in upper or lower case.
// The word must end there: Lock and lockAll start with lock, but lockfile and Locked do not.
func StartsWithWord(name string, words ...string) bool {
	return slices.ContainsFunc(words, func(word string) bool {
		if len(name) < len(word) || !strings.EqualFold(name[:len(word)], word) {
			return false
		}
		rest := name[len(word):]
		return rest == "" || rest[0] < 'a' || rest[0] > 'z'
	})
}
