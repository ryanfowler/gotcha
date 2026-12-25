package resource

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A semaphore limits the number of operations at the same time. If a function gets a slot and returns early without
// a release of the slot, the limit decreases by one each time, and at last each caller waits forever:
//
//	s.slots <- struct{}{}
//	data, err := load(key)
//	if err != nil {
//		return nil, err // keeps the slot
//	}
//	<-s.slots
//
// A semaphore is a channel with a buffer, or a semaphore.Weighted.

const weighted = "golang.org/x/sync/semaphore.Weighted"

// slot is a place where a function gets a slot of a semaphore.
type slot struct {
	semaphore any                    // see semaphoreOf
	at        ssa.Instruction        // the send, the select statement, or the call of Acquire
	block     *ssa.BasicBlock        // where the code with the slot starts
	start     int                    // the index in block
	failed    []inspect.Edge         // the edges after which there is no slot
	kind      string                 // what releases the slot
	seen      map[*ssa.Function]bool // see releasedIn
}

// CheckSlots reports a function that releases its slot of a semaphore on some paths, but not on each path to a return.
func CheckSlots(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for i, instr := range b.Instrs {
				if s, ok := slotAt(c, b, i, instr); ok {
					s.seen = map[*ssa.Function]bool{}
					checkSlot(c, fn, s)
				}
			}
		}
	}
}

// slotAt returns the slot that the code gets at instr.
func slotAt(c *inspect.Checker, b *ssa.BasicBlock, i int, instr ssa.Instruction) (slot, bool) {
	switch x := instr.(type) {
	case *ssa.Send:
		if inspect.IsConst(x.X) && isSemaphore(c, x.Chan) {
			return slot{semaphore: semaphoreOf(x.Chan), at: x, block: b, start: i + 1, kind: "a receive from the channel"}, true
		}
	case *ssa.If:
		sel, state := engine.Selected(b, b.Succs[0])
		if state != nil && state.Dir == types.SendOnly && inspect.IsConst(state.Send) && isSemaphore(c, state.Chan) {
			return slot{semaphore: semaphoreOf(state.Chan), at: sel, block: b.Succs[0], start: 0, kind: "a receive from the channel"}, true
		}
	case *ssa.Call:
		name, on := inspect.MethodCall(&x.Call)
		if on == nil || !inspect.TypeIs(on.Type(), weighted) {
			return slot{}, false
		}
		s := slot{semaphore: semaphoreOf(on), at: x, block: b, start: i + 1, kind: "a call of Release"}
		switch name {
		case "Acquire":
			s.failed = inspect.NilCheckEdges(x, false)
			return s, len(s.failed) > 0
		case "TryAcquire":
			s.failed = inspect.BoolEdges(x, false)
			return s, len(s.failed) > 0
		}
	}
	return slot{}, false
}

// semaphoreOf returns what names the semaphore v: the field or the package variable that holds it, or the value
// itself. It ignores the object of the field, so that the release in a method of the object also counts.
func semaphoreOf(v ssa.Value) any {
	from := engine.Origin(v)
	addr := from
	if load, ok := from.(*ssa.UnOp); ok && load.Op == token.MUL {
		addr = load.X
	}
	switch x := addr.(type) {
	case *ssa.FieldAddr:
		if field, ok := engine.FieldVar(x); ok {
			return field.Origin()
		}
	case *ssa.Global:
		return x
	}
	return from
}

// isSemaphore reports whether ch is a channel with a buffer that the package makes.
func isSemaphore(c *inspect.Checker, ch ssa.Value) bool {
	of := semaphoreOf(ch)
	if made, ok := of.(*ssa.MakeChan); ok {
		return hasBuffer(made)
	}
	field, ok := of.(*types.Var)
	if !ok {
		return false
	}
	values := fieldStores(c)[field]
	return len(values) > 0 && !slices.ContainsFunc(values, func(v ssa.Value) bool {
		made, ok := v.(*ssa.MakeChan)
		return !ok || !hasBuffer(made)
	})
}

// hasBuffer reports whether ch has a buffer. A size that is not constant is usually a limit.
func hasBuffer(ch *ssa.MakeChan) bool {
	size, ok := ch.Size.(*ssa.Const)
	return !ok || size.Int64() > 0
}

func checkSlot(c *inspect.Checker, fn *ssa.Function, s slot) {
	if made, ok := s.semaphore.(ssa.Value); ok && made.Parent() == fn {
		return // the semaphore is of no use after the return
	}
	a := inspect.Acquisition{}
	var example ssa.Instruction // a release after s
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if ret, isReturn := instr.(*ssa.Return); isReturn && len(ret.Results) > 0 && !inspect.ReturnsFailure(ret) {
				a.AddRelease(ret, nil) // the function can get the slot for its caller
				continue
			}
			direct, ok := s.releasedBy(instr)
			if !ok {
				continue
			}
			a.AddRelease(instr, nil)
			if direct && example == nil && engine.Reaches(s.at, instr, inspect.Never, nil) {
				example = instr
			}
		}
	}
	if example == nil {
		return // other code releases the slot
	}
	blocked := func(from, to *ssa.BasicBlock) bool { return slices.Contains(s.failed, inspect.Edge{from, to}) }
	leak, _, _ := a.SearchLeak(s.block, s.start, nil, nil, blocked)
	if leak == nil {
		return
	}
	if startsFull(c, s) {
		return
	}
	where := ""
	evidence := []report.Evidence{
		{Pos: s.at.Pos(), Label: "the function gets the slot here", Kind: report.StepConflict},
		{Pos: example.Pos(), Label: "a different path releases the slot here"},
	}
	if leak.Pos.IsValid() {
		where = " at " + c.At(leak.Pos)
		evidence = append(evidence, report.Evidence{Pos: leak.Pos, Label: "the function can return here with the slot", Kind: report.StepConflict})
	}
	c.Emit(fn, report.RuleUnreleasedSlot, s.at.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the function does not release its slot of the semaphore on each path",
		"the function returns"+where+" without "+s.kind+", so the semaphore has one slot less after each such return, and at last each caller waits forever; release the slot in a defer statement",
		evidence)
}

// startsFull reports whether the package uses the channel in the opposite direction: a function receives a value to get
// the slot, and sends it back to release the slot. A send then does not get a slot:
//
//	w.lock = make(chan struct{}, 1)
//	w.lock <- struct{}{} // the lock is free
func startsFull(c *inspect.Checker, s slot) bool {
	for _, fn := range c.Prog.Funcs {
		var receives []ssa.Instruction
		for _, b := range fn.DomPreorder() {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.UnOp:
					if x.Op == token.ARROW && semaphoreOf(x.X) == s.semaphore {
						receives = append(receives, x)
					}
				case *ssa.Send:
					if semaphoreOf(x.Chan) == s.semaphore && slices.ContainsFunc(receives, func(r ssa.Instruction) bool { return engine.Dominates(r, x) }) {
						return true
					}
				}
			}
		}
	}
	return false
}

// releasedBy reports whether instr releases the slot, or gives the semaphore to code that can release it. direct is
// true if instr releases the slot itself.
func (s slot) releasedBy(instr ssa.Instruction) (direct, ok bool) {
	same := func(v ssa.Value) bool { return v != nil && semaphoreOf(v) == s.semaphore }
	switch x := instr.(type) {
	case *ssa.UnOp:
		return true, x.Op == token.ARROW && same(x.X)
	case *ssa.Select:
		return false, slices.ContainsFunc(x.States, func(state *ssa.SelectState) bool { return state.Dir == types.RecvOnly && same(state.Chan) })
	case *ssa.MakeClosure:
		return false, s.releasedIn(x.Fn.(*ssa.Function)) && !inspect.OnlyDeferred(x)
	case *ssa.Return:
		return false, slices.ContainsFunc(x.Results, same)
	case *ssa.Store:
		return false, same(x.Val)
	case ssa.CallInstruction:
		common := x.Common()
		if name, on := inspect.MethodCall(common); on != nil && inspect.TypeIs(on.Type(), weighted) {
			return true, name == "Release" && same(on)
		}
		if _, builtin := common.Value.(*ssa.Builtin); builtin {
			return false, false
		}
		if slices.ContainsFunc(common.Args, same) {
			return false, true
		}
		if closure, ok := common.Value.(*ssa.MakeClosure); ok {
			return true, s.releasedIn(closure.Fn.(*ssa.Function))
		}
		callee := common.StaticCallee()
		return true, callee != nil && s.releasedIn(callee)
	}
	return false, false
}

// releasedIn reports whether fn, or a function that it calls or makes, releases the slot.
func (s slot) releasedIn(fn *ssa.Function) bool {
	result, ok := s.seen[fn]
	if ok {
		return result
	}
	s.seen[fn] = false // for a function that calls itself
	result = slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			if closure, ok := instr.(*ssa.MakeClosure); ok {
				return s.releasedIn(closure.Fn.(*ssa.Function))
			}
			_, ok := s.releasedBy(instr)
			return ok
		})
	})
	s.seen[fn] = result
	return result
}
