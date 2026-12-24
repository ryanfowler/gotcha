package leaks

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A send on a full channel waits for a receive. If the code receives only after it waited for
// the goroutines that send, no goroutine can continue:
//
//	errs := make(chan error, 1)
//	for _, job := range jobs {
//		wg.Add(1)
//		go func() {
//			defer wg.Done()
//			if err := job.run(); err != nil {
//				errs <- err // the second error waits here
//			}
//		}()
//	}
//	wg.Wait()
//	return <-errs

// checkWaitsBeforeReceive reports a wait for goroutines that send more values than a channel
// has room for, if the code receives only after the wait.
func (c *checker) checkWaitsBeforeReceive() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if mc, ok := instr.(*ssa.MakeChan); ok && !unreachableBlock(b) {
					c.checkWaitBeforeReceive(fn, mc)
				}
			}
		}
	}
}

func (c *checker) checkWaitBeforeReceive(fn *ssa.Function, mc *ssa.MakeChan) {
	room, ok := constChanCap(mc)
	if !ok {
		return
	}
	f := &fanIn{fn: fn}
	if !f.follow(mc, nil) || len(f.senders) == 0 {
		return
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			wait, ok := instr.(*ssa.Call)
			if !ok || !isGroupCall(&wait.Call, "Wait") {
				continue
			}
			if slices.ContainsFunc(f.receives, func(r ssa.Instruction) bool { return engine.MayPrecede(r, wait, mc) }) {
				continue
			}
			var waited []*sender
			for i := range f.senders {
				if s := &f.senders[i]; engine.MayPrecede(s.start, wait, mc) && s.delays(wait) {
					waited = append(waited, s)
				}
			}
			sends, last := mostTogether(waited, func(s *sender) int { return s.values(mc, wait) }, func(a, b *sender) bool {
				if a.start.Block() != b.start.Block() && dependOnOneValue(a.start, b.start, wait) {
					return false
				}
				if quit := a.closesFirst(); quit != "" && quit == b.closesFirst() {
					return false // the second one would come after a second close
				}
				return engine.MayPrecede(a.start, b.start, mc) || engine.MayPrecede(b.start, a.start, mc)
			})
			if sends > room && (sends < engine.Unlimited || room < enoughRoom) {
				c.reportWaitBeforeReceive(fn, mc, last, wait, room)
				return
			}
		}
	}
}

// dependOnOneValue reports whether the code compares the same value with constants to decide if it runs
// a and if it runs b, before wait. The two conditions can exclude each other, as in role == "api" and
// role == "worker".
func dependOnOneValue(a, b, wait ssa.Instruction) bool {
	compared := func(instr ssa.Instruction) []string {
		var values []string
		for block := instr.Block(); block != nil && !block.Dominates(wait.Block()); block = block.Idom() {
			for _, pred := range block.Preds {
				branch, ok := pred.Instrs[len(pred.Instrs)-1].(*ssa.If)
				if !ok {
					continue
				}
				if compare, ok := branch.Cond.(*ssa.BinOp); ok && (compare.Op == token.EQL || compare.Op == token.NEQ) {
					if want, ok := compare.Y.(*ssa.Const); ok && !want.IsNil() {
						values = append(values, pathOf(compare.X))
					}
				}
			}
		}
		return values
	}
	values := compared(b)
	return slices.ContainsFunc(compared(a), func(value string) bool { return slices.Contains(values, value) })
}

// pathOf returns a text that is the same for two reads of one variable or field, such as s.done.
func pathOf(v ssa.Value) string {
	switch x := engine.Origin(v).(type) {
	case *ssa.UnOp:
		if x.Op == token.MUL {
			return pathOf(x.X)
		}
	case *ssa.FieldAddr:
		if field, ok := engine.FieldVar(x); ok {
			return pathOf(x.X) + "." + field.Name()
		}
	case *ssa.Call:
		if callee := calleeOf(&x.Call); callee != nil {
			return callee.FullName()
		}
	case *ssa.Global:
		return x.String()
	}
	v = engine.Origin(v)
	return fmt.Sprint(v.Parent(), ".", v.Name())
}

// mostTogether returns the largest sum of the counts of items that can all run in one execution,
// and the last of these items. It tries each item as the first one, thus the sum can be too small,
// but not too large.
func mostTogether[T any](items []T, count func(T) int, together func(a, b T) bool) (most int, last T) {
	for i := range items {
		n := 0
		var chosen []T
		for j := range items {
			item := items[(i+j)%len(items)]
			if !slices.ContainsFunc(chosen, func(other T) bool { return !together(other, item) }) {
				chosen = append(chosen, item)
				n = min(n+count(item), engine.Unlimited)
			}
		}
		if n > most {
			most, last = n, chosen[len(chosen)-1]
		}
	}
	return most, last
}

func (c *checker) reportWaitBeforeReceive(fn *ssa.Function, mc *ssa.MakeChan, s *sender, wait *ssa.Call, room int) {
	name, has := c.name(mc), "has no room for a value"
	if room > 0 {
		has = fmt.Sprintf("has room for only %d", room)
		if room == 1 {
			has += " value"
		} else {
			has += " values"
		}
	}
	c.emit(fn, report.RuleWaitBeforeReceive, wait.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the code waits for goroutines that can wait for a receive",
		fmt.Sprintf("this call waits for the goroutines that send to %s, but %s %s, and the code does not receive before this call; a goroutine then waits at its send, and this call never returns; make room for all the values, or call Wait in a different goroutine",
			name, name, has),
		[]report.Evidence{
			{Pos: mc.Pos(), Label: "this channel " + has},
			{Pos: s.start.Pos(), Label: "the code starts a goroutine here"},
			{Pos: s.sends[0].Pos(), Label: "the goroutine waits here if the channel is full", Kind: report.StepConflict},
			{Pos: wait.Pos(), Label: "the code waits for the goroutine here", Kind: report.StepConflict},
		})
}

// fanIn holds the uses of a channel that the function fn made.
type fanIn struct {
	fn       *ssa.Function
	senders  []sender
	receives []ssa.Instruction
	seen     map[ssa.Value]bool
}

// sender is a goroutine that fn starts, and that sends to the channel.
type sender struct {
	start ssa.CallInstruction // the go statement, or the call of a method Go
	fn    *ssa.Function
	sends []*ssa.Send
}

// follow finds the uses of v, which holds the channel. start is the start of the goroutine that
// has v, or nil for the function that made the channel. It returns false if other code can
// receive from the channel, or if the code examines how full the channel is.
func (f *fanIn) follow(v ssa.Value, start ssa.CallInstruction) bool {
	if f.seen == nil {
		f.seen = make(map[ssa.Value]bool)
	}
	if f.seen[v] || v.Referrers() == nil {
		return !f.seen[v]
	}
	f.seen[v] = true
	for _, ref := range *v.Referrers() {
		ok := true
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.ChangeType:
			ok = f.follow(x, start)
		case *ssa.UnOp:
			if x.Op == token.MUL {
				ok = f.follow(x, start)
			} else {
				ok = start == nil
				f.receives = append(f.receives, x)
			}
		case *ssa.Store:
			if x.Addr != v {
				cell, isCell := x.Addr.(*ssa.Alloc)
				ok = isCell && soleAllocStore(x.Parent(), cell) == x && f.follow(cell, start)
			}
		case *ssa.Send:
			ok = x.X != v && start != nil
			if ok {
				f.addSend(start, x)
			}
		case *ssa.Select:
			for _, st := range x.States {
				if st.Dir == types.RecvOnly && st.Chan == v {
					ok = ok && start == nil
					f.receives = append(f.receives, x)
				}
			}
		case *ssa.MakeClosure:
			inner := x.Fn.(*ssa.Function)
			by := startOf(x)
			ok = by != nil && start == nil && f.follow(inner.FreeVars[slices.Index(x.Bindings, v)], by)
		case ssa.CallInstruction:
			ok = f.followCall(v, x, start)
		default:
			ok = false
		}
		if !ok {
			return false
		}
	}
	return true
}

// followCall is follow for a call that gets the channel.
func (f *fanIn) followCall(v ssa.Value, call ssa.CallInstruction, start ssa.CallInstruction) bool {
	if builtin, ok := call.Common().Value.(*ssa.Builtin); ok {
		return builtin.Name() == "close"
	}
	callee, i := call.Common().StaticCallee(), slices.Index(call.Common().Args, v)
	g, isGo := call.(*ssa.Go)
	if !isGo || start != nil || callee == nil || i < 0 || i >= len(callee.Params) || len(callee.Blocks) == 0 {
		return false
	}
	delete(f.seen, callee.Params[i]) // each go statement starts one more goroutine
	return f.follow(callee.Params[i], g)
}

func (f *fanIn) addSend(start ssa.CallInstruction, send *ssa.Send) {
	i := slices.IndexFunc(f.senders, func(s sender) bool { return s.start == start })
	if i < 0 {
		i = len(f.senders)
		f.senders = append(f.senders, sender{start: start, fn: send.Parent()})
	}
	f.senders[i].sends = append(f.senders[i].sends, send)
}

// startOf returns the go statement or the call of a method Go that runs a function literal, or
// nil if other code can also call it.
func startOf(lit *ssa.MakeClosure) ssa.CallInstruction {
	if g := soleGoOfClosure(lit); g != nil {
		return g
	}
	var start ssa.CallInstruction
	for _, ref := range *lit.Referrers() {
		if _, ok := ref.(*ssa.DebugRef); ok {
			continue
		}
		call, ok := ref.(*ssa.Call)
		if !ok || start != nil || !isGroupCall(&call.Call, "Go") {
			return nil
		}
		start = call
	}
	return start
}

// isGroupCall reports whether call calls a method of a sync.WaitGroup or an errgroup.Group.
func isGroupCall(call *ssa.CallCommon, method string) bool {
	callee := call.StaticCallee()
	return callee != nil && callee.Name() == method && len(call.Args) > 0 &&
		(isWaitGroup(call.Args[0].Type()) || pointee(call.Args[0].Type()) == "golang.org/x/sync/errgroup.Group")
}

// delays reports whether wait waits for the sends of the goroutine: the goroutine tells the
// group that it is complete only after them.
func (s *sender) delays(wait *ssa.Call) bool {
	group := wait.Call.Args[0]
	if call, ok := s.start.(*ssa.Call); ok {
		return sameOrigin(engine.Origin(call.Call.Args[0]), engine.Origin(group))
	}
	start := s.start.(*ssa.Go)
	for _, b := range s.fn.Blocks {
		for _, instr := range b.Instrs {
			done, ok := instr.(ssa.CallInstruction)
			if !ok || !isWaitGroupCall(done.Common(), "Done") || groupOf(done.Common().Args[0], start) != groupOf(group, nil) {
				continue
			}
			if _, deferred := done.(*ssa.Defer); deferred || !slices.ContainsFunc(s.sends, func(send *ssa.Send) bool {
				return !engine.Dominates(send, done) && !engine.Reaches(send, done, never, nil)
			}) {
				return true
			}
		}
	}
	return false
}

// onlyOne reports whether only one goroutine goes past branch in the given direction:
//
//	if failed.CompareAndSwap(false, true) {
//		errs <- err
//	}
func onlyOne(branch *ssa.If, holds bool) bool {
	cond := branch.Cond
	counts := false // the code compares a counter with a number
	if compare, ok := cond.(*ssa.BinOp); ok && compare.Op == token.EQL {
		if _, ok := compare.Y.(*ssa.Const); ok {
			cond, counts = compare.X, true
		}
	}
	call, ok := cond.(*ssa.Call)
	if !ok {
		return false
	}
	callee := calleeOf(&call.Call)
	if callee == nil || callee.Pkg() == nil || callee.Pkg().Path() != "sync" && callee.Pkg().Path() != "sync/atomic" {
		return false
	}
	switch name := callee.Name(); {
	case strings.HasPrefix(name, "CompareAndSwap"), name == "TryLock", counts && strings.HasPrefix(name, "Add"):
		return holds
	case strings.HasPrefix(name, "Swap"):
		return counts == holds
	}
	return false
}

// enoughRoom is a number of places in a channel that the author chose for all the values, if their
// number is not known.
const enoughRoom = 10

// values returns the largest number of values that the goroutines of one start statement send
// before wait.
func (s *sender) values(mc *ssa.MakeChan, wait ssa.Instruction) int {
	for _, send := range s.sends {
		once := false
		engine.Conditions(send, func(branch *ssa.If, holds bool) { once = once || onlyOne(branch, holds) })
		if once {
			return 1
		}
	}
	n, _ := mostTogether(s.sends, func(send *ssa.Send) int { return iterations(send, nil) }, func(a, b *ssa.Send) bool {
		if quit := closesInLoop(a); quit != "" && quit == closesInLoop(b) && !engine.Dominates(a, b) && !engine.Dominates(b, a) {
			return false // the second one would come after a second close
		}
		return engine.Reaches(a, b, never, nil) || engine.Reaches(b, a, never, nil)
	})
	between := func(instr ssa.Instruction) bool { return instr == mc || instr == wait }
	if engine.Reaches(s.start, s.start, between, nil) {
		n = min(n*iterations(s.start, mc), engine.Unlimited)
	}
	return n
}

// iterations returns how many times the loops of a function run instr, or engine.Unlimited if that is not known. A
// loop that also contains birth does not count, and a loop that closes a channel before instr runs
// it only one time: a second close panics.
func iterations(instr, birth ssa.Instruction) int {
	return engine.Iterations(instr, func(body map[*ssa.BasicBlock]bool) bool {
		return birth != nil && body[birth.Block()] || closesBefore(instr, body) != ""
	})
}

// closesFirst returns the path of the channel that the goroutine closes before each send, or "".
func (s *sender) closesFirst() string {
	name := ""
	for i, send := range s.sends {
		closed := ""
		for b := send.Block(); b != nil; b = b.Idom() {
			for _, x := range b.Instrs {
				if call, ok := x.(*ssa.Call); ok && engine.Dominates(call, send) {
					if builtin, ok := call.Call.Value.(*ssa.Builtin); ok && builtin.Name() == "close" {
						closed = pathOf(call.Call.Args[0])
					}
				}
			}
		}
		if closed == "" || i > 0 && closed != name {
			return ""
		}
		name = closed
	}
	return name
}

// closesInLoop returns the result of closesBefore for a loop that contains instr, or "".
func closesInLoop(instr ssa.Instruction) string {
	for hdr := instr.Block(); hdr != nil; hdr = hdr.Idom() {
		if body, backEdges := engine.NaturalLoop(hdr); len(backEdges) > 0 && body[instr.Block()] {
			if quit := closesBefore(instr, body); quit != "" {
				return quit
			}
		}
	}
	return ""
}

// closesBefore returns the path of the channel that each iteration closes before it runs instr. It
// returns "" if there is none, or if each iteration can close a different channel.
func closesBefore(instr ssa.Instruction, body map[*ssa.BasicBlock]bool) string {
	for b := range body {
		for _, x := range b.Instrs {
			if call, ok := x.(*ssa.Call); ok && engine.Dominates(call, instr) {
				if builtin, ok := call.Call.Value.(*ssa.Builtin); ok && builtin.Name() == "close" && !changesIn(call.Call.Args[0], body) {
					return pathOf(call.Call.Args[0])
				}
			}
		}
	}
	return ""
}

// changesIn reports whether ch can be a different channel in each iteration of a loop.
func changesIn(ch ssa.Value, body map[*ssa.BasicBlock]bool) bool {
	if load, ok := ch.(*ssa.UnOp); ok && load.Op == token.MUL {
		if field, ok := load.X.(*ssa.FieldAddr); ok {
			return changesIn(field.X, body)
		}
		ch = load.X // a variable
	}
	made, ok := ch.(ssa.Instruction)
	return ok && body[made.Block()]
}
