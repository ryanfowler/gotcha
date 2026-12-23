package leaks

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"regexp"
	"slices"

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
			sends := 0
			var last *sender
			for _, s := range f.senders {
				if engine.MayPrecede(s.start, wait, mc) && s.delays(wait) && (last == nil || engine.MayPrecede(last.start, s.start, mc) || engine.MayPrecede(s.start, last.start, mc)) {
					sends += s.values(mc, wait)
					last = &s
				}
			}
			if sends > room {
				c.reportWaitBeforeReceive(fn, mc, last, wait, room)
				return
			}
		}
	}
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
		return sameOrigin(origin(call.Call.Args[0]), origin(group))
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

// sendsOnce matches the names of the calls that let only one goroutine continue.
var sendsOnce = regexp.MustCompile(`^(CompareAndSwap|Swap|TryLock|LoadOrStore|LoadAndDelete|Add)`)

// manySends is a number of sends that has no known limit.
const manySends = 1 << 20

// values returns the largest number of values that the goroutines of one start statement send
// before wait.
func (s *sender) values(mc *ssa.MakeChan, wait ssa.Instruction) int {
	n := 0
	for _, send := range s.sends {
		once := false
		engine.Conditions(send, func(branch *ssa.If, _ bool) {
			call, ok := branch.Cond.(*ssa.Call)
			once = once || ok && calleeOf(&call.Call) != nil && sendsOnce.MatchString(calleeOf(&call.Call).Name())
		})
		if once {
			return 1
		}
		count := iterations(send, nil)
		if n > 0 && !slices.ContainsFunc(s.sends, func(other *ssa.Send) bool {
			return other != send && (engine.Reaches(other, send, never, nil) || engine.Reaches(send, other, never, nil))
		}) {
			continue // only one of the two sends runs
		}
		n = min(n+count, manySends)
	}
	between := func(instr ssa.Instruction) bool { return instr == mc || instr == wait }
	if engine.Reaches(s.start, s.start, between, nil) {
		n = min(n*iterations(s.start, mc), manySends)
	}
	return n
}

// iterations returns how many times the loops of a function run instr, or manySends if that is not known. A
// loop that also contains birth does not count.
func iterations(instr, birth ssa.Instruction) int {
	n := 1
	for hdr := instr.Block(); hdr != nil; hdr = hdr.Idom() {
		if !slices.ContainsFunc(hdr.Preds, func(p *ssa.BasicBlock) bool { return hdr.Dominates(p) }) {
			continue
		}
		body, _ := engine.NaturalLoop(hdr)
		if body[instr.Block()] && (birth == nil || !body[birth.Block()]) {
			n = min(n*limitOf(hdr, body), manySends)
		}
	}
	return n
}

// limitOf returns the number of iterations of a loop that counts to a constant, or manySends.
func limitOf(hdr *ssa.BasicBlock, body map[*ssa.BasicBlock]bool) int {
	branch, ok := hdr.Instrs[len(hdr.Instrs)-1].(*ssa.If)
	if !ok || body[hdr.Succs[1]] {
		return manySends
	}
	compare, ok := branch.Cond.(*ssa.BinOp)
	if !ok || compare.Op != token.LSS && compare.Op != token.LEQ {
		return manySends
	}
	limit, ok := constantLen(compare.Y)
	if !ok || limit < 0 || limit >= manySends {
		return manySends
	}
	if compare.Op == token.LEQ {
		limit++
	}
	return int(limit)
}

// constantLen returns the value of v if it is a constant, or the length of a slice literal.
func constantLen(v ssa.Value) (int64, bool) {
	switch x := v.(type) {
	case *ssa.Const:
		if x.Value != nil && x.Value.Kind() == constant.Int {
			return constant.Int64Val(x.Value)
		}
	case *ssa.Call:
		if builtin, ok := x.Call.Value.(*ssa.Builtin); ok && builtin.Name() == "len" {
			if part, ok := origin(x.Call.Args[0]).(*ssa.Slice); ok && part.Low == nil && part.High == nil {
				if array, ok := types.Unalias(part.X.Type()).Underlying().(*types.Pointer); ok {
					if array, ok := array.Elem().Underlying().(*types.Array); ok {
						return array.Len(), true
					}
				}
			}
		}
	}
	return 0, false
}
