package leaks

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A context that ended stays ended, and its channel is ready each time. A loop that sees the
// end, and does not stop, then runs without a pause:
//
//	for {
//		select {
//		case <-ctx.Done():
//			break // stops only the select statement
//		case job := <-jobs:
//			run(job)
//		}
//	}

// The same is true for a channel with a name such as stopCh or quit, and for a closed channel, if
// the loop sees that it is closed:
//
//	case job, ok := <-jobs:
//		if !ok {
//			continue
//		}

// checkSpins reports the loops that continue after the end of a context, or after the close
// of a channel.
func (c *checker) checkSpins() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) || len(b.Instrs) == 0 {
				continue
			}
			for _, succ := range b.Succs {
				if e, ok := endSeen(b, succ); ok && !c.staysOpen(e.source) && !(e.closed && (expectsSend(e.source, b, succ) || c.ownsOpenChannel(e.source))) && !(e.signal && isEvent(e)) {
					c.checkSpin(fn, succ, e)
				}
			}
		}
	}
}

// seenEnd is a point where a loop sees that a channel will always be ready.
type seenEnd struct {
	receive ssa.Instruction // the select statement, or the receive operation
	source  ssa.Value       // the context, or the channel
	pos     token.Pos
	what    string
	closed  bool   // the loop examines if the channel is closed
	name    string // the name of the channel, if signal is true
	// signal is true if the name of the channel shows its purpose, but the loop does not
	// examine if the channel is closed.
	signal bool
}

// isStopSignal reports whether name is that of a channel that tells a goroutine to stop, such as stop, done_ch or
// workerQuitCh.
func isStopSignal(name string) bool {
	for _, word := range []string{"stop", "quit", "exit", "shutdown", "terminate", "term", "kill", "done", "close", "closed", "closing"} {
		if kind, ok := cutPrefixFold(name, word); ok && (kind == "" || kind == "C" || channelKind.matches(strings.TrimPrefix(kind, "_"))) {
			return true
		}
	}
	for _, kind := range []string{"Ch", "C", "Chan", "Channel"} {
		start, ok := strings.CutSuffix(name, kind)
		if !ok {
			continue
		}
		for _, word := range []string{"Stop", "Quit", "Exit", "Shutdown", "Done", "Close"} {
			if before, ok := strings.CutSuffix(start, word); ok && before != "" && isLower(before[len(before)-1]) {
				return true
			}
		}
	}
	return false
}

// channelKind matches the words that can end the name of a channel.
var channelKind = nameWords{is: words("ch chan channel signal sig")}

// channelName returns the name of the variable or the field that has the channel, or "".
func channelName(ch ssa.Value) string {
	if load, ok := ch.(*ssa.UnOp); ok && load.Op == token.MUL {
		switch variable := load.X.(type) {
		case *ssa.Alloc:
			return variable.Comment
		case *ssa.FreeVar:
			return variable.Name()
		}
	}
	return nameOf(ch)
}

// ignoresSignal reports whether the code between the select statement and the next block of all
// cases only writes to a log. Other code can count the signals, or can change the state.
func ignoresSignal(arm *ssa.BasicBlock, sel *ssa.Select) bool {
	for b := arm; len(b.Preds) == 1 && b != sel.Block(); b = b.Succs[0] {
		if len(b.Succs) != 1 {
			return false
		}
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store, *ssa.Send, *ssa.Go, *ssa.Defer, *ssa.MapUpdate, *ssa.Select:
				if store, ok := x.(*ssa.Store); !ok || !isArgument(store) {
					return false
				}
			case *ssa.Call:
				if !isLogCall(x) || pausesOrStops(x) {
					return false
				}
			}
		}
	}
	return true
}

// isArgument reports whether store fills the array of a variadic argument.
func isArgument(store *ssa.Store) bool {
	element, ok := store.Addr.(*ssa.IndexAddr)
	if !ok {
		return false
	}
	_, ok = element.X.(*ssa.Alloc)
	return ok
}

// endSeen returns the end that the function sees when it goes from one block to the next.
func endSeen(from, to *ssa.BasicBlock) (seenEnd, bool) {
	if sel, st := engine.Selected(from, to); st != nil && st.Dir == types.RecvOnly {
		if ctx := contextOfDone(st.Chan); ctx != nil {
			return seenEnd{receive: sel, source: ctx, pos: st.Pos, what: "the end of the context"}, true
		}
		name := channelName(st.Chan)
		return seenEnd{receive: sel, source: contextValue(st.Chan), pos: st.Pos, what: "the signal of " + name, name: name, signal: true}, isStopSignal(name) && ignoresSignal(to, sel)
	}
	f, ok := factAfter(from, to)
	if !ok || f.y != nil || f.holds {
		return seenEnd{}, false
	}
	received, ok := f.x.(*ssa.Extract)
	if !ok || received.Index != 1 {
		return seenEnd{}, false
	}
	end := seenEnd{what: "the close of the channel", closed: true}
	switch x := received.Tuple.(type) {
	case *ssa.UnOp:
		if x.Op != token.ARROW {
			return seenEnd{}, false
		}
		end.receive, end.source, end.pos = x, contextValue(x.X), x.Pos()
		return end, true
	case *ssa.Select:
		for b := from; b.Idom() != nil; b = b.Idom() {
			if sel, st := engine.Selected(b.Idom(), b); st != nil && sel == x {
				end.receive, end.source, end.pos = x, contextValue(st.Chan), st.Pos
				return end, true
			}
		}
	}
	return seenEnd{}, false
}

// expectsSend reports whether the loop does something only for a value from ch, and the value has no content. The
// other goroutine then sends its signal, and does not close the channel:
//
//	case _, ok := <-abort:
//		if ok {
//			aborted = true
//		}
//
// from is the block that examines ok, and closed is the block that runs if the channel is closed. If the code has a
// branch only for a value, that branch is the body of the if statement.
func expectsSend(ch ssa.Value, from, closed *ssa.BasicBlock) bool {
	channel, ok := ch.Type().Underlying().(*types.Chan)
	if !ok || len(from.Succs) != 2 || from.Succs[1] != closed || from.Succs[0].Comment != "if.then" || closed.Comment == "if.else" {
		return false
	}
	content, ok := channel.Elem().Underlying().(*types.Struct)
	return ok && content.NumFields() == 0
}

// ownsOpenChannel reports whether this package makes the channel ch, and closes no channel with
// the same type of elements. A loop then examines if ch is closed only as a precaution.
func (c *checker) ownsOpenChannel(ch ssa.Value) bool {
	load, isLoad := ch.(*ssa.UnOp)
	made := false
	for _, fn := range c.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.MakeChan:
					made = made || sameElements(x, ch) && (x == ch || slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
						store, ok := ref.(*ssa.Store)
						return ok && store.Val == x && isLoad && sameStorage(store.Addr, load.X)
					}))
				case ssa.CallInstruction:
					if builtin, ok := x.Common().Value.(*ssa.Builtin); ok && builtin.Name() == "close" && sameElements(x.Common().Args[0], ch) {
						return false
					}
				}
			}
		}
	}
	return made
}

// workDone matches the names of isStopSignal that can also mean the end of some work.
var workDone = nameWords{ends: func() (ends []string) {
	for _, kind := range []string{"", "ch", "c", "chan", "channel", "signal", "sig"} {
		for _, word := range []string{"done", "close", "closed"} {
			ends = append(ends, word+kind, word+"_"+kind)
		}
	}
	return ends
}()}

// isEvent reports whether the function with the loop makes the channel of end, and a function
// literal in it sends to the channel, but does not close it. The loop then waits for the end of some
// work, and can correctly continue:
//
//	done := make(chan int)
//	go func() { work(); done <- 1 }()
//	for {
//		select {
//		case <-done:
//			log.Print("the work is complete")
func isEvent(end seenEnd) bool {
	made, ok := end.source.(*ssa.MakeChan)
	if !ok || !workDone.matches(end.name) || made.Parent() != end.receive.Parent() {
		return false
	}
	sends, closes := false, false
	var visit func(fn *ssa.Function)
	visit = func(fn *ssa.Function) {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Send:
					sends = sends || channelName(x.Chan) == end.name
				case ssa.CallInstruction:
					builtin, ok := x.Common().Value.(*ssa.Builtin)
					closes = closes || ok && builtin.Name() == "close" && channelName(x.Common().Args[0]) == end.name
				}
			}
		}
		for _, inner := range fn.AnonFuncs {
			visit(inner)
		}
	}
	visit(made.Parent())
	return sends && !closes
}

// sameElements reports whether a and b are channels with the same type of elements.
func sameElements(a, b ssa.Value) bool {
	x, ok := a.Type().Underlying().(*types.Chan)
	y, ok2 := b.Type().Underlying().(*types.Chan)
	return ok && ok2 && types.Identical(x.Elem(), y.Elem())
}

// contextOfDone returns the context whose method Done gives ch, or nil.
func contextOfDone(ch ssa.Value) ssa.Value {
	call, ok := contextValue(ch).(*ssa.Call)
	if !ok || !call.Call.IsInvoke() || call.Call.Method.Name() != "Done" || !engine.TypeIs(call.Call.Value.Type(), "context.Context") {
		return nil
	}
	return contextValue(call.Call.Value)
}

// checkSpin examines the paths from the block arm, which runs when the loop sees the end. It
// reports the loop if each path leads to the same receive again, and none of them waits.
func (c *checker) checkSpin(fn *ssa.Function, arm *ssa.BasicBlock, end seenEnd) {
	loop := end.receive.Block()
	closing := closesAlways(arm, end.receive)
	ends := func(instr ssa.Instruction) bool { return instr != closing && endsSpin(instr) }
	seen := map[*ssa.BasicBlock]bool{arm: true}
	again := false
	for queue := []*ssa.BasicBlock{arm}; len(queue) > 0; queue = queue[1:] {
		b := queue[0]
		if b == loop {
			again = true
			continue
		}
		if len(b.Succs) == 0 || slices.ContainsFunc(b.Instrs, ends) {
			return
		}
		for _, succ := range b.Succs {
			if !seen[succ] {
				seen[succ] = true
				queue = append(queue, succ)
			}
		}
	}
	before := loop.Instrs[:slices.Index(loop.Instrs, end.receive)]
	if !again || slices.ContainsFunc(before, endsSpin) || !sameInLoop(end.source, end.receive) || replacedBetween(end.source, arm.Instrs[0], end.receive) {
		return
	}
	if closing != nil {
		c.emit(fn, report.RuleSpinAfterDone, closing.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
			"the loop closes a channel, and then does not stop",
			"the loop closes a channel after "+end.what+", and then continues; it can come here again, and the second close panics; return, or stop the loop with a label",
			[]report.Evidence{
				{Pos: end.pos, Label: "the loop sees " + end.what + " here, and all paths lead back to this receive"},
				{Pos: closing.Pos(), Label: "the loop closes the channel here", Kind: report.StepConflict},
			})
		return
	}
	if sel, ok := end.receive.(*ssa.Select); ok && slices.ContainsFunc(sel.States, func(st *ssa.SelectState) bool {
		return st.Pos != end.pos && st.Dir == types.RecvOnly &&
			(c.endTogether(end.source, contextValue(st.Chan)) || endsWith(contextValue(st.Chan), end.source))
	}) {
		return
	}
	consequence := "the channel is ready each time, so the loop runs without a pause"
	if end.signal {
		consequence = "it does not stop, and if the channel is closed, it runs without a pause"
	}
	c.emit(fn, report.RuleSpinAfterDone, end.pos, engine.Frame(fn).RelString(c.pass.Pkg),
		"the loop does not stop after "+end.what,
		"the loop sees "+end.what+", and then continues; "+consequence+"; return, or stop the loop with a label",
		[]report.Evidence{
			{Pos: end.pos, Label: "the loop sees " + end.what + " here, and all paths lead back to this receive", Kind: report.StepConflict},
		})
}

// closesAlways returns the instruction of the block arm that closes a channel each time, and
// the loop does not make a new channel. It returns nil if there is none.
func closesAlways(arm *ssa.BasicBlock, loop ssa.Instruction) ssa.Instruction {
	closed := func(instr ssa.Instruction) ssa.Value {
		call, ok := instr.(*ssa.Call)
		if !ok {
			return nil
		}
		if b, ok := call.Call.Value.(*ssa.Builtin); ok && b.Name() == "close" {
			return contextValue(call.Call.Args[0])
		}
		return nil
	}
	for _, instr := range arm.Instrs {
		if ch := closed(instr); ch != nil && sameInLoop(ch, loop) {
			return instr
		}
		call, ok := instr.(*ssa.Call)
		if !ok || call.Call.StaticCallee() == nil || len(call.Call.StaticCallee().Blocks) == 0 {
			continue
		}
		helper := call.Call.StaticCallee()
		if slices.ContainsFunc(helper.Blocks, func(b *ssa.BasicBlock) bool { return slices.ContainsFunc(b.Instrs, pausesOrStops) }) {
			continue // the function waits, and the loop can then stop
		}
		for _, inner := range helper.Blocks[0].Instrs {
			load, ok := closed(inner).(*ssa.UnOp)
			if !ok {
				continue
			}
			field, ok := load.X.(*ssa.FieldAddr)
			if !ok || setsField(loop.Parent(), field, 0) {
				continue
			}
			i := slices.IndexFunc(helper.Params, func(p *ssa.Parameter) bool { return p == contextValue(field.X) })
			if i >= 0 && sameInLoop(contextValue(call.Call.Args[i]), loop) {
				return instr
			}
		}
	}
	return nil
}

// endTogether reports whether one function closes the channels a and b. The loop then sees
// the close of b a short time after the close of a.
func (c *checker) endTogether(a, b ssa.Value) bool {
	return slices.ContainsFunc(c.prog.Funcs, func(fn *ssa.Function) bool {
		closesA, closesB := false, false
		for _, block := range fn.Blocks {
			for _, instr := range block.Instrs {
				call, ok := instr.(ssa.CallInstruction)
				if !ok {
					continue
				}
				if builtin, ok := call.Common().Value.(*ssa.Builtin); ok && builtin.Name() == "close" {
					ch := contextValue(call.Common().Args[0])
					closesA = closesA || sameChannel(ch, a)
					closesB = closesB || sameChannel(ch, b)
				}
			}
		}
		return closesA && closesB
	})
}

// endsWith reports whether the channel ch comes from a call that gets the context ctx. By
// convention, the function that sends on ch then stops at the end of ctx, and closes ch.
func endsWith(ch, ctx ssa.Value) bool {
	if result, ok := ch.(*ssa.Extract); ok {
		ch = result.Tuple
	}
	call, ok := ch.(*ssa.Call)
	if !ok || contextArg(&call.Call) == nil {
		return false
	}
	return slices.ContainsFunc(contextChain(contextArg(&call.Call)), func(parent ssa.Value) bool { return sameContext(parent, ctx) })
}

// sameChannel reports whether a and b are one value, or the same field of an object.
func sameChannel(a, b ssa.Value) bool {
	x, isLoad := a.(*ssa.UnOp)
	y, isLoad2 := b.(*ssa.UnOp)
	return isLoad && isLoad2 && sameStorage(x.X, y.X) || sameOrigin(a, b)
}

// sameStorage reports whether the addresses a and b are those of one variable, or of one field
// of a type. The objects can be different.
func sameStorage(a, b ssa.Value) bool {
	f, ok := a.(*ssa.FieldAddr)
	g, ok2 := b.(*ssa.FieldAddr)
	if !ok || !ok2 {
		return a == b
	}
	v, ok := engine.FieldVar(f)
	w, ok2 := engine.FieldVar(g)
	return ok && ok2 && v == w
}

// endsByName matches the names of functions that do not return, that wait, or that stop an
// object. When the object stops, a different case can stop the loop.
var endsByName = nameWords{starts: words("read accept scan next recv receive"), contains: words("fatal exit panic sleep wait delay backoff pause close stop shutdown kill cancel")}

// pausesOrStops reports whether instr can wait, or can stop the goroutine.
func pausesOrStops(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Select:
		return x.Blocking
	case *ssa.UnOp:
		return x.Op == token.ARROW
	case *ssa.Send:
		return true
	case *ssa.Call:
		callee := calleeOf(&x.Call)
		return callee != nil && endsByName.matches(callee.Name()) || isNoReturnCall(x)
	}
	return false
}

// endsSpin reports whether the loop can wait or stop because of instr.
func endsSpin(instr ssa.Instruction) bool { return pausesOrStops(instr) || stopsOther(instr, 0) }

// stopsOther reports whether instr can end a different context, or can close a channel. A
// different case of the select statement can then stop the loop.
func stopsOther(instr ssa.Instruction, depth int) bool {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return false
	}
	if b, ok := call.Call.Value.(*ssa.Builtin); ok {
		return b.Name() == "close"
	}
	if calleeOf(&call.Call) == nil || slices.ContainsFunc(call.Call.Args, isFunc) {
		return true // the code of the function is not known, as for cancel()
	}
	fn := call.Call.StaticCallee()
	return fn != nil && depth < maxCallDepth && slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool { return stopsOther(instr, depth+1) })
	})
}

func isFunc(v ssa.Value) bool { _, ok := v.Type().Underlying().(*types.Signature); return ok }

// encloses reports whether inner is a function literal in outer.
func encloses(outer, inner *ssa.Function) bool {
	for fn := inner.Parent(); fn != nil; fn = fn.Parent() {
		if fn == outer {
			return true
		}
	}
	return false
}

// sameInLoop reports whether each iteration of the loop that contains instr uses the same
// context or channel ctx.
func sameInLoop(ctx ssa.Value, instr ssa.Instruction) bool {
	def, ok := ctx.(ssa.Instruction)
	if !ok {
		return true
	}
	if def.Parent() != instr.Parent() {
		// A function that encloses the loop runs one time for the loop. A different function
		// can run again, and give the variable a new value.
		return encloses(def.Parent(), instr.Parent())
	}
	if !engine.Reaches(instr, def, never, nil) {
		return true
	}
	switch x := ctx.(type) {
	case *ssa.UnOp:
		field, ok := x.X.(*ssa.FieldAddr)
		return ok && !setsField(instr.Parent(), field, 0) && sameInLoop(contextValue(field.X), instr)
	case *ssa.Call:
		callee := calleeOf(&x.Call)
		if callee == nil || callee.Name() != "Context" {
			return false
		}
		if x.Call.IsInvoke() {
			return sameInLoop(contextValue(x.Call.Value), instr)
		}
		return len(x.Call.Args) == 1 && sameInLoop(contextValue(x.Call.Args[0]), instr)
	}
	return false
}
