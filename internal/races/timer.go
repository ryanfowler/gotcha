package races

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"time"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the functions that a timer or the end of a context
// starts.

// timer is a call that makes a function run later in a goroutine of its
// own.
type timer struct {
	fn ssa.Value
	// ctx is the context whose end starts the goroutine. It is nil if the
	// time starts the goroutine, after delay.
	ctx, delay ssa.Value
	call       *ssa.Call // the call that makes the timer
}

// afterFunc returns the timer that a call makes, and nil for any other
// call. The call is one of time.AfterFunc, context.AfterFunc, or a method
// AfterFunc of a clock. Programs use a clock to control the time in their
// tests. The method has the parameters of time.AfterFunc, and it has no
// body in the package: the checker reads a body if there is one.
func (c *checker) afterFunc(call *ssa.Call) *timer {
	m := engine.CalleeOf(&call.Call)
	if m == nil || m.Name() != "AfterFunc" || m.Pkg() == nil {
		return nil
	}
	args := call.Call.Args
	if m.Signature().Recv() != nil {
		if !isClockAfterFunc(m.Signature()) {
			return nil
		}
		if !call.Call.IsInvoke() {
			if c.callee(call) != nil {
				return nil
			}
			args = args[1:]
		}
		return &timer{call: call, fn: args[1], delay: args[0]}
	}
	switch m.Pkg().Path() {
	case "time":
		return &timer{call: call, fn: args[1], delay: args[0]}
	case "context":
		return &timer{call: call, fn: args[1], ctx: args[0]}
	}
	return nil
}

// isClockAfterFunc reports whether sig has the parameters of
// time.AfterFunc.
func isClockAfterFunc(sig *types.Signature) bool {
	if sig.Variadic() || sig.Params().Len() != 2 {
		return false
	}
	fn, ok := sig.Params().At(1).Type().Underlying().(*types.Signature)
	return ok && fn.Params().Len() == 0 && fn.Results().Len() == 0 &&
		engine.TypeIs(sig.Params().At(0).Type(), "time.Duration")
}

// openTimers returns the assumption that an access does not wait for a timer that starts only after the access of the other side, or "". A
// call can start the function of a timer, or the send to its channel:
//
//	context.AfterFunc(ctx, func() { close(done) })
//	go func() {
//		n = 1
//		cancel()
//	}()
//	<-done
//	use(n)
//
// way and other have the steps to the accesses, and fn is the examined function. This is never a reason for silence, because the call can
// start another timer.
func (c *checker) openTimers(fn *ssa.Function, way, other []ssa.Instruction) string {
	// after reports whether instr can run after the access of the other side, as far as its own function shows this.
	after := func(instr ssa.Instruction) bool {
		_, atEnd := instr.(*ssa.Defer)
		beside := func(step ssa.Instruction) bool { return step.Parent() == instr.Parent() }
		return atEnd || !slices.ContainsFunc(other, beside) || slices.ContainsFunc(other, func(step ssa.Instruction) bool {
			return beside(step) && engine.MayPrecede(step, instr, nil)
		})
	}
	if len(other) == 0 || !slices.ContainsFunc(way, func(step ssa.Instruction) bool {
		return engine.AnyInstr(step.Parent(), func(instr ssa.Instruction) bool {
			receive, ok := instr.(*ssa.UnOp)
			_, isSelect := instr.(*ssa.Select)
			waits := ok && receive.Op == token.ARROW || isSelect || c.orders.of(instr).acquire&(bySignal|byCancel) != 0
			return waits && engine.Dominates(instr, step) && after(instr)
		})
	}) {
		return ""
	}
	onEnd := false // the end of a context starts a function
	var cancel, reset ssa.Instruction
	for f := range c.runs(spawn{body: fn}) {
		// The side that waits does not end its own wait.
		waiter := f == way[len(way)-1].Parent() && f != other[len(other)-1].Parent()
		engine.AnyInstr(f, func(instr ssa.Instruction) bool {
			call, ok := instr.(ssa.CallInstruction)
			if !ok {
				return false
			}
			common := call.Common()
			onEnd = onEnd || engine.FuncIs(engine.CalleeOf(common), "context.AfterFunc")
			switch {
			case waiter || !after(instr):
			case isTimerReset(common):
				reset = firstCall(reset, instr)
			case common.StaticCallee() == nil && !common.IsInvoke() && c.signalOf(instr).release&byCancel != 0:
				cancel = firstCall(cancel, instr)
			}
			return false
		})
	}
	if onEnd && cancel != nil {
		reset = cancel
	}
	if reset == nil {
		return ""
	}
	return fmt.Sprintf("The other access can run without the call at %s, which possibly ends a wait.", c.at(reset.Pos()))
}

// firstCall returns the instruction that comes first in the file. a can be nil.
func firstCall(a, b ssa.Instruction) ssa.Instruction {
	if a == nil || b.Pos() < a.Pos() {
		return b
	}
	return a
}

// isTimerReset reports whether call calls Reset of a time.Timer, also through a method value.
func isTimerReset(call *ssa.CallCommon) bool {
	m := engine.CalleeOf(call)
	if bound, ok := engine.Origin(call.Value).(*ssa.MakeClosure); ok && len(bound.Bindings) == 1 {
		m, _ = bound.Fn.(*ssa.Function).Object().(*types.Func)
	}
	return engine.FuncIs(m, "(*time.Timer).Reset")
}

// isParked reports whether the timer does not fire after the call that makes
// it. Such code starts the timer later, with Reset. The duration is a constant
// of a year or more, or the code stops the timer directly:
//
//	d.timer = time.AfterFunc(d.limit, d.clean)
//	d.timer.Stop()
func (t *timer) isParked() bool {
	if name, of := nextMethod(t.call); t.ctx == nil && name == "Stop" && holds(of, t.call) {
		return true
	}
	d, ok := t.delay.(*ssa.Const)
	return ok && d.Value != nil && d.Int64() >= int64(365*24*time.Hour)
}

// longDelay is a time in which a function certainly stores the timer that it made. The
// functions of the runtime can stop a goroutine for a short time only.
const longDelay = 10 * time.Second

// isLong reports whether the timer fires after longDelay or more.
func (t *timer) isLong() bool {
	d, ok := t.delay.(*ssa.Const)
	return ok && t.ctx == nil && d.Value != nil && d.Int64() >= int64(longDelay)
}

// storedTimer returns the timer of the goroutine g if access y stores the
// result of the call that starts g, as in
//
//	c.stop = context.AfterFunc(ctx, c.close)
//
// Otherwise it returns nil. The store comes after the start, because only
// the call gives the value.
func (c *checker) storedTimer(g spawn, y access) *timer {
	call, ok := g.at.(*ssa.Call)
	if !ok || !y.write {
		return nil
	}
	store, ok := y.at.(*ssa.Store)
	if !ok {
		return nil
	}
	if unwrapMakeInterface(store.Val) != call {
		return nil
	}
	return c.afterFunc(call)
}

// startsAgain reports whether the code after the store y stops the timer
// or sets its time again, as in
//
//	d.timer = time.AfterFunc(time.Hour, d.clean)
//	d.timer.Reset(d.limit)
//
// This is the usual way to store a timer before it can fire. The first
// duration must be a constant: then it is there only to be replaced.
func (t *timer) startsAgain(y access) bool {
	if _, ok := t.delay.(*ssa.Const); !ok {
		return false
	}
	m, _ := nextMethod(y.at)
	return m == "Reset" || m == "Stop"
}

// nextMethod returns the name and the receiver of the method that the next call after
// instr in its block runs. The name is "" if there is no such call, or if it runs a
// function.
func nextMethod(instr ssa.Instruction) (string, ssa.Value) {
	instrs := instr.Block().Instrs
	for _, next := range instrs[slices.Index(instrs, instr)+1:] {
		call, ok := next.(*ssa.Call)
		if !ok {
			continue
		}
		m := engine.CalleeOf(&call.Call)
		switch {
		case m == nil || m.Signature().Recv() == nil:
			return "", nil
		case call.Call.IsInvoke():
			return m.Name(), call.Call.Value
		}
		return m.Name(), call.Call.Args[0]
	}
	return "", nil
}

// holds reports whether v is the result of call, or a load of the variable to which the
// code stored the result before in the same block.
func holds(v ssa.Value, call *ssa.Call) bool {
	if v == call {
		return true
	}
	load, ok := v.(*ssa.UnOp)
	if !ok || !isLoad(load) || load.Block() != call.Block() {
		return false
	}
	instrs := load.Block().Instrs
	for _, instr := range slices.Backward(instrs[:slices.Index(instrs, ssa.Instruction(load))]) {
		if store, ok := instr.(*ssa.Store); ok && engine.SameAddress(store.Addr, load.X) {
			return store.Val == call
		}
	}
	return false
}

// canBeDone reports whether a context can be done before the function that
// uses it returns. The answer is no for a context that the function
// itself makes: the function decides when it ends.
func canBeDone(ctx ssa.Value) bool {
	for {
		if x, ok := ctx.(*ssa.Extract); ok {
			ctx = x.Tuple
		}
		call, ok := ctx.(*ssa.Call)
		if !ok {
			return true
		}
		callee := call.Call.StaticCallee()
		if callee == nil || callee.Pkg == nil || callee.Pkg.Pkg.Path() != "context" {
			return true
		}
		if len(call.Call.Args) == 0 {
			return false // context.Background or context.TODO
		}
		ctx = call.Call.Args[0]
	}
}
