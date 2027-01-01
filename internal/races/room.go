package races

import (
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// neverWaits reports whether a send on ch never waits for a receive, because the buffer has room for each value that the code sends. A
// receive in another goroutine then does not come before the send:
//
//	done := make(chan struct{}, 1)
//	go func() { n = 1; <-done }()
//	done <- struct{}{}
//	use(n)
//
// A send on a full buffer waits for an earlier receive. Thus each send must run at most once for each channel; see sendsOnce. The sends of
// different branches all count. The answer is false if the capacity is not a constant, or if code that is not known can use the channel.
func (c *checker) neverWaits(ch ssa.Value) bool {
	made, ok := c.sentChannel(ch).(*ssa.MakeChan)
	if !ok {
		return false
	}
	room := chanBufferCap(made)
	if room == 0 {
		return false
	}
	signals, known := c.senders(made)
	if !known {
		return false
	}
	sends := int64(0)
	for _, signal := range signals {
		if isCloseCall(signal) {
			continue // a close uses no room
		}
		if sends++; sends > room || !c.sendsOnce(signal, made) {
			return false
		}
	}
	return true
}

// sendsOnce reports whether the instruction send runs at most once for each channel that made makes. The function that makes the channel
// contains the send, or it has the only statement that starts the goroutine with the send.
//
// A call can give the channel to the same function again, and the send is then on the channel of the caller. Each of these calls adds a
// send, so each channel of the instruction must come from made in the same call of the function.
func (c *checker) sendsOnce(send ssa.Instruction, made *ssa.MakeChan) bool {
	switch x := send.(type) {
	case *ssa.Send:
		if c.sentChannel(x.Chan) != made {
			return false
		}
	case *ssa.Select:
		for _, st := range x.States {
			if st.Dir == types.SendOnly && c.sentChannel(st.Chan) != made {
				return false
			}
		}
	default:
		return false
	}
	if send.Parent() == made.Parent() {
		return !engine.Reaches(send, send, func(instr ssa.Instruction) bool { return instr == made }, nil)
	}
	start := c.soleStart(send.Parent())
	// A goroutine of an earlier iteration can read a variable after it gets the channel of a later one. Thus there must be no loop.
	return start != nil && start.Parent() == made.Parent() && !remade(start) && !remade(send)
}

// sentChannel is channelObject, and it also follows a parameter of a goroutine to the statement that starts it.
func (c *checker) sentChannel(ch ssa.Value) ssa.Value {
	param, ok := engine.Origin(ch).(*ssa.Parameter)
	if !ok {
		return channelObject(ch)
	}
	if start := c.soleStart(param.Parent()); start != nil {
		for i, p := range param.Parent().Params {
			if p == param && i < len(start.Call.Args) {
				return channelObject(start.Call.Args[i])
			}
		}
	}
	return nil
}

// soleStart returns the go statement that runs fn, or nil if other code can also run it.
func (c *checker) soleStart(fn *ssa.Function) *ssa.Go {
	calls, known := c.prog.CallsOf(fn)
	if !known || len(calls) != 1 {
		return nil
	}
	start, _ := calls[0].(*ssa.Go)
	return start
}
