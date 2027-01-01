package races

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// alwaysHasRoom reports whether the buffer of a channel has room for each value that the code sends. A send then never waits for a
// receive, and a receive in another goroutine does not come before it:
//
//	done := make(chan struct{}, 1)
//	go func() { n = 1; <-done }()
//	done <- struct{}{}
//	use(n)
//
// A send on a full buffer waits for an earlier receive. Thus the function that makes the channel must contain all the sends, and each
// send must run at most once for each channel. The sends of different branches all count. The answer is false if the capacity is not a
// constant, or if code that is not known can use the channel.
func (c *checker) alwaysHasRoom(object ssa.Value) bool {
	made, ok := object.(*ssa.MakeChan)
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
	sends := slices.DeleteFunc(signals, isCloseCall) // a close uses no room
	newChannel := func(instr ssa.Instruction) bool { return instr == ssa.Instruction(made) }
	return int64(len(sends)) <= room && !slices.ContainsFunc(sends, func(send ssa.Instruction) bool {
		return send.Parent() != made.Parent() || engine.Reaches(send, send, newChannel, nil)
	})
}
