package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// roomCases have a goroutine that receives after its write. A send of the function that reads waits for the receive only if the buffer is
// full.
var roomCases = []pathCase{
	{name: "sendwithroom", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() {
	for range 100 {
		reverse()
	}
}

func reverse() int {
	var x int
	done := make(chan struct{}, 1)
	go func() {
		x = 1
		<-done
	}()
	done <- struct{}{}
	return x
}
`},
	{name: "sendwithoutbuffer", code: `
func demo() {
	for range 100 {
		reverse()
	}
}

func reverse() int {
	var x int
	done := make(chan struct{})
	go func() {
		x = 1
		<-done
	}()
	done <- struct{}{}
	return x
}
`},
	{name: "sendonfullbuffer", code: `
func demo() {
	for range 100 {
		reverse()
	}
}

func reverse() int {
	var x int
	sem := make(chan struct{}, 1)
	sem <- struct{}{}
	go func() {
		x = 1
		<-sem
	}()
	sem <- struct{}{}
	return x
}
`},
	// A call sends on the channel of its caller, so one statement fills the buffer.
	{name: "recursionfillsbuffer", code: `
func demo() {
	for range 100 {
		fmt.Fprint(io.Discard, reverse(nil, 0))
	}
}

func reverse(fill chan struct{}, depth int) int {
	if depth == 0 {
		var x int
		done := make(chan struct{}, 2)
		reverse(done, 1)
		reverse(done, 2)
		go func() {
			x = 1
			<-done
		}()
		done <- struct{}{}
		return x
	}
	fill <- struct{}{}
	return 0
}
`},
	{name: "sendandclose", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() {
	for range 100 {
		fmt.Fprint(io.Discard, reverse())
	}
}

func reverse() int {
	var x int
	done := make(chan struct{}, 1)
	go func() {
		x = 1
		<-done
	}()
	done <- struct{}{}
	close(done)
	return x
}
`},
	{name: "goroutinesendswithroom", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() {
	for range 100 {
		forward()
	}
}

func forward() {
	var x int
	done := make(chan struct{}, 1)
	go func() {
		done <- struct{}{}
		fmt.Fprint(io.Discard, x)
	}()
	x = 1
	<-done
}
`},
	{name: "goroutinesendswithoutbuffer", code: `
func demo() {
	for range 100 {
		forward()
	}
}

func forward() {
	var x int
	done := make(chan struct{})
	go func() {
		done <- struct{}{}
		fmt.Fprint(io.Discard, x)
	}()
	x = 1
	<-done
}
`},
}

// TestSendWithRoom compares the findings for a send on a buffered channel with runs of the code.
func TestSendWithRoom(t *testing.T) {
	t.Parallel()
	checkPaths(t, roomCases)
}
