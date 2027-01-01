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
}

// TestSendWithRoom compares the findings for a send on a buffered channel with runs of the code.
func TestSendWithRoom(t *testing.T) {
	t.Parallel()
	checkPaths(t, roomCases)
}
