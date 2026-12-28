package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// goexitCases have a goroutine that possibly ends before it waits, but not with a return statement. Its caller has the same condition.
var goexitCases = []pathCase{
	{name: "goexitsend", rule: report.RuleGoroutineLeak, code: `
func demo() { run(false); run(true) }

func run(ok bool) int {
	out := make(chan int)
	go func() {
		if !ok {
			runtime.Goexit()
		}
		out <- 1
	}()
	if !ok {
		return 0
	}
	return <-out
}
`},
	{name: "goexitreceive", rule: report.RuleGoroutineLeak, code: `
func demo() { run(false); run(true) }

func run(ok bool) {
	in := make(chan int)
	go func() {
		if !ok {
			runtime.Goexit()
		}
		<-in
	}()
	if !ok {
		return
	}
	in <- 1
}
`},
	{name: "goexitpanic", rule: report.RuleGoroutineLeak, code: `
func demo() { run(false); run(true) }

func run(ok bool) int {
	out := make(chan int)
	go func() {
		defer func() { recover() }()
		if !ok {
			panic("not ok")
		}
		out <- 1
	}()
	if !ok {
		return 0
	}
	return <-out
}
`},
	{name: "goexithelper", rule: report.RuleGoroutineLeak, code: `
func demo() { run(false); run(true) }

func must(ok bool) {
	if !ok {
		panic("not ok")
	}
}

func run(ok bool) int {
	out := make(chan int)
	go func() {
		defer func() { recover() }()
		must(ok)
		out <- 1
	}()
	if !ok {
		return 0
	}
	return <-out
}
`},
	// Nothing ends the goroutine before the send.
	{name: "goexitnone", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { run(false) }

func run(ok bool) int {
	out := make(chan int)
	go func() {
		defer func() { recover() }()
		out <- 1
	}()
	if !ok {
		return 0
	}
	return <-out
}
`},
	// The deferred function sends, also after the panic.
	{name: "goexitdeferred", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { run(false) }

func run(ok bool) int {
	out := make(chan int)
	go func() {
		defer func() { recover(); out <- 1 }()
		if !ok {
			panic("not ok")
		}
	}()
	if !ok {
		return 0
	}
	return <-out
}
`},
}

func TestGoexitPaths(t *testing.T) {
	t.Parallel()
	checkPaths(t, goexitCases)
}
