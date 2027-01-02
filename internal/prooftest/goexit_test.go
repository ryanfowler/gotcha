package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// goexitCases have a goroutine that possibly ends before it waits, but not with a return statement. Its caller has the same condition. There is
// no finding if the goroutine examines the condition itself.
var goexitCases = []pathCase{
	{name: "goexitsend", code: `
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
	{name: "goexitreceive", code: `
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
	{name: "goexitpanic", code: `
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
	noFinding(pathCase{name: "goexithelper", rule: report.RuleGoroutineLeak, code: `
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
`}),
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
	// The first of two goroutines ends before its send, so the other one has room.
	{name: "goexittwo", rule: report.RuleGoroutineLeak, code: `
func demo() { run(false); run(true) }

func run(ok bool) int {
	out := make(chan int, 1)
	go func() {
		defer func() { recover() }()
		if !ok {
			panic("not ok")
		}
		out <- 1
	}()
	go func() { out <- 2 }()
	if !ok {
		return 0
	}
	<-out
	return <-out
}
`},
	{name: "goexittwonone", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { run(false) }

func run(ok bool) int {
	out := make(chan int, 1)
	go func() { out <- 1 }()
	go func() { out <- 2 }()
	if !ok {
		return 0
	}
	<-out
	return <-out
}
`},
	// Only a close ends the loop of a worker, and a value does not.
	{name: "workerloop", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { run(false) }

func run(ok bool) int {
	jobs, done := make(chan int), make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case j, ok := <-jobs:
				if !ok {
					return
				}
				println(j)
			}
		}
	}()
	jobs <- 0
	if !ok {
		return 0
	}
	close(done)
	return 1
}
`},
	{name: "workerloopclosed", code: `
func demo() { run(false); run(true) }

func run(ok bool) int {
	jobs, done := make(chan int), make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case j, ok := <-jobs:
				if !ok {
					return
				}
				println(j)
			}
		}
	}()
	jobs <- 0
	if !ok {
		close(jobs)
		return 0
	}
	close(done)
	return 1
}
`},
	{name: "workerloopdone", code: `
func demo() { run(false); run(true) }

func run(ok bool) int {
	jobs, done := make(chan int), make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case j, ok := <-jobs:
				if !ok {
					return
				}
				println(j)
			}
		}
	}()
	jobs <- 0
	if !ok {
		done <- struct{}{}
		return 0
	}
	close(done)
	return 1
}
`},
	{name: "workerloopvalue", code: `
func demo() { run(false); run(true) }

func run(ok bool) int {
	jobs, done := make(chan int), make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case j, ok := <-jobs:
				if !ok || j == 0 {
					return
				}
				println(j)
			}
		}
	}()
	jobs <- 0
	if !ok {
		return 0
	}
	close(done)
	return 1
}
`},
	// The value causes a panic, and this ends the goroutine.
	{name: "workerlooprecover", rule: report.RuleGoroutineLeak, code: `
func demo() { run(false); run(true) }

func run(ok bool) int {
	jobs, done := make(chan int), make(chan struct{})
	go func() {
		defer func() { recover() }()
		for {
			select {
			case <-done:
				return
			case j, ok := <-jobs:
				if !ok {
					return
				}
				println(1 / j)
			}
		}
	}()
	jobs <- 0
	if !ok {
		return 0
	}
	close(done)
	return 1
}
`},
}

func TestGoexitPaths(t *testing.T) {
	t.Parallel()
	checkPaths(t, goexitCases)
}
