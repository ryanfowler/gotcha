package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// closeIfOK stops before it closes the channel if its argument is false. closeThenCheck stops after it.
const closeIfOK = `
func try(f func()) {
	defer func() { recover() }()
	f()
}

func closeIfOK(ch chan int, ok bool) {
	if !ok {
		panic("not ok")
	}
	close(ch)
}

func closeThenCheck(ch chan int, ok bool) {
	close(ch)
	if !ok {
		panic("not ok")
	}
}
`

// closingHelperCases have a helper that closes a channel, and that stops before or after this for some calls.
var closingHelperCases = []pathCase{
	{name: "closestops", code: closeIfOK + `
func demo() {
	try(func() {
		ch := make(chan int)
		closeIfOK(ch, false)
		close(ch)
	})
}
`},
	{name: "closestopssend", code: closeIfOK + `
func demo() {
	try(func() {
		ch := make(chan int, 1)
		closeIfOK(ch, false)
		ch <- 1
	})
}
`},
	{name: "closestopsdefer", code: closeIfOK + `
func demo() {
	try(func() {
		ch := make(chan int)
		defer close(ch)
		closeIfOK(ch, false)
	})
}
`},
	{name: "closestopsdeferlater", code: closeIfOK + `
func demo() {
	try(func() {
		ch := make(chan int)
		closeIfOK(ch, false)
		defer close(ch)
	})
}
`},
	{name: "closestopsdefersend", code: closeIfOK + `
func demo() {
	try(func() {
		ch := make(chan int, 1)
		defer func() { ch <- 1 }()
		closeIfOK(ch, false)
	})
}
`},
	{name: "closestopssecond", code: closeIfOK + `
func demo() {
	try(func() {
		ch := make(chan int)
		close(ch)
		closeIfOK(ch, false)
	})
}
`},
	// The helper stops after it closed the channel, so the code after the call does not run.
	{name: "closethenstops", code: closeIfOK + `
func demo() {
	try(func() {
		ch := make(chan int)
		closeThenCheck(ch, false)
		close(ch)
	})
}
`},
	{name: "closethenstopssend", code: closeIfOK + `
func demo() {
	try(func() {
		ch := make(chan int, 1)
		closeThenCheck(ch, false)
		ch <- 1
	})
}
`},
	{name: "closethenstopsdeferlater", code: closeIfOK + `
func demo() {
	try(func() {
		ch := make(chan int)
		closeThenCheck(ch, false)
		defer close(ch)
	})
}
`},
	// A deferred call runs after the panic.
	{name: "closethenstopsdefer", rule: report.RuleDoubleClose, shows: "panic", code: closeIfOK + `
func demo() {
	ch := make(chan int)
	defer close(ch)
	closeThenCheck(ch, false)
}
`},
	{name: "closethenstopssecond", rule: report.RuleDoubleClose, shows: "panic", code: closeIfOK + `
func demo() {
	ch := make(chan int)
	close(ch)
	closeThenCheck(ch, false)
}
`},
	{name: "closeruns", rule: report.RuleDoubleClose, shows: "panic", code: closeIfOK + `
func demo() {
	ch := make(chan int)
	closeIfOK(ch, true)
	close(ch)
}
`},
	{name: "closerunssend", rule: report.RuleSendAfterClose, shows: "panic", code: closeIfOK + `
func demo() {
	ch := make(chan int, 1)
	closeIfOK(ch, true)
	ch <- 1
}
`},
	{name: "closerunsdefer", rule: report.RuleDoubleClose, shows: "panic", code: closeIfOK + `
func demo() {
	ch := make(chan int)
	defer close(ch)
	closeIfOK(ch, true)
}
`},
	{name: "closerunsdeferlater", rule: report.RuleDoubleClose, shows: "panic", code: closeIfOK + `
func demo() {
	ch := make(chan int)
	closeIfOK(ch, true)
	defer close(ch)
}
`},
	{name: "closerunssecond", rule: report.RuleDoubleClose, shows: "panic", code: closeIfOK + `
func demo() {
	ch := make(chan int)
	close(ch)
	closeIfOK(ch, true)
}
`},
	{name: "closetwohelpers", rule: report.RuleDoubleClose, shows: "panic", code: closeIfOK + `
func demo() {
	ch := make(chan int)
	closeIfOK(ch, true)
	closeThenCheck(ch, false)
}
`},
	// One of the two callers gives a value for which the helper closes the channel.
	{name: "closeonecaller", rule: report.RuleDoubleClose, shows: "panic", code: closeIfOK + `
func demo() {
	try(func() { use(false) })
	use(true)
}

func use(ok bool) {
	ch := make(chan int)
	defer close(ch)
	closeIfOK(ch, ok)
}
`},
	{name: "closenocaller", code: closeIfOK + `
func demo() { try(func() { use(false) }) }

func use(ok bool) {
	ch := make(chan int)
	defer close(ch)
	closeIfOK(ch, ok)
}
`},
	// The program can run without the variable.
	{name: "closeenvironment", rule: report.RuleDoubleClose, shows: "panic", code: closeIfOK + `
func demo() {
	ch := make(chan int)
	defer close(ch)
	closeIfOK(ch, os.Getenv("NO_SUCH_VARIABLE") == "")
}
`},
	// The helper returns for each result of a condition that gotcha does not know.
	{name: "closereturns", rule: report.RuleDoubleClose, shows: "panic", code: `
func demo() {
	ch := make(chan int)
	stop(ch)
	close(ch)
}

func stop(ch chan int) {
	close(ch)
	if os.Getenv("NO_SUCH_VARIABLE") == "" {
		return
	}
	if _, err := os.Stat("."); err != nil {
		println("no directory")
		return
	}
	println("stopped")
}
`},
	// The condition around the call gives a finding with an assumption.
	{name: "closeguard", unproven: true, rule: report.RuleDoubleClose, shows: "panic", code: closeIfOK + `
func demo() {
	use(false)
	use(true)
}

func use(ok bool) {
	ch := make(chan int)
	defer close(ch)
	if ok {
		closeIfOK(ch, ok)
	}
}
`},
	{name: "closeothers", rule: report.RuleDoubleClose, code: closeIfOK + `
func demo() {
	use(true)
	try(func() { use(false) })
}

func use(ok bool) {
	if ok {
		return
	}
	ch := make(chan int)
	defer close(ch)
	closeIfOK(ch, ok)
}
`},
	{name: "closealways", rule: report.RuleDoubleClose, shows: "panic", code: `
func demo() {
	ch := make(chan int)
	defer close(ch)
	stop(ch)
}

func stop(ch chan int) { close(ch) }
`},
}

// TestClosingHelpers checks that a second close or a send after a helper has a proof only if this call of the helper closes the channel.
func TestClosingHelpers(t *testing.T) {
	t.Parallel()
	checkPaths(t, closingHelperCases)
}
