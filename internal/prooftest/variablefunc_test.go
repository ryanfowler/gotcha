package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// variableFuncCases call a function of a different package through a package variable, and then lock a mutex again.
var variableFuncCases = []pathCase{
	{name: "varclock", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
var now = time.Now

func demo() { work(6) }

func note() { now() }
` + lockAfterNote},
	{name: "varmethod", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
var start = time.Now()

var now = start.Unix

func demo() { work(6) }

func note() { now() }
` + lockAfterNote},
	// The call of the variable ends the program, so no run gets to the second lock.
	{name: "varexit", rule: report.RuleSelfDeadlock, code: `
var Exit = os.Exit

func demo() { work(len(os.Getenv("GOTCHA_NO_VALUE"))) }

func note() { Exit(1) }
` + lockAfterNote},
	{name: "varexitlater", rule: report.RuleSelfDeadlock, code: `
var stop = func(int) {}

func init() { stop = os.Exit }

func demo() { work(len(os.Getenv("GOTCHA_NO_VALUE"))) }

func note() { stop(1) }
` + lockAfterNote},
}

const lockAfterNote = `
var mu sync.Mutex

func work(n int) {
	mu.Lock()
	if n > 5 {
		note()
		mu.Lock()
	}
	mu.Unlock()
}
`

func TestVariableFuncs(t *testing.T) {
	t.Parallel()
	checkPaths(t, variableFuncCases)
}
