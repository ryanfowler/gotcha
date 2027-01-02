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
	noFinding(pathCase{name: "varexit", rule: report.RuleSelfDeadlock, code: `
var Exit = os.Exit

func demo() { work(len(os.Getenv("GOTCHA_NO_VALUE"))) }

func note() { Exit(1) }
` + lockAfterNote}),
	{name: "varexitlater", rule: report.RuleSelfDeadlock, code: `
var stop = func(int) {}

func init() { stop = os.Exit }

func demo() { work(len(os.Getenv("GOTCHA_NO_VALUE"))) }

func note() { stop(1) }
` + lockAfterNote},
	// A call of nil panics.
	{name: "varnil", rule: report.RuleSelfDeadlock, code: `
var now = time.Now

func init() { now = nil }

func demo() { work(len(os.Getenv("GOTCHA_NO_VALUE"))) }

func note() { now() }
` + lockAfterNote},
	// A different package makes the function.
	{name: "varmade", rule: report.RuleSelfDeadlock, code: `
var stop = sync.OnceFunc(func() { os.Exit(1) })

func demo() { work(len(os.Getenv("GOTCHA_NO_VALUE"))) }

func note() { stop() }
` + lockAfterNote},
	// The zero value is no reason for a doubt: the code sets the variable before each call.
	{name: "varlater", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
var now func() time.Time

func init() { now = time.Now }

func demo() { work(6) }

func note() { now() }
` + lockAfterNote},
	// The variable has an object, and no function. That a call makes the object is no reason for a doubt.
	{name: "varobject", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
type logger interface{ Info(text string) }

type printer struct{ prefix string }

func (p *printer) Info(text string) { fmt.Println(p.prefix, text) }

func newLogger(prefix string) logger { return &printer{prefix} }

var output = newLogger("demo")

func demo() { work(6) }

func note() { output.Info("a") }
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
