package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// openCode is a function that does not close its file if the field of its argument is true.
const openCode = `
type config struct{ on bool }

func (c *config) enable() { c.on = true }

func (c *config) disable() { c.on = false }

func (c *config) load(fails bool) error {
	if fails {
		c.on = true
		return os.ErrInvalid
	}
	return nil
}

func open(c *config) {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if c.on {
		return
	}
	f.Close()
}
`

// callerFactCases call open. The caller stores a value in the field, and possibly changes it before the call.
var callerFactCases = []pathCase{
	{name: "callerfactstore", rule: report.RuleResourceLeak, shows: "file", code: openCode + `
func demo() { run(true) }

func run(flag bool) {
	c := &config{on: false}
	if flag {
		c.on = true
	}
	open(c)
}
`},
	{name: "callerfactcall", rule: report.RuleResourceLeak, shows: "file", code: openCode + `
func demo() { run(true) }

func run(flag bool) {
	c := &config{on: false}
	if flag {
		c.enable()
	}
	open(c)
}
`},
	{name: "callerfactobject", rule: report.RuleResourceLeak, shows: "file", code: openCode + `
func demo() { run(config{on: true}) }

func run(other config) {
	c := &config{on: false}
	*c = other
	open(c)
}
`},
	{name: "callerfactdisabled", rule: report.RuleResourceLeak, code: openCode + `
func demo() { run() }

func run() {
	c := &config{on: true}
	c.disable()
	open(c)
}
`},
	{name: "callerfactbothbranches", rule: report.RuleResourceLeak, code: openCode + `
func demo() { run(true) }

func run(flag bool) {
	c := &config{on: true}
	if flag {
		c.on = false
	} else {
		c.disable()
	}
	open(c)
}
`},
	{name: "callerfactexcluded", rule: report.RuleResourceLeak, code: openCode + `
func demo() { run(true); run(false) }

func run(flag bool) {
	c := &config{on: false}
	if flag {
		c.on = true
	}
	if !flag {
		open(c)
	}
}
`},
	{name: "callerfactexamined", rule: report.RuleResourceLeak, code: openCode + `
func demo() { run(true); run(false) }

func run(flag bool) {
	c := &config{on: false}
	if flag {
		c.on = true
	}
	if !c.on {
		open(c)
	}
}
`},
	{name: "callerfactfailed", rule: report.RuleResourceLeak, code: openCode + `
func demo() { run(true); run(false) }

func run(flag bool) {
	c := &config{on: false}
	if err := c.load(flag); err != nil {
		return
	}
	open(c)
}
`},
	{name: "callerfactotherobject", rule: report.RuleResourceLeak, code: openCode + `
func demo() { run(true) }

func run(flag bool) {
	c, other := &config{on: false}, &config{}
	other.on = flag
	fmt.Println(other.on)
	open(c)
}
`},
}

// TestCallerFacts is TestPathsOccur for callerFactCases.
func TestCallerFacts(t *testing.T) {
	t.Parallel()
	checkPaths(t, callerFactCases)
}
