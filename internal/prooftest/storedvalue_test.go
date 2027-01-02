package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// storedValue returns a case in which run stores a constant in a field, and then calls open with the object. open forgets its file if the field is
// true. Some other object can have this value. A change of the field between the store and the call gives no proof, also if the defect occurs.
func storedValue(name, shows, run string) pathCase {
	return pathCase{name: name, rule: report.RuleResourceLeak, shows: shows, code: `
type config struct{ on bool }

func (c *config) enable() { c.on = true }
func (c *config) disable() { c.on = false }
func (c *config) clear() { *c = config{} }
func set(c *config, on bool) { c.on = on }
func setSecond(c, other *config) { other.on = true }
func setPointer(p *bool) { *p = true }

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

func demo() { run(len(os.Args) > 0, config{on: len(os.Args) > 0}) }

` + run}
}

var storedValueCases = []pathCase{
	storedValue("storedvalueothercall", "", `func run(flag bool, other config) {
	c, o := &config{on: false}, &config{}
	o.enable()
	println(o.on)
	open(c)
}
`),
	storedValue("storedvalueotherstruct", "", `func run(flag bool, other config) {
	c, o := &config{on: false}, &config{}
	println(o.on)
	*o = other
	println(o.on)
	open(c)
}
`),
	storedValue("storedvalueotherset", "", `func run(flag bool, other config) {
	c, o := &config{on: false}, &config{}
	set(o, flag)
	println(o.on)
	open(c)
}
`),
	storedValue("storedvalueotherarg", "", `func run(flag bool, other config) {
	c, o := &config{on: false}, &config{}
	setSecond(c, o)
	open(c)
}
`),
	storedValue("storedvaluecleared", "", `func run(flag bool, other config) {
	c := &config{on: true}
	c.clear()
	open(c)
}
`),
	storedValue("storedvaluealwaysdisabled", "", `func run(flag bool, other config) {
	c := &config{on: true}
	c.disable()
	open(c)
}
`),
	storedValue("storedvalueneverstored", "", `func run(flag bool, other config) {
	run2(false)
}
func run2(flag bool) {
	c := &config{on: false}
	if flag {
		c.on = true
	}
	open(c)
}
`),
	storedValue("storedvaluenevercalled", "", `func run(flag bool, other config) {
	run2(false)
}
func run2(flag bool) {
	c := &config{on: false}
	if flag {
		c.enable()
	}
	open(c)
}
`),
	storedValue("storedvalueneverset", "", `func run(flag bool, other config) {
	run2(false)
}
func run2(flag bool) {
	c := &config{on: false}
	set(c, flag)
	open(c)
}
`),
	storedValue("storedvalueneverstruct", "", `func run(flag bool, other config) {
	run2(config{})
}
func run2(o config) {
	c := &config{on: false}
	*c = o
	open(c)
}
`),
	storedValue("storedvaluealwaysoff", "", `func run(flag bool, other config) {
	run2(true)
}
func run2(flag bool) {
	c := &config{on: true}
	if flag {
		c.on = false
	}
	open(c)
}
`),
	unproven(storedValue("storedvalueoff", "file", `func run(flag bool, other config) {
	c := &config{on: true}
	if !flag {
		c.disable()
	}
	open(c)
}
`)),
	unproven(storedValue("storedvaluepointer", "file", `func run(flag bool, other config) {
	c := &config{on: false}
	if flag {
		setPointer(&c.on)
	}
	open(c)
}
`)),
	unproven(storedValue("storedvalueset", "file", `func run(flag bool, other config) {
	c := &config{on: false}
	set(c, flag)
	open(c)
}
`)),
	unproven(storedValue("storedvalueparameter", "file", `func run(flag bool, other config) {
	run2(flag, &other)
}
func run2(flag bool, c *config) {
	c.on = false
	if flag {
		c.on = true
	}
	open(c)
}
`)),
	// The conditions of the stores and of the call depend on each other, so no run has the defect.
	storedValue("storedvaluesetandunset", "", `func run(flag bool, other config) {
	run2(len(os.Args) > 1)
}
func run2(flag bool) {
	c := &config{on: false}
	if flag {
		c.on = true
	}
	if flag {
		c.on = false
	}
	open(c)
}
`),
	storedValue("storedvalueenabledif", "", `func run(flag bool, other config) {
	run2(len(os.Args) > 1)
}
func run2(flag bool) {
	c := &config{on: false}
	c.enableIf(flag)
	if !flag {
		open(c)
	}
}
func (c *config) enableIf(flag bool) {
	if flag {
		c.on = true
	}
}
`),
	storedValue("storedvaluemiddle", "", `func run(flag bool, other config) {
	run2(len(os.Args) > 1)
}
func run2(flag bool) {
	c := &config{on: false}
	if flag {
		c.enable()
	}
	middle(c, flag)
}
func middle(c *config, flag bool) {
	if !flag {
		open(c)
	}
}
`),
	storedValue("storedvaluetwofields", "", `func run(flag bool, other config) {
	run2(len(os.Args) > 1)
}
func run2(flag bool) {
	p := &pair{first: false, second: false}
	if flag {
		p.first = true
		p.second = true
	}
	openPair(p)
}

type pair struct{ first, second bool }

func openPair(p *pair) {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if p.first && !p.second {
		return
	}
	f.Close()
}
`),
	storedValue("storedvaluebothoff", "", `func run(flag bool, other config) {
	run2(len(os.Args) > 1)
}
func run2(flag bool) {
	c := &config{on: true}
	c.unset(flag)
	open(c)
}
func (c *config) unset(flag bool) {
	if flag {
		c.on = false
	} else {
		c.on = false
	}
}
`),
}

// TestStoredValues is TestPathsOccur for storedValueCases.
func TestStoredValues(t *testing.T) {
	t.Parallel()
	checkPaths(t, storedValueCases)
}
