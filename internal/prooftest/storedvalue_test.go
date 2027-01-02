package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// storedValue returns a case in which run stores a constant in a field, and then calls open with the object. open forgets its file if the field is
// true. Some other object can have this value, so the values of this one object decide.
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
	storedValue("storedvalueoff", "file", `func run(flag bool, other config) {
	c := &config{on: true}
	if !flag {
		c.disable()
	}
	open(c)
}
`),
	storedValue("storedvaluepointer", "file", `func run(flag bool, other config) {
	c := &config{on: false}
	if flag {
		setPointer(&c.on)
	}
	open(c)
}
`),
	storedValue("storedvalueset", "file", `func run(flag bool, other config) {
	c := &config{on: false}
	set(c, flag)
	open(c)
}
`),
	storedValue("storedvalueparameter", "file", `func run(flag bool, other config) {
	run2(flag, &other)
}
func run2(flag bool, c *config) {
	c.on = false
	if flag {
		c.on = true
	}
	open(c)
}
`),
}

// TestStoredValues is TestPathsOccur for storedValueCases.
func TestStoredValues(t *testing.T) {
	t.Parallel()
	checkPaths(t, storedValueCases)
}
