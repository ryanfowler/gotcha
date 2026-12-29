package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// lastValueCases have a call between the assignment of a variable and its use.
var lastValueCases = []pathCase{
	// The called code changes the variable.
	{name: "lastnever", rule: report.RuleResourceLeak, shows: "file", unproven: true, code: `
func demo() { size("missing") }

func never() error { return nil }

func size(name string) int64 {
	f, openErr := os.Open(".")
	if openErr != nil {
		return 0
	}
	err := never()
	load := func() { _, err = os.Stat(name) }
	load()
	if err != nil {
		return 0
	}
	f.Close()
	return 1
}
`},
	{name: "lastclears", code: `
func demo() { fmt.Println(size()) }

type config struct{ n int }

func parse() (c *config, err error) {
	clear := func() { c, err = &config{1}, nil }
	defer fmt.Println("end")
	c, err = nil, errors.New("fail")
	clear()
	return
}

func size() int {
	c, err := parse()
	if err != nil {
		fmt.Println(err)
	}
	return c.n
}
`},
	{name: "lastglobal", code: `
func demo() { fmt.Println(size()) }

type config struct{ n int }

var current *config

func set() { current = &config{1} }

func size() int {
	current = nil
	set()
	return current.n
}
`},
	{name: "lastclosed", code: `
func demo() {
	f := open()
	f.Stat()
	f.Close()
}

func open() *os.File {
	f, _ := os.Open(".")
	other, _ := os.Open(".")
	swap := func() { f, other = other, f }
	first := f
	swap()
	defer f.Close()
	return first
}
`},
	// The called code only reads the variable.
	{name: "lastreads", rule: report.RuleUseAfterError, shows: "panic", code: `
func demo() { fmt.Println(size("missing")) }

func size(name string) int64 {
	var err error
	show := func() { fmt.Println(err) }
	var info os.FileInfo
	info, err = os.Stat(name)
	show()
	if err != nil {
		fmt.Println("fail")
	}
	return info.Size()
}
`},
}

// TestLastValue checks that a call between an assignment and a use can change the variable.
func TestLastValue(t *testing.T) {
	t.Parallel()
	checkPaths(t, lastValueCases)
}
