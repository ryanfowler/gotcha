package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// lengthCases have a condition about the length of a list before a loop over the list. A run gets to the loop if one length fulfills both.
var lengthCases = []pathCase{
	{name: "lengthatmost", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run([]string{".", ".", "."}) }
func Run(items []string) {
	if len(items) > 10 {
		return
	}
	for _, name := range items {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "lengthatleast", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run([]string{".", ".", "."}) }
func Run(items []string) {
	if len(items) < 2 {
		return
	}
	for _, name := range items {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "lengthexact", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run([]string{".", ".", "."}) }
func Run(items []string) {
	if len(items) != 3 {
		return
	}
	for _, name := range items {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "lengthnone", code: `
func demo() { Run([]string{".", ".", "."}) }
func Run(items []string) {
	if len(items) != 0 {
		return
	}
	for _, name := range items {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "lengthnoneleft", code: `
func demo() { Run([]string{".", ".", "."}) }
func Run(items []string) {
	if len(items) > 3 || len(items) > 1 || len(items) == 1 {
		return
	}
	for _, name := range items {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "lengthcaller", rule: report.RuleResourceLeak, shows: "file", code: `
func demo()           { Run(".") }
func Run(name string) { run([]string{name}) }
func run(items []string) {
	if len(items) > 10 {
		return
	}
	for _, name := range items {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "lengthcallertwo", rule: report.RuleResourceLeak, code: `
func demo()           { Run(".") }
func Run(name string) { run([]string{name}) }
func run(items []string) {
	if len(items) != 2 {
		return
	}
	for _, name := range items {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "lengthliteral", code: `
func demo() { Run(".") }
func Run(name string) {
	items := []string{name, name, name}
	if len(items) != 2 {
		return
	}
	for _, name := range items {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "lengthfield", rule: report.RuleResourceLeak, code: `
var x struct{ items []string }

func demo()           { Set("."); Run() }
func Set(name string) { x.items = []string{name, name, name} }
func Run() {
	if len(x.items) != 2 {
		return
	}
	for _, name := range x.items {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "lengthfieldnamed", rule: report.RuleResourceLeak, code: `
type files struct{ items []string }

var x files

func demo()           { Set("."); Run() }
func Set(name string) { x.items = []string{name, name, name} }
func Run() {
	if len(x.items) != 2 {
		return
	}
	for _, name := range x.items {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
	{name: "lengthfieldfits", rule: report.RuleResourceLeak, shows: "file", code: `
type files struct{ items []string }

var x files

func demo()           { Set("."); Run() }
func Set(name string) { x.items = []string{name, name, name} }
func Run() {
	if len(x.items) > 5 {
		return
	}
	for _, name := range x.items {
		f, err := os.Open(name)
		if err != nil {
			return
		}
		f.Stat()
	}
}
`},
}

// TestLengthsFit is TestPathsOccur for lengthCases.
func TestLengthsFit(t *testing.T) {
	t.Parallel()
	checkPaths(t, lengthCases)
}
