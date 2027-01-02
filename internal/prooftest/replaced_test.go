package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

const printedCode = `
type printed struct{ on bool }

func (p *printed) open() {
	f, err := os.Open(".")
	if err != nil {
		return
	}
	if p.on {
		return
	}
	f.Close()
}
`

// replacedCases store a value in a field and then replace it. Only a library function can see the first value.
var replacedCases = []pathCase{
	{name: "replacedprinted", rule: report.RuleResourceLeak, shows: "file", code: printedCode + `
func (p *printed) String() string { p.open(); return "" }

func demo() {
	p := &printed{}
	p.on = true
	fmt.Println(p)
	p.on = false
}
`},
	{name: "replacedsorted", rule: report.RuleResourceLeak, shows: "file", code: printedCode + `
func (p *printed) Len() int { p.open(); return 0 }

func (p *printed) Less(i, j int) bool { return false }

func (p *printed) Swap(i, j int) {}

func demo() {
	p := &printed{}
	p.on = true
	sort.Sort(p)
	p.on = false
}
`},
	{name: "replacednotcalled", rule: report.RuleResourceLeak, code: printedCode + `
func demo() {
	p := &printed{}
	p.on = true
	fmt.Println(p)
	p.on = false
	p.open()
}
`},
}

// TestReplaced is TestPathsOccur for replacedCases.
func TestReplaced(t *testing.T) {
	t.Parallel()
	checkPaths(t, replacedCases)
}
