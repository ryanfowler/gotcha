package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// loopCases have a loop as the first statement after a condition. The block of the loop then has two predecessors: the if statement, and the
// end of the loop.
var loopCases = []pathCase{
	{name: "loopparam", code: `
func demo() { Run(1, []string{"."}); Run(2, []string{"."}) }

func Run(kind int, names []string) {
	if kind == 1 {
		if kind == 2 {
			for _, name := range names {
				os.Open(name)
			}
		}
	}
}
`},
	{name: "loopwhile", code: `
func demo() { Run(1, "."); Run(2, ".") }

func Run(kind int, name string) {
	if kind == 1 {
		if kind == 2 {
			for name != "" {
				os.Open(name)
				name = name[1:]
			}
		}
	}
}
`},
	// Other code can change the field between the two conditions.
	{name: "loopfield", rule: report.RuleResourceLeak, code: `
type Mode struct{ Kind int }

func demo() { (&Mode{1}).Run("."); (&Mode{2}).Run(".") }

func (m *Mode) Run(name string) {
	if m.Kind == 1 {
		if m.Kind == 2 {
			for name != "" {
				os.Open(name)
				name = name[1:]
			}
		}
	}
}
`},
	// The loop changes the field before the next iteration.
	{name: "loopchanges", rule: report.RuleResourceLeak, shows: "file", code: `
type Mode struct{ Kind int }

func demo() { (&Mode{1}).Run([]string{".", "."}) }

func (m *Mode) Run(names []string) {
	if m.Kind == 1 {
		for _, name := range names {
			if m.Kind == 2 {
				os.Open(name)
			}
			m.Kind = 2
		}
	}
}
`},
	{name: "loopchangesparam", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run(1, []string{".", "."}) }

func Run(kind int, names []string) {
	if kind == 1 {
		for _, name := range names {
			if kind == 2 {
				os.Open(name)
			}
			kind = 2
		}
	}
}
`},
	{name: "loopchangeslocal", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run(1, ".") }

func Run(kind int, name string) {
	show := func() int { return kind }
	if kind == 1 {
		for name != "" {
			if kind == 2 {
				os.Open(name)
				return
			}
			kind = 2
		}
	}
	show()
}
`},
}

// TestLoopCondition checks that the condition around a loop counts for the code of the loop, also if the loop can change its variable.
func TestLoopCondition(t *testing.T) {
	t.Parallel()
	checkPaths(t, loopCases)
}
