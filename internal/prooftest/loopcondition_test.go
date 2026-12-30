package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// loopCases have a loop as the first statement after a condition. If the loop has no variable of its own, its first block has two predecessors:
// the if statement, and the end of the loop.
var loopCases = []pathCase{
	{name: "loopparam", code: `
func demo() { Run(1, "."); Run(2, ".") }

func Run(kind int, name string) {
	if kind == 1 {
		if kind == 2 {
			for {
				f, err := os.Open(name)
				if err != nil {
					return
				}
				f.Name()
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
			for {
				f, err := os.Open(name)
				if err != nil {
					return
				}
				f.Name()
			}
		}
	}
}
`},
	// each possibly calls the function literal.
	{name: "loopflag", rule: report.RuleResourceLeak, code: `
func demo() { Run("/") }

func each(name string, visit func(rune)) {
	for _, r := range name {
		if r == '/' {
			visit(r)
		}
	}
}

func Run(name string) {
	var found bool
	each(name, func(rune) { found = true })
	if !found {
		for {
			f, err := os.Open(name)
			if err != nil {
				return
			}
			f.Name()
		}
	}
}
`},
	{name: "loopfirst", rule: report.RuleResourceLeak, shows: "file", code: `
type Mode struct{ Kind int }

func demo() { (&Mode{1}).Run(".") }

func (m *Mode) Run(name string) {
	if m.Kind == 1 {
		for {
			f, err := os.Open(name)
			if err != nil || m.Kind == 2 {
				return
			}
			m.Kind = 2
			f.Name()
		}
	}
}
`},
	// The loop changes the field, but no run gets from there to the call of os.Open: the first condition is then false, the loop has only one
	// iteration, or the two places need different values of isOther.
	{name: "loopouter", rule: report.RuleResourceLeak, code: `
type Mode struct{ Kind int }

func demo() { (&Mode{1}).Run([]string{".", "."}, false) }

func (m *Mode) Run(names []string, isOther bool) {
	for _, name := range names {
		if m.Kind == 1 {
			if m.Kind == 2 {
				os.Open(name)
			}
			m.Kind = 2
		}
	}
}
`},
	{name: "loopoutercaptured", code: `
func demo() { Run(1, []string{".", "."}) }

func Run(kind int, names []string) {
	show := func() int { return kind }
	for _, name := range names {
		if kind == 1 {
			if kind == 2 {
				os.Open(name)
			}
			kind = 2
		}
	}
	show()
}
`},
	{name: "looponce", rule: report.RuleResourceLeak, code: `
type Mode struct{ Kind int }

func demo() { (&Mode{1}).Run([]string{".", "."}, false) }

func (m *Mode) Run(names []string, isOther bool) {
	if m.Kind == 1 {
		for i := 0; i < 1; i++ {
			if m.Kind == 2 {
				os.Open(names[i])
			}
			m.Kind = 2
		}
	}
}
`},
	{name: "loopexcluded", rule: report.RuleResourceLeak, code: `
type Mode struct{ Kind int }

func demo() { (&Mode{1}).Run([]string{".", "."}, false) }

func (m *Mode) Run(names []string, isOther bool) {
	if m.Kind == 1 {
		for _, name := range names {
			if !isOther && m.Kind == 2 {
				os.Open(name)
			}
			if isOther {
				m.Kind = 2
			}
		}
	}
}
`},
	// Here such a run exists. The search does not know this, so there is no proof.
	unproven(pathCase{name: "loopchanges", rule: report.RuleResourceLeak, shows: "file", code: `
type Mode struct{ Kind int }

func demo() { (&Mode{1}).Run([]string{".", "."}, false) }

func (m *Mode) Run(names []string, isOther bool) {
	for range names {
		if m.Kind == 1 {
			for _, name := range names {
				if m.Kind == 2 {
					os.Open(name)
				}
				m.Kind = 2
			}
		}
	}
}
`}),
	unproven(pathCase{name: "loopchangescaptured", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { Run(1, []string{".", "."}) }

func Run(kind int, names []string) {
	show := func() int { return kind }
	for range names {
		if kind == 1 {
			for _, name := range names {
				if kind == 2 {
					os.Open(name)
				}
				kind = 2
			}
		}
	}
	show()
}
`}),
	unproven(pathCase{name: "loopforever", rule: report.RuleResourceLeak, shows: "file", code: `
type Mode struct{ Kind int }

func demo() { (&Mode{1}).Run([]string{".", "."}, false) }

func (m *Mode) Run(names []string, isOther bool) {
	if m.Kind == 1 {
		for {
			if m.Kind == 2 {
				os.Open(names[0])
				return
			}
			m.Kind = 2
		}
	}
}
`}),
}

// TestLoopCondition checks that the condition around a loop counts for the code of the loop. If the loop changes the variable of the condition,
// a finding has no proof.
func TestLoopCondition(t *testing.T) {
	t.Parallel()
	checkPaths(t, loopCases)
}
