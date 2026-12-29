package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// ownValueCases have a variable whose only assignment reads the variable. A search that follows the value of such a variable had no end.
var ownValueCases = []pathCase{
	{name: "joinederrors", rule: report.RuleResourceLeak, shows: "file", code: `
type group struct{ files []*os.File }

func (g *group) close() error {
	if g == nil {
		return nil
	}
	var all error
	for _, file := range slices.Backward(g.files) {
		if err := file.Close(); err != nil {
			all = errors.Join(all, err)
		}
	}
	return all
}

func demo() { Run(nil) }

func Run(files []*os.File) error {
	g := &group{files}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if err := g.close(); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
	{name: "joinedtext", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { run([]string{"a", "b"}) }

func run(parts []string) error {
	var address string
	add := func(part string) { address = address + "/" + part }
	for _, part := range parts {
		add(part)
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, err := url.Parse(address); err != nil {
		f.Close()
		return err
	}
	return nil
}
`},
}

func TestOwnValuePaths(t *testing.T) {
	t.Parallel()
	checkPaths(t, ownValueCases)
}
