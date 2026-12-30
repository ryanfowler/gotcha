package outcome

import (
	"fmt"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
)

// TestGivesOnlyNamed checks which functions give only errors with a name. The answer for a call depends on its arguments, so an earlier answer
// does not always count. Check calls itself many times: without the earlier answers, the search takes many hours. The errors of Loop
// contain earlier ones: the search must have an end.
func TestGivesOnlyNamed(t *testing.T) {
	t.Parallel()
	var calls strings.Builder
	for i := range 40 {
		fmt.Fprintf(&calls, "\tif err := Check(n.parts[%d]); err != nil && !errors.Is(err, errSkip) { return err }\n", i)
	}
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": `package p

import (
	"errors"
	"os"
)

var (
	errMissing = errors.New("missing")
	errSkip    = errors.New("skip")
)

type node struct {
	name  string
	parts []*node
}

func Check(n *node) error {
	if _, err := os.Stat(n.name); err != nil { return errMissing }
` + calls.String() + `	return nil
}

func find(name string, remove bool) error {
	if remove { return os.Remove(name) }
	if _, err := os.Stat(name); err != nil { return errMissing }
	return nil
}

func Find(name string) error {
	if err := find(name, false); err != nil { return err }
	return find(name, false)
}

func Remove(name string) error {
	if err := find(name, false); err != nil { return err }
	return find(name, true)
}

func either(err error) error {
	if _, err := os.Stat("a"); err != nil { return errMissing }
	return err
}

func Either(name string) error {
	if name == "" { return either(errSkip) }
	return either(os.Remove(name))
}

func join(err, other error) error {
	if other == nil { return err }
	return errors.Join(err, other)
}

func Loop(names []string) error {
	err := os.Remove("a")
	for _, name := range names { err = join(err, os.Remove(name)) }
	return err
}

func LoopNamed(names []string) (err error) {
	for _, name := range names { err = join(err, find(name, false)) }
	return err
}
`})
	analyzertest.Run(t, dir, &analysis.Analyzer{
		Name:     "testdiffers",
		Doc:      "asks if a function gives only errors with a name",
		Requires: []*analysis.Analyzer{Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			f := &pass.ResultOf[Analyzer].(*Results).failures
			for name, want := range map[string]bool{"Check": true, "Find": true, "Remove": false, "Either": false, "Loop": false, "LoopNamed": true} {
				if got := f.givesOnlyNamed(f.r.prog.SSA.Pkg.Func(name)); got != want {
					t.Errorf("%s: got %t, want %t", name, got, want)
				}
			}
			return nil, nil
		},
	}, "p")
}
