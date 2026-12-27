package outcome

import (
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
)

// TestMayFail asks for the last call in each function.
func TestMayFail(t *testing.T) {
	t.Parallel()
	src := `package p

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
)

func Remove()                     { os.Remove("a") }
func Buffer(b *bytes.Buffer)      { b.WriteString("a") }
func Text(m map[string]int)       { json.Marshal(m) }
func Any(v any)                   { json.Marshal(v) }
func Own()                        { always() }
func Port(port int)               { check(port) }
func Given(f func() error)        { call(f) }
func GivenNil()                   { call(always) }
func Nothing()                    { println() }

func always() error               { return nil }
func call(f func() error) error   { return f() }
func check(port int) error {
	if port > 65535 {
		return errors.New("not a port")
	}
	return nil
}
`
	want := map[string]Possibility{
		"Remove": Possible, "Buffer": Impossible, "Text": Impossible, "Any": Unclear, "Own": Impossible, "Port": Possible, "Given": Unclear,
		"GivenNil": Impossible, "Nothing": Impossible,
	}
	asked := 0
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": src})
	analyzertest.Run(t, dir, &analysis.Analyzer{
		Name:     "testmayfail",
		Doc:      "asks if a call can fail",
		Requires: []*analysis.Analyzer{Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			r := pass.ResultOf[Analyzer].(*Results)
			for _, fn := range r.prog.Funcs {
				can, ok := want[fn.Name()]
				if !ok {
					continue
				}
				asked++
				var last *ssa.Call
				for _, b := range fn.Blocks {
					for _, instr := range b.Instrs {
						if call, ok := instr.(*ssa.Call); ok {
							last = call
						}
					}
				}
				if got := r.MayFail(last); got != can {
					t.Errorf("%s: got %d, want %d", fn.Name(), got, can)
				}
			}
			return nil, nil
		},
	}, "p")
	if asked != len(want) {
		t.Errorf("%d questions, want %d", asked, len(want))
	}
}
