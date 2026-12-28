package prooftest

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestNamesPossibleReturn checks that a finding does not name a return that no run gets to, because a function of the standard library never
// gives nil, or never fails with these arguments.
func TestNamesPossibleReturn(t *testing.T) {
	const template = `package p

import (
	"errors"
	"os"
	"text/template"
)

func Create(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	t := template.Must(template.New("n").Parse("{{.}}"))
	if t == nil {
		return errors.New("no template")
	}
	if err := t.Execute(f, "a"); err != nil {
		return err // names
	}
	return f.Close()
}
`
	const gzip = `package p

import (
	"compress/gzip"
	"io"
)

func Send(w io.Writer, data []byte, do func() error) error {
	errs := make(chan error)
	go func() {
		errs <- do()
	}()
	zw, err := gzip.NewWriterLevel(w, LEVEL)
	if err != nil {
		return err // refused
	}
	defer zw.Close()
	if _, err := zw.Write(data); err != nil {
		return err // names
	}
	return <-errs
}
`
	for _, c := range []struct {
		name, code, rule, mark string
	}{
		{"template.Must", template, report.RuleResourceLeak, "// names"},
		{"a correct level", strings.Replace(gzip, "LEVEL", "1", 1), report.RuleGoroutineLeak, "// names"},
		{"a wrong level", strings.Replace(gzip, "LEVEL", "12", 1), report.RuleGoroutineLeak, "// refused"},
	} {
		t.Run(c.name, func(t *testing.T) {
			clitest.Module(t, map[string]string{"p.go": c.code})
			before, _, _ := strings.Cut(c.code, c.mark)
			want := fmt.Sprintf("returns at p.go:%d", strings.Count(before, "\n")+1)
			for _, f := range clitest.JSONReport(t, "./...").Findings {
				if f.Rule == c.rule {
					if !strings.Contains(f.Message, want) {
						t.Errorf("got %q, want a text with %q", f.Message, want)
					}
					return
				}
			}
			t.Errorf("no finding of %s", c.rule)
		})
	}
}
