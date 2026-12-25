package leaks_test

import (
	"maps"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
)

// TestFirstRuleWins runs all rules on code where two rules find a defect at one position. The rule that comes first in
// the table of the checks reports it. Without the first rule, the second one does.
func TestFirstRuleWins(t *testing.T) {
	t.Parallel()
	// The comment "first < second" names the two rules of a line.
	const src = `package p

import (
	"archive/tar"
	"database/sql"
	"os"
	"os/exec"
	"strings"
	"time"
)

func rows(db *sql.DB) (n int) {
	rows, _ := db.Query("SELECT 1")
	for rows.Next() { // use-before-error-check < unchecked-iteration-error
		n++
	}
	return n
}

func write(name string) error {
	f, err := os.Open(name) // resource-leak < write-to-read-only-file
	if err != nil {
		return err
	}
	_, err = f.WriteString("a")
	return err
}

// The two rules are in different modules.
func extract(tr *tar.Reader, dir string) error {
	header, err := tr.Next()
	if err != nil {
		return err
	}
	if _, err := os.Create(dir + "/" + header.Name); err != nil { // resource-leak < archive-path-escape
		return err
	}
	return nil
}

func later(names []string) error {
	err := os.Remove("a")
	if err != nil {
		return err
	}
	for _, name := range names {
		if _, err := os.Stat(name); err != nil {
			break
		}
	}
	return err // nil-error-return < shadowed-error
}

func trim(text string) {
	strings.TrimPrefix("/", text) // lost-result < swapped-arguments
}

func ping(host string) {
	cmd := exec.Command("ping", host)
	for cmd.Run() != nil { // failed-retry < refused-command
		time.Sleep(time.Second)
	}
}
`
	firsts, seconds := make(map[int]string), make(map[int]string) // by line
	withoutFirst := make(map[string]bool)
	for i, line := range strings.Split(src, "\n") {
		if _, comment, ok := strings.Cut(line, " // "); ok {
			first, second, ok := strings.Cut(comment, " < ")
			if !ok {
				t.Fatalf("line %d has no rules", i+1)
			}
			firsts[i+1], seconds[i+1] = first, second
			withoutFirst[second] = true
		}
	}
	for _, run := range []struct {
		rules map[string]bool
		want  map[int]string
	}{{nil, firsts}, {withoutFirst, seconds}} {
		dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": src})
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()
		// The findings come from the result, so the diagnostics need no "want" comments.
		results := analyzertest.Run(ignoreErrors{}, dir, leaks.NewAnalyzer(leaks.Config{Rules: run.rules}), "p")
		if len(results) != 1 {
			t.Fatalf("got %d results, want 1", len(results))
		}
		got := make(map[int]string)
		for _, f := range results[0].Result.(*leaks.Result).Findings {
			if other := got[f.Line]; other != "" {
				t.Errorf("%s and %s both report line %d", other, f.Rule, f.Line)
			}
			got[f.Line] = f.Rule
		}
		if !maps.Equal(got, run.want) {
			t.Errorf("the lines have the findings %v, want %v", got, run.want)
		}
	}
}

// ignoreErrors ignores the differences between the diagnostics and the comments of the source.
type ignoreErrors struct{}

func (ignoreErrors) Errorf(string, ...any) {}
