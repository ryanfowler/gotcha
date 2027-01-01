package cli_test

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// samePlaces has two statements with several findings each. All the findings of a statement have one position.
const samePlaces = `package demo

import (
	"database/sql"
	"encoding/pem"
	"os"
)

func SaveKey(der []byte) error {
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}
	f, err := os.OpenFile("key.pem", os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(pem.EncodeToMemory(block))
	return err
}

func Count(db *sql.DB) (n int) {
	rows, _ := db.Query("SELECT 1")
	for rows.Next() {
		n++
	}
	return n
}
`

// A position shows one finding of the modules leaks and security. A finding that the user does not see must not take the place of
// another one.
func TestHiddenFindingHidesNoOther(t *testing.T) {
	dir := clitest.Module(t, map[string]string{"demo.go": samePlaces})
	source := filepath.Join(dir, "demo.go")
	check := func(name, want string, args ...string) {
		t.Helper()
		var got []string
		for _, f := range clitest.JSONReport(t, append(args, ".")...).Findings {
			got = append(got, f.Rule)
		}
		if got := strings.Join(got, " "); got != want {
			t.Errorf("%s: got the findings %q, want %q", name, got, want)
		}
	}
	const key, count = report.RuleResourceLeak, report.RuleEarlyUse
	check("all", key+" "+count)
	check("proven", key+" "+report.RuleIterationError, "--confidence=proven") // the finding of count is likely
	check("disabled", report.RuleMissingTruncate+" "+report.RuleIterationError, "--disable="+key+","+count)

	// A baseline that accepts only the findings that a run shows.
	rep := clitest.JSONReport(t, ".")
	baseline, err := json.Marshal(report.NewBaseline(rep.Findings, rep.Root))
	if err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, "old.json")
	clitest.Write(t, old, string(baseline))
	check("old baseline", report.RuleMissingTruncate+" "+report.RuleIterationError, "--baseline="+old)
	// A new baseline accepts all the findings, so that the next run shows nothing.
	full := filepath.Join(dir, "full.json")
	clitest.Run(t, "--write-baseline="+full, ".")
	check("new baseline", "", "--baseline="+full)

	for _, tc := range []struct{ ignored, want string }{
		{report.RuleResourceLeak, report.RuleMissingTruncate},
		{report.RuleResourceLeak + "," + report.RuleMissingTruncate, report.RuleReadableKey},
		{report.RuleReadableKey, report.RuleResourceLeak},
		{"all", ""},
	} {
		clitest.Write(t, source, strings.Replace(samePlaces, "\tf, err :=", "\t//gotcha:ignore "+tc.ignored+" intentional\n\tf, err :=", 1))
		check("ignore "+tc.ignored, strings.Join(slices.DeleteFunc([]string{tc.want, count}, func(rule string) bool { return rule == "" }), " "))
	}
}

// The summary tells how many more findings the user would see without a filter. It does not count those that the position, or one
// finding for several writes, hides in each case.
func TestCountsOfHiddenFindings(t *testing.T) {
	dir := clitest.Module(t, map[string]string{"demo.go": samePlaces, "cache/cache.go": rlockWrites, "other.go": "package demo\n"})
	check := func(want string, args ...string) {
		t.Helper()
		_, out, errOut := clitest.Run(t, append(args, "--format=pretty")...) // the format text writes nothing without a finding
		_, got, _ := strings.Cut(out, "not shown: ")
		got, _, _ = strings.Cut(got, "\n")
		if got != want {
			t.Errorf("%v: not shown: %q, want %q\n%s%s", args, got, want, out, errOut)
		}
	}
	full := filepath.Join(dir, "full.json")
	clitest.Run(t, "--write-baseline="+full, ".")
	check("", "--confidence=proven", ".") // each position still has a proven finding
	check("2 findings outside the selected files", "--changed-files=other.go", ".")
	check("2 findings accepted by the baseline", "--baseline="+full, ".")

	// Five writes, and three findings.
	writes := "--enable=" + report.RuleWriteUnderRLock
	check("3 findings outside the selected files", writes, "--changed-files=other.go", "./cache")
}
