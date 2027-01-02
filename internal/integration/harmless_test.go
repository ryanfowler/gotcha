package integration

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// leakBody is a function that leaks a file, with the name that replaces NAME.
const leakBody = `
func NAME(name string) (int, error) {
	f, err := os.Open(name)
	if err != nil {
		return 0, err
	}
	return f.Read(make([]byte, 8))
}
`

// harmless has a proven resource-leak in a normal file, in a test, and in a file whose name only looks like that of a test. The test also
// has a use-after-error, which stays visible, and a leak in a function that no code calls.
var harmless = map[string]string{
	"read.go":       "package m\n\nimport \"os\"\n" + strings.ReplaceAll(leakBody, "NAME", "Read"),
	"tests/help.go": "package tests\n\nimport \"os\"\n" + strings.ReplaceAll(leakBody, "NAME", "ReadTest"),
	"read_test.go": `package m

import (
	"log"
	"os"
	"testing"
)

func TestRead(t *testing.T) {
	if _, err := leak("read.go"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat("read.go")
	if err != nil {
		log.Println(err)
	}
	log.Println(info.Size())
}
` + strings.ReplaceAll(leakBody, "NAME", "leak") + strings.ReplaceAll(leakBody, "NAME", "unused"),
}

// TestHarmlessInTests checks that a run with tests hides the findings in _test.go files of a rule with report.RuleInfo.HarmlessInTests,
// also the proven ones, and no other finding.
func TestHarmlessInTests(t *testing.T) {
	t.Parallel()
	dir := clitest.WriteModule(t, harmless)
	const (
		normal  = "read.go resource-leak proven"
		helper  = "help.go resource-leak proven"
		visible = "read_test.go use-after-error proven"
		leak    = "read_test.go resource-leak "
	)
	for _, tc := range []struct {
		flags []string
		want  []string
	}{
		{nil, []string{normal, helper}},
		{[]string{"--include-tests"}, []string{normal, helper, visible}},
		{[]string{"--include-tests", "--enable=leaks"}, []string{normal, helper, visible}},
		{[]string{"--include-tests", "--confidence=proven"}, []string{normal, helper, visible}},
		// This rule alone does not examine which functions have a call.
		{[]string{"--include-tests", "--enable=resource-leak"}, []string{normal, helper, leak + "proven", leak + "proven"}},
		{[]string{"--include-tests", "--enable=all"}, []string{normal, helper, visible, leak + "proven"}},
		{[]string{"--include-tests", "--confidence=unsupported"}, []string{normal, helper, visible, leak + "unsupported", leak + "unsupported"}},
	} {
		var got []string
		for _, f := range clitest.JSONReportIn(t, dir, append(tc.flags, "./...")...).Findings {
			got = append(got, filepath.Base(f.File)+" "+f.Rule+" "+f.Confidence)
			// Only the leak in the function that runs is hidden because of the test.
			wantReason := f.Confidence == report.ConfidenceUnsupported && strings.Contains(f.Symbol, "leak")
			if slices.Contains(f.Assumptions, report.AssumesEffectInTest) != wantReason {
				t.Errorf("%v: %s has the assumptions %q", tc.flags, f.Symbol, f.Assumptions)
			}
		}
		slices.Sort(got)
		slices.Sort(tc.want)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%v: got %q, want %q", tc.flags, got, tc.want)
		}
	}
	for _, format := range []string{"text", "pretty"} {
		_, out, _ := clitest.RunIn(t, dir, "--include-tests", "--format="+format, "./...")
		out = strings.Join(strings.Fields(out), " ") // pretty wraps the line
		for _, want := range []string{"1 finding without support (--confidence=unsupported)", "1 finding in tests, usually without an effect there (--confidence=unsupported)"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s does not have %q:\n%s", format, want, out)
			}
		}
	}
	if _, out, _ := clitest.RunIn(t, dir, "--include-tests", "--confidence=unsupported", "--format=sarif", "./..."); !strings.Contains(out, report.AssumesEffectInTest) {
		t.Errorf("the SARIF output does not tell why the leak is unsupported:\n%s", out)
	}
}
