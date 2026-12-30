package report

import (
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

var update = flag.Bool("update", false, "write the table of the rules in docs/rules.md and the golden files again")

// TestReadme compares the table of the rules in docs/rules.md with the catalog.
func TestReadme(t *testing.T) {
	const (
		file  = "../../docs/rules.md"
		start = "<!-- The table of the rules. internal/report/rules.go has the texts. -->\n"
		end   = "<!-- The end of the table of the rules. -->\n"
	)
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	// Git can write the file with the line ends of Windows.
	readme := strings.ReplaceAll(string(data), "\r\n", "\n")
	before, rest, ok := strings.Cut(readme, start)
	got, after, ok2 := strings.Cut(rest, end)
	if !ok || !ok2 {
		t.Fatalf("%s does not have the two comments around the table", file)
	}
	want := readmeTable()
	if got == want {
		return
	}
	if !*update {
		t.Fatalf("the table in %s is not that of the catalog; run: go test ./internal/report -run TestReadme -update", file)
	}
	if err := os.WriteFile(file, []byte(before+start+want+end+after), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readmeTable() string {
	var b strings.Builder
	b.WriteString("| Rule | Module | Finds |\n| --- | --- | --- |\n")
	for _, module := range Modules {
		for _, r := range RulesOf(module) {
			mark := map[Selection]string{OnRequest: " (opt-in)", IfSupported: " (if supported)", IfProven: " (if proven)"}[r.Selection]
			fmt.Fprintf(&b, "| `%s`%s | `%s` | %s |\n", r.ID, mark, r.Module, r.Finds)
		}
	}
	return b.String()
}

func TestRules(t *testing.T) {
	seen := make(map[string]bool)
	for _, r := range Rules {
		if seen[r.ID] {
			t.Errorf("rule %s is listed twice", r.ID)
		}
		seen[r.ID] = true
		if r.Severity != SeverityError && r.Severity != SeverityWarning {
			t.Errorf("rule %s has severity %q", r.ID, r.Severity)
		}
		if !slices.Contains(Modules, r.Module) {
			t.Errorf("rule %s has module %q", r.ID, r.Module)
		}
		if r.Summary == "" || strings.HasSuffix(r.Summary, ".") {
			t.Errorf("rule %s has the summary %q", r.ID, r.Summary)
		} else if first, _ := utf8.DecodeRuneInString(r.Summary); !unicode.IsUpper(first) && !unicode.IsDigit(first) {
			t.Errorf("rule %s has a summary that does not start as a sentence: %q", r.ID, r.Summary)
		}
		if r.Finds == "" || strings.ContainsAny(r.Finds, "\n") {
			t.Errorf("rule %s has a text for the documentation that is not one line: %q", r.ID, r.Finds)
		}
		// The pretty output shows the fix below each finding.
		if n := len(r.Fix); n == 0 || n > 220 || !strings.HasSuffix(r.Fix, ".") {
			t.Errorf("rule %s has a fix that is not one short text: %q", r.ID, r.Fix)
		}
		if got, ok := LookupRule(r.ID); !ok || got != r {
			t.Errorf("LookupRule(%s) = %+v, %v", r.ID, got, ok)
		}
	}
	if _, ok := LookupRule("no-such-rule"); ok {
		t.Error("LookupRule accepts an unknown rule")
	}
}
