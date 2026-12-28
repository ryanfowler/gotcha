package leaks_test

import (
	"bytes"
	"go/format"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestSuggestedFixes compares the fixes with the golden files. It then applies them as "gotcha --fix" does. The result
// must compile, and only the findings without a fix can stay.
func TestSuggestedFixes(t *testing.T) {
	t.Parallel()
	for pkg, rule := range map[string]string{
		"decimalmode":   report.RuleDecimalFileMode,
		"swappedtarget": report.RuleSwappedErrorTarget,
		"trimcutset":    report.RuleTrimCutset,
		"errorjson":     report.RuleErrorAsJSON,
		"tagoption":     report.RuleIgnoredTagOption,
		"lettercase":    report.RuleWrongLetterCase,
	} {
		t.Run(rule, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.CopyFS(dir, os.DirFS("testdata/fixes")); err != nil {
				t.Fatal(err)
			}
			a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{rule: true}})
			results := analyzertest.Run(t, dir, a, pkg)
			if len(results) != 1 {
				t.Fatalf("got %d results, want 1", len(results))
			}

			file := filepath.Join(dir, "src", pkg, "p.go")
			before := read(t, file)
			applyFixes(t, results[0])
			after := read(t, file)
			golden, err := format.Source(read(t, file+".golden"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, golden) {
				t.Errorf("ApplyFixes gives a different text than the golden file:\n%s", after)
			}

			// A line that a fix changed has no finding now. No fix adds or removes a line.
			lines, old := strings.Split(string(after), "\n"), strings.Split(string(before), "\n")
			if len(lines) != len(old) {
				t.Fatalf("the fixed file has %d lines, want %d", len(lines), len(old))
			}
			for i := range lines {
				code, _, _ := strings.Cut(lines[i], "// want")
				same, _, _ := strings.Cut(old[i], "// want")
				if strings.TrimSpace(code) != strings.TrimSpace(same) {
					lines[i] = code
				}
			}
			if err := os.WriteFile(file, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
				t.Fatal(err)
			}
			for _, r := range analyzertest.Run(t, dir, a, pkg) {
				for _, d := range r.Diagnostics {
					if len(d.SuggestedFixes) > 0 {
						t.Errorf("%s: the fixed code has a fix again", r.Pass.Fset.Position(d.Pos))
					}
				}
			}
		})
	}
}

// applyFixes applies the fixes of r to the files, and checks that no fix is lost.
func applyFixes(t *testing.T, r *analyzertest.Result) {
	t.Helper()
	var findings []report.Finding
	for _, f := range r.Result.(*leaks.Result).Findings {
		for _, fix := range f.Fixes { // as the driver does
			for i := range fix.Edits {
				fix.Edits[i].FileHash = report.ContentHash(read(t, fix.Edits[i].File))
			}
		}
		findings = append(findings, f.Finding)
	}
	want := 0
	for _, d := range r.Diagnostics {
		want += len(d.SuggestedFixes)
	}
	fixed, err := report.ApplyFixes(findings)
	if err != nil {
		t.Fatal(err)
	}
	if fixed.Applied != want || want == 0 || len(fixed.Remaining) != len(findings)-want {
		t.Errorf("applied %d of %d fixes, and %d of %d findings stay", fixed.Applied, want, len(fixed.Remaining), len(findings))
	}
}

func read(t *testing.T, file string) []byte {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestFixOfOldModule checks that the fix does not use the prefix 0o in a module for a version of Go without it.
func TestFixOfOldModule(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for name, text := range map[string]string{
		"go.mod":      "module example.com/p\n\ngo 1.12\n",
		"p.go":        "package p\n\nimport \"os\"\n\nfunc F() { os.Mkdir(\"a\", 755) } // want \"the file mode 755\"\n",
		"p.go.golden": "package p\n\nimport \"os\"\n\nfunc F() { os.Mkdir(\"a\", 0755) } // want \"the file mode 755\"\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleDecimalFileMode: true}})
	applyFixes(t, analyzertest.Run(t, dir, a, ".")[0])
	if got, want := read(t, filepath.Join(dir, "p.go")), read(t, filepath.Join(dir, "p.go.golden")); !bytes.Equal(got, want) {
		t.Errorf("ApplyFixes gives a different text than the golden file:\n%s", got)
	}
}

// TestNoFixInOtherSource checks that a file from a different source, such as the output of cgo, has no fix.
func TestNoFixInOtherSource(t *testing.T) {
	t.Parallel()
	dir := analyzertest.WriteFiles(t, map[string]string{
		"p/p.go": `package p

import "os"

//line p.y:100
func F() { os.Mkdir("a", 755) }
`,
	})
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleDecimalFileMode: true}})
	found := 0
	// The comments cannot name a line of p.y, so the test ignores the errors.
	for _, r := range analyzertest.Run(ignoreErrors{}, dir, a, "p") {
		for _, d := range r.Diagnostics {
			found++
			if len(d.SuggestedFixes) > 0 {
				t.Error("a finding in p.y has a fix")
			}
		}
	}
	if found != 1 {
		t.Errorf("got %d findings, want 1", found)
	}
}
