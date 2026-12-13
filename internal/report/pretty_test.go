package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ryanfowler/gotcha/internal/tty"
)

// prettySample writes a source file and returns a report with two
// findings in it. The first has a title, an evidence chain through two
// calls, and a fix. The second has no title and no evidence.
func prettySample(t *testing.T) (*Report, string) {
	t.Helper()
	root := t.TempDir()
	file := filepath.Join(root, "store", "store.go")
	source := `package store

func (s *Store) fill() {
	s.set()
}

func (s *Store) set() { s.n = 1 }

func (s *Store) Peek() int {
	go run(s.fill)
	wait()
	return s.n
}

func run(f func()) { f() }
`
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	fix := strings.Index(source, "return s.n") + len("return ")
	return NewReport([]Finding{
		{
			Rule: RuleGoroutineRace, Severity: SeverityError, Title: "data race on s.n",
			Message: "s.n is read here and written in the goroutine",
			File:    file, Line: 12, Column: 11,
			Evidence: []EvidenceStep{
				{File: file, Line: 10, Column: 2, Label: "goroutine starts"},
				{File: file, Line: 15, Column: 23, Label: "call in the goroutine", Kind: StepCall},
				{File: file, Line: 4, Column: 7, Label: "call in the goroutine", Kind: StepCall},
				{File: file, Line: 7, Column: 27, Label: "written in the goroutine", Kind: StepConflict},
				{File: file, Line: 12, Column: 11, Label: "read after the goroutine starts", Kind: StepConflict},
			},
			Fixes: []SuggestedFix{{Message: "Hold the mutex", Edits: []TextEdit{
				{File: file, Start: fix, End: fix + len("s.n"), NewText: "s.get()"},
			}}},
		},
		{
			Rule: RuleMixedAtomic, Severity: SeverityWarning, Message: "plain access",
			File: file, Line: 3, Column: 1,
		},
	}, nil, root), root
}

func TestPretty(t *testing.T) {
	rep, root := prettySample(t)
	var buf bytes.Buffer
	opts := PrettyOptions{Dir: root, Packages: 3, Elapsed: 1234 * time.Millisecond, Accepted: 2, Filtered: 1}
	if err := rep.WritePretty(&buf, opts); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	help, _ := LookupRule(RuleGoroutineRace)
	for _, want := range []string{
		// The title replaces the message. The code is in the order of
		// the events: the function of the goroutine comes after its
		// start. Lines near each other come with the lines between
		// them. A chain of calls is one line below the step that it
		// leads to.
		"error[goroutine-race]: data race on s.n\n" +
			"    ╭─ store/store.go:12:11 · in Store.Peek · 1 of 2\n" +
			" 10 │ go run(s.fill)\n" +
			"    │ ^^ 1. goroutine starts\n" +
			" 11 │ wait()\n" +
			" 12 │ return s.n\n" +
			"    │          ^ 3. read after the goroutine starts\n" +
			"    ┆\n" +
			"  7 │ func (s *Store) set() { s.n = 1 }\n" +
			"    │                           ^ 2. written in the goroutine\n" +
			"    │                           ↳ through f (line 15) → s.set (line 4)\n" +
			"    ├─ help: " + tty.Wrap(help.Help, prettyDefWidth-13)[0] + "\n" +
			"    │        ",
		"    ├─ fix: Hold the mutex; run \"gotcha check -fix\" to apply it\n" +
			"    │       - return s.n\n" +
			"    │       + return s.get()\n" +
			"    ╰─ ignore: //gotcha:ignore goroutine-race <reason>\n",
		// Without a title, the message is the headline.
		"warning[mixed-atomic-access]: plain access\n" +
			"    ╭─ store/store.go:3:1 · in Store.fill · 2 of 2\n" +
			"  3 │ func (s *Store) fill() {\n" +
			"    │ ^^^^\n" +
			"    ├─ help: ",
		strings.Repeat("─", prettyDefWidth) + "\n" +
			"✖ 2 findings (1 error, 1 warning) in 1 file · 3 packages · 1.2s\n" +
			"\n" +
			"  1  goroutine-race\n" +
			"  1  mixed-atomic-access\n" +
			"\n" +
			"  not shown: 2 findings accepted by the baseline · 1 finding outside the\n" +
			"             selected files\n" +
			"  tip: 1 finding has an automatic fix; run \"gotcha check -fix\"\n" +
			"  tip: \"gotcha explain <rule>\" describes a rule and how to ignore a finding\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the output does not contain:\n%s\noutput:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b[") {
		t.Errorf("the output has colors without the Color option:\n%q", got)
	}

	buf.Reset()
	opts.Color = true
	if err := rep.WritePretty(&buf, opts); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\x1b[1;31merror\x1b[0m",
		"return s.\x1b[1mn\x1b[0m\n",                     // the token of the step is bold
		"\x1b[1;34m^^ 1. goroutine starts\x1b[0m",        // context is blue
		"\x1b[1;31m^ 2. written in the goroutine\x1b[0m", // both accesses of the race are red
		"\x1b[1;31m^ 3. read after the goroutine starts\x1b[0m",
		"\x1b[2mwait()\x1b[0m", // a line without a step is dim
		"\x1b[1;32m+ return s.get()\x1b[0m",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("the output with colors does not contain %q:\n%q", want, buf.String())
		}
	}
}

// The second finding of a rule has no help text, and a far line is
// after a gap.
func TestPrettyRepeat(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "a.go")
	if err := os.WriteFile(file, []byte("package a\n\nvar x int\n\n\n\n\n\nvar y int\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	finding := Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, Message: "m", File: file, Line: 9, Column: 5,
		Evidence: []EvidenceStep{{File: file, Line: 3, Column: 5, Label: "first"}, {File: file, Line: 9, Column: 5, Label: "second"}},
	}
	var buf bytes.Buffer
	if err := NewReport([]Finding{finding, finding}, nil, root).WritePretty(&buf, PrettyOptions{Dir: root}); err != nil {
		t.Fatal(err)
	}
	want := "error[goroutine-race]: m\n" +
		"    ╭─ a.go:9:5 · 2 of 2\n" +
		"  3 │ var x int\n" +
		"    │     ^ 1. first\n" +
		"    ┆\n" +
		"  9 │ var y int\n" +
		"    │     ^ 2. second\n" +
		"    ╰─\n"
	if !strings.Contains(buf.String(), want) {
		t.Errorf("the output does not contain:\n%s\noutput:\n%s", want, buf.String())
	}
}

// The paragraphs wrap at the width of the terminal, and a long source
// line is cut there.
func TestPrettyWidth(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "long.go")
	if err := os.WriteFile(file, []byte("x := 1 // "+strings.Repeat("long ", 40)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep := NewReport([]Finding{{
		Rule: RuleGoroutineRace, Severity: SeverityError, File: file, Line: 1, Column: 1,
		Message: strings.Repeat("word ", 30),
	}}, nil, root)
	var buf bytes.Buffer
	if err := rep.WritePretty(&buf, PrettyOptions{Dir: root, Width: 50}); err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(buf.String()) {
		if n := len([]rune(strings.TrimRight(line, "\n"))); n > 50 {
			t.Errorf("a line has %d columns, want 50 at most: %q", n, line)
		}
	}
	if !strings.Contains(buf.String(), "…\n") {
		t.Errorf("the long source line is not cut:\n%s", buf.String())
	}
}

// Without source lines, each step names its position.
func TestPrettyNoSource(t *testing.T) {
	rep, root := prettySample(t)
	for name, opts := range map[string]PrettyOptions{
		"option":       {Dir: root, NoSource: true},
		"missing file": {Dir: root},
	} {
		if name == "missing file" {
			if err := os.RemoveAll(filepath.Join(root, "store")); err != nil {
				t.Fatal(err)
			}
		}
		var buf bytes.Buffer
		if err := rep.WritePretty(&buf, opts); err != nil {
			t.Fatal(err)
		}
		want := "    │ line 10:2: 1. goroutine starts\n" +
			"    │ line 7:27: 2. written in the goroutine\n" +
			"    │ ↳ through the call at line 15 → the call at line 4\n" +
			"    │ line 12:11: 3. read after the goroutine starts\n"
		if got := buf.String(); !strings.Contains(got, want) || strings.Contains(got, "return s.n") {
			t.Errorf("%s: the output does not contain:\n%s\noutput:\n%s", name, want, got)
		}
	}
}

func TestPrettyClean(t *testing.T) {
	var buf bytes.Buffer
	if err := NewReport(nil, nil, "").WritePretty(&buf, PrettyOptions{Packages: 1, Accepted: 4}); err != nil {
		t.Fatal(err)
	}
	want := "✔ no findings · 1 package\n\n  not shown: 4 findings accepted by the baseline\n"
	if got := buf.String(); got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

func TestTabs(t *testing.T) {
	if got := expandTabs("\ta\tbcde\tf"); got != "    a   bcde    f" {
		t.Errorf("expandTabs = %q", got)
	}
}
