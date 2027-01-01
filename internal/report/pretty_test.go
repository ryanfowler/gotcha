package report

import (
	"bytes"
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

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
	return NewReport(analyzed(t, []Finding{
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
	}...), nil, root), root
}

func TestPretty(t *testing.T) {
	rep, root := prettySample(t)
	var buf bytes.Buffer
	opts := PrettyOptions{Dir: root, Packages: 3, Elapsed: 1234 * time.Millisecond, Accepted: 2, Filtered: 1}
	if err := rep.WritePretty(&buf, opts); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	atomic, _ := LookupRule(RuleMixedAtomic)
	for _, want := range []string{
		// The title replaces the message. The scope of the finding comes
		// first, because the first event is there. Its lines are in the
		// order of the file, and only a gap of more than one line has a
		// sign. A chain of calls is below the step that it leads to.
		"error    goroutine-race\n" +
			"  data race on s.n\n" +
			"  store/store.go:12:11 in Store.Peek\n" +
			"\n" +
			"  10 │ go run(s.fill)\n" +
			"     │ ~~ 1 goroutine starts\n" +
			"  11 │ wait()\n" +
			"  12 │ return s.n\n" +
			"     │          ^ 3 read after the goroutine starts\n" +
			"\n" +
			"  store/store.go:7 in Store.set\n" +
			"   7 │ func (s *Store) set() { s.n = 1 }\n" +
			"     │                           ^ 2 written in the goroutine\n" +
			"     │                           ↳ through f (line 15) → s.set (line 4)\n" +
			"\n" +
			"  fix  Hold the mutex; run \"gotcha --fix\" to apply it\n" +
			"       12 - return s.n\n" +
			"       12 + return s.get()\n" +
			"\n" + strings.Repeat("─", prettyDefWidth) + "\n",
		// Without a title, the message is the headline. Without an
		// automatic fix, the rule tells how to correct the code.
		"warning  mixed-atomic-access\n" +
			"  plain access\n" +
			"  store/store.go:3:1 in Store.fill\n" +
			"\n" +
			"   3 │ func (s *Store) fill() {\n" +
			"     │ ^^^^\n" +
			"\n" +
			"  fix  " + strings.Join(tty.Wrap(atomic.Fix, prettyDefWidth-7), "\n       ") + "\n" +
			// The errors come last. Two empty lines separate the findings.
			"\n\nerror    ",
		strings.Repeat("─", prettyDefWidth) + "\n" +
			"✖ 2 findings (1 error, 1 warning) in 1 file · 3 packages · 1.2s\n" +
			"\n" +
			"  1  error    goroutine-race       Variable shared between goroutines without s…\n" +
			"  1  warning  mixed-atomic-access  Struct field accessed both with and without …\n" +
			"\n" +
			"  not shown: 2 findings accepted by the baseline · 1 finding outside the\n" +
			"             selected files\n" +
			"  tip: 1 finding has an automatic fix; run \"gotcha --fix\"\n" +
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
		"\x1b[1;31merror\x1b[0m    \x1b[1;36mgoroutine-race\x1b[0m\n",
		"  \x1b[1mdata race on s.n\x1b[0m\n",
		"\x1b[1;34mgo\x1b[0m run(s.fill)\n",             // an expression has the color of its mark
		"return s.\x1b[1;31mn\x1b[0m\n",                 // and the other code has no color
		"\x1b[1;34m~~ 1 goroutine starts\x1b[0m",        // context is blue with ~
		"\x1b[1;31m^ 2 written in the goroutine\x1b[0m", // both accesses of the race are red with ^
		"\x1b[1;31m^ 3 read after the goroutine starts\x1b[0m",
		"\x1b[2mwait()\x1b[0m", // a line without a step is dim
		"\x1b[2m12 \x1b[0m\x1b[1;32m+ return s.get()\x1b[0m",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("the output with colors does not contain %q:\n%q", want, buf.String())
		}
	}
}

// writeSource writes src to name under root and returns its path.
func writeSource(t *testing.T, root, name, src string) string {
	t.Helper()
	file := filepath.Join(root, name)
	if err := os.WriteFile(file, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return file
}

// analyzed gives each edit of the findings the hash of its file, as the driver does.
func analyzed(t *testing.T, findings ...Finding) []Finding {
	t.Helper()
	for _, f := range findings {
		for _, fix := range f.Fixes {
			for i, e := range fix.Edits {
				text, err := os.ReadFile(e.File)
				if err != nil {
					t.Fatal(err)
				}
				fix.Edits[i].FileHash = ContentHash(text)
			}
		}
	}
	return findings
}

// renderPretty renders findings with opts and returns the pretty output.
func renderPretty(t *testing.T, root string, opts PrettyOptions, findings ...Finding) string {
	t.Helper()
	var buf bytes.Buffer
	if err := NewReport(analyzed(t, findings...), nil, root).WritePretty(&buf, opts); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// checkWidth fails t if any line in out is wider than columns runes.
func checkWidth(t *testing.T, out string, columns int) {
	t.Helper()
	for line := range strings.Lines(out) {
		if n := len([]rune(strings.TrimRight(line, "\n"))); n > columns {
			t.Errorf("a line has %d columns, want %d at most: %q", n, columns, line)
		}
	}
}

// The second finding with the same trigger or the same general fix does not
// repeat it, but it has its assumptions.
func TestPrettyRepeat(t *testing.T) {
	root := t.TempDir()
	file := writeSource(t, root, "a.go", "package a\n\nvar x int\n\n\n\n\n\nvar y int\n")
	finding := Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, Message: "m", File: file, Line: 9, Column: 5,
		Evidence: []EvidenceStep{{File: file, Line: 3, Column: 5, Label: "first"}, {File: file, Line: 9, Column: 5, Label: "second"}},
		Impact: Impact{Confidence: ConfidenceLikely, Consequence: ConsequenceWrong, Exposure: ExposureLibrary,
			Trigger: "It runs.", Assumptions: []string{"It can."}},
	}
	other := finding
	other.Trigger = "It stops."
	got := renderPretty(t, root, PrettyOptions{Dir: root}, finding, finding, other)
	head := "error    goroutine-race · likely · wrong result in library code\n" +
		"  m\n" +
		"  a.go:9:5\n" +
		"\n" +
		"   3 │ var x int\n" +
		"     │     ~ 1 first\n" +
		"     ⋮\n" +
		"   9 │ var y int\n" +
		"     │     ^ 2 second\n" +
		"\n"
	info, _ := LookupRule(RuleGoroutineRace)
	fix := "  fix  " + strings.Join(tty.Wrap(info.Fix, prettyDefWidth-7), "\n       ") + "\n"
	const assumption, next = "  if   It can.\n", "\n\nerror    "
	for _, want := range []string{
		head + "  why  It runs.\n" + assumption + fix + next,
		head + assumption + next,
		head + "  why  It stops.\n" + assumption + "\n───",
		"✖ 3 errors in 1 file · 0 proven\n",
	} {
		if strings.Count(got, want) != 1 {
			t.Errorf("the output does not contain one time:\n%s\noutput:\n%s", want, got)
		}
	}
}

// A sequence of three or more steps with one label becomes one step. The step
// at the position of the finding stays.
func TestPrettyCollapse(t *testing.T) {
	root := t.TempDir()
	file := writeSource(t, root, "a.go", "package a\n\nvar a int\nvar b int\nvar c int\nvar d int\n")
	step := func(line int, label string) EvidenceStep {
		return EvidenceStep{File: file, Line: line, Column: 5, Label: label, Kind: StepConflict}
	}
	for _, test := range []struct {
		steps []EvidenceStep
		want  string
	}{
		{[]EvidenceStep{step(3, "used"), step(4, "used"), step(5, "used"), step(6, "end")},
			"   4 │ var b int\n     │     ^ 1 used\n     │     + 2 more: line 3, line 5\n   5 │ var c int\n   6 │ var d int\n     │     ^ 2 end\n"},
		{[]EvidenceStep{step(3, "locked"), step(4, "locked")},
			"   3 │ var a int\n     │     ^ 1 locked\n   4 │ var b int\n     │     ^ 2 locked\n"},
	} {
		f := Finding{Rule: RuleGoroutineRace, Severity: SeverityError, Message: "m", File: file, Line: 4, Column: 5, Evidence: test.steps}
		got := renderPretty(t, root, PrettyOptions{Dir: root}, f)
		if !strings.Contains(got, test.want) {
			t.Errorf("the output does not contain:\n%s\noutput:\n%s", test.want, got)
		}
	}
}

// A return statement shows the condition of its block.
func TestPrettyOpener(t *testing.T) {
	root := t.TempDir()
	src := "package a\n\nfunc f() error {\n\tif bad() {\n\t\tlog()\n\t\tlog()\n\n\t\treturn err\n\t}\n\treturn nil\n}\n"
	file := writeSource(t, root, "a.go", src)
	for line, want := range map[int]string{
		8:  "   4 │ if bad() {\n     ⋮\n   8 │     return err\n     │     ^^^^^^\n",
		10: "in f\n\n  10 │ return nil\n     │ ^^^^^^\n",
	} {
		column := 3
		if line == 10 {
			column = 2
		}
		f := Finding{Rule: RuleGoroutineRace, Severity: SeverityError, Message: "m", File: file, Line: line, Column: column}
		got := renderPretty(t, root, PrettyOptions{Dir: root}, f)
		if !strings.Contains(got, want) {
			t.Errorf("the output does not contain:\n%s\noutput:\n%s", want, got)
		}
	}
}

func TestExpression(t *testing.T) {
	for _, test := range []struct{ text, at, want string }{
		{"x, err := os.Open(name)", "(", "os.Open"},
		{"a.b(c)[0].d(e)", "(e", "a.b(c)[0].d"},
		{"l.idx[p][q[0]] = v", "[q", "l.idx[p][q[0]]"},
		{"x := (a + b)", "(", "("},
		{"m := []int{1}", "[", "["},
		{"s.count++", "count", "count"},
		{"a := b", ":=", ":="},
		{`f("hé", 1)`, `"`, `"hé"`},
		{"return", "return", "return"},
		{`v = m["]"] + 1`, "[", `m["]"]`},
		{`f(")", '\'').g(x)`, "(x", `f(")", '\'').g`},
		{")(", "(", ")("[1:]},
	} {
		at := len([]rune(test.text[:strings.Index(test.text, test.at)]))
		start, end := expression([]rune(test.text), at)
		if got := string([]rune(test.text)[start:end]); got != test.want {
			t.Errorf("expression(%q, %d) = %q, want %q", test.text, at, got, test.want)
		}
	}
	if start, end := expression([]rune("x"), 4); start != 1 || end != 2 {
		t.Errorf("a position after the line gives %d, %d", start, end)
	}
}

// The heading does not name a function that ends before the line.
func TestPrettyScope(t *testing.T) {
	for _, src := range []string{
		"package p\r\n\r\nfunc set() { x = 1 }\r\n\r\nvar x = 0\r\n",
		"package p\n\nfunc set() { x = 1 } // {\n\nvar x = 0\n",
		"package p\nfunc set() {\n}\n\nvar x = 0\n",
	} {
		root := t.TempDir()
		file := writeSource(t, root, "a.go", src)
		f := Finding{Rule: RuleGoroutineRace, Severity: SeverityError, Message: "m", File: file, Line: 5, Column: 5}
		got := renderPretty(t, root, PrettyOptions{Dir: root}, f)
		if want := "  a.go:5:5\n\n   5 │ var x = 0\n     │     ^\n"; !strings.Contains(got, want) {
			t.Errorf("%q: the output does not contain:\n%s\noutput:\n%s", src, want, got)
		}
	}
}

// A position that is not in the file, or not in its line, does not hide the
// line or the position.
func TestPrettyWrongPosition(t *testing.T) {
	for src, want := range map[string]string{
		"": "a.go:1:160\n\n   1 │\n     │ ^\n",
		strings.Repeat("a", 60) + strings.Repeat(" ", 100) + "\n": "aaa\n     │",
	} {
		root := t.TempDir()
		file := writeSource(t, root, "a.go", src)
		f := Finding{Rule: RuleGoroutineRace, Severity: SeverityError, Message: "m", File: file, Line: 1, Column: 160}
		got := renderPretty(t, root, PrettyOptions{Dir: root, Width: 50}, f)
		if !strings.Contains(got, want) {
			t.Errorf("%q: the output does not contain:\n%s\noutput:\n%s", src, want, got)
		}
	}
}

// A mark far to the right stays visible on a narrow terminal.
func TestPrettyFarMark(t *testing.T) {
	root := t.TempDir()
	src := "package a\n\nvar x = " + strings.Repeat("a + ", 30) + "target + " + strings.Repeat("b + ", 30) + "c\n"
	file := writeSource(t, root, "a.go", src)
	f := Finding{Rule: RuleGoroutineRace, Severity: SeverityError, Message: "m", File: file, Line: 3, Column: 9 + 30*4}
	got := renderPretty(t, root, PrettyOptions{Dir: root, Width: 50}, f)
	lines := strings.Split(got, "\n")
	code, under := []rune(lines[4]), []rune(lines[5])
	at := strings.Index(string(under[7:]), "^^^^^^") + 7
	if len(code) > 50 || len(under) > 50 || len(under) < at+6 || string(code[at:at+6]) != "target" || !strings.Contains(string(code), "│ …") {
		t.Errorf("the mark is not visible:\n%s", got)
	}
}

// The paragraphs wrap at the width of the terminal, and a long source
// line is cut there.
func TestPrettyWidth(t *testing.T) {
	root := t.TempDir()
	file := writeSource(t, root, "long.go", "x := 1 // "+strings.Repeat("long ", 40)+"\n")
	got := renderPretty(t, root, PrettyOptions{Dir: root, Width: 50}, Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, File: file, Line: 1, Column: 1,
		Message: strings.Repeat("word ", 30),
	})
	checkWidth(t, got, 50)
	if !strings.Contains(got, "…\n") {
		t.Errorf("the long source line is not cut:\n%s", got)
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
		want := "  line 10:2: 1 goroutine starts\n" +
			"  line 7:27: 2 written in the goroutine\n" +
			"  ↳ through the call at line 15 → the call at line 4\n" +
			"  line 12:11: 3 read after the goroutine starts\n"
		if got := buf.String(); !strings.Contains(got, want) || strings.Contains(got, "return s.n") {
			t.Errorf("%s: the output does not contain:\n%s\noutput:\n%s", name, want, got)
		}
	}
}

func TestPrettyClean(t *testing.T) {
	got := renderPretty(t, "", PrettyOptions{Packages: 1, Accepted: 4})
	want := "✔ no findings · 1 package\n\n  not shown: 4 findings accepted by the baseline\n"
	if got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

func TestTabs(t *testing.T) {
	for text, want := range map[string]string{
		"\ta\tbcde\tf": "    a   bcde    f",
		"日\tx":         "日  x",
		"\u202e\tx":    "\uFFFD   x", // the shown character uses a column
	} {
		if got := expandTabs(text); got != want {
			t.Errorf("expandTabs(%q) = %q, want %q", text, got, want)
		}
	}
}

func TestPrettyAnnotationWrapping(t *testing.T) {
	root := t.TempDir()
	file := writeSource(t, root, "wrap.go", "package p\n\nfunc f() { veryLongIdentifierName := target }\n")
	got := renderPretty(t, root, PrettyOptions{Dir: root, Width: 55}, Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, File: file, Line: 3, Column: 40,
		Title: "race",
		Evidence: []EvidenceStep{
			{File: file, Line: 3, Column: 40, Label: "read concurrently without synchronization", Kind: StepConflict},
		},
	})
	checkWidth(t, got, 55)
	if !strings.Contains(got, "read concurrently without synchronization") {
		t.Errorf("label missing from output:\n%s", got)
	}
}

func TestPrettyHyperlinks(t *testing.T) {
	root := t.TempDir()
	file := writeSource(t, root, "s.go", "package p\n\nvar x = \"hi\" // note\n")
	got := renderPretty(t, root, PrettyOptions{Dir: root, Color: true, Hyperlinks: true}, Finding{
		Rule: RuleUnlockedFieldAccess, Severity: SeverityWarning, File: file, Line: 3, Column: 5,
		Message: "unlocked", Struct: "Store",
	})
	for _, want := range []string{
		"\x1b]8;;" + tty.FileURL(file) + "\x1b\\s.go:3:5\x1b]8;;\x1b\\",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q:\n%q", want, got)
		}
	}
}

func TestPrettyMultilineDiffIndentation(t *testing.T) {
	root := t.TempDir()
	src := "package p\n\nfunc f() {\n\tx()\n}\n"
	file := writeSource(t, root, "fix.go", src)
	start := strings.Index(src, "\tx()")
	end := start + len("\tx()")
	got := renderPretty(t, root, PrettyOptions{Dir: root}, Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, File: file, Line: 4, Column: 2,
		Message: "race",
		Fixes: []SuggestedFix{{
			Message: "Guard call",
			Edits:   []TextEdit{{File: file, Start: start, End: end, NewText: "\tif ok {\n\t\tx()\n\t}"}},
		}},
	})
	want := "       4 - x()\n       4 + if ok {\n       5 +     x()\n       6 + }\n"
	if !strings.Contains(got, want) {
		t.Errorf("diff did not preserve indentation or line numbers:\nwant:\n%s\ngot:\n%s", want, got)
	}
}

func TestPrettyDeepIndentAndTwoScopes(t *testing.T) {
	root := t.TempDir()
	// The marked token of a line with a deep indentation must stay visible on
	// a narrow terminal.
	deepSrc := "package p\n\nfunc f() {\n" + strings.Repeat("\t", 9) + "x(1)\n}\n"
	deepFile := writeSource(t, root, "deep.go", deepSrc)
	got := renderPretty(t, root, PrettyOptions{Dir: root, Width: 40}, Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, File: deepFile, Line: 4, Column: 10,
		Title: "race",
	})
	checkWidth(t, got, 40)
	if !strings.Contains(got, "   4 │ x(1)\n") {
		t.Errorf("expected deeply indented line to be dedented:\n%s", got)
	}

	// Each function has its own part, also if the lines are near.
	adjSrc := "package p\n\nfunc a() {\n\tx = 1\n}\nfunc b() {\n\ty = 2\n}\n"
	adjFile := writeSource(t, root, "adj.go", adjSrc)
	got = renderPretty(t, root, PrettyOptions{Dir: root}, Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, File: adjFile, Line: 7, Column: 2,
		Title: "race",
		Evidence: []EvidenceStep{
			{File: adjFile, Line: 4, Column: 2, Label: "first", Kind: StepConflict},
			{File: adjFile, Line: 7, Column: 2, Label: "second", Kind: StepConflict},
		},
	})
	if !strings.Contains(got, "  adj.go:4 in a\n   4 │ x = 1\n     │ ^ 1 first\n\n  in b\n   7 │ y = 2\n") {
		t.Errorf("no heading for the second function:\n%s", got)
	}
}

func TestPrettyMultiEditDiffAndTruncation(t *testing.T) {
	root := t.TempDir()
	src := "package p\n\nfunc f() {\n\ta()\n\tb()\n\tc()\n}\n"
	file := writeSource(t, root, "multi.go", src)
	aPos := strings.Index(src, "\ta()")
	cPos := strings.Index(src, "\tc()")
	got := renderPretty(t, root, PrettyOptions{Dir: root}, Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, File: file, Line: 4, Column: 2,
		Message: "race",
		Fixes: []SuggestedFix{{
			Message: "Two edits",
			Edits: []TextEdit{
				{File: file, Start: aPos, End: aPos + len("\ta()"), NewText: "\ta1()\n\ta2()\n\ta3()"},
				{File: file, Start: cPos, End: cPos + len("\tc()"), NewText: "\tc1()\n\tc2()\n\tc3()\n\tc4()"},
			},
		}},
	})
	// Second edit starts at old line 6, which shifted by +2 to new line 8.
	for _, want := range []string{
		"       4 - a()\n",
		"       4 + a1()\n",
		"       5 + a2()\n",
		"       6 + a3()\n",
		"       6 - c()\n",
		"       8 + c1()\n",
		"      10 + c3()\n",
		"… and 1 more line\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("multi-edit diff missing %q:\n%s", want, got)
		}
	}
}

func TestPrettyInlineWrapViaAndNonASCII(t *testing.T) {
	root := t.TempDir()
	fileA := writeSource(t, root, "a.go", "package p\n\nfunc f() { café := \"héllo\" // naïve }\n")
	fileB := writeSource(t, root, "b.go", "package p\n\nfunc helper() { otherCall() }\n")
	got := renderPretty(t, root, PrettyOptions{Dir: root, Width: 55, Color: true, Hyperlinks: true}, Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, File: fileA, Line: 3, Column: 12,
		Title: "race",
		Evidence: []EvidenceStep{
			{File: fileB, Line: 3, Column: 26, Label: "call", Kind: StepCall},
			{File: fileB, Line: 3, Column: 17, Label: "written in another goroutine with a long explanation", Kind: StepConflict},
			{File: fileA, Line: 3, Column: 12, Label: "read concurrently in main goroutine here", Kind: StepConflict},
		},
	})
	for _, want := range []string{
		"\x1b]8;;" + tty.FileURL(fileB) + "\x1b\\b.go:3\x1b]8;;\x1b\\", // secondary file link
		"\x1b[1;31mcafé\x1b[0m", // the complete non-ASCII identifier has the color
		"↳ through",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q:\n%q", want, got)
		}
	}
}

func TestDeclaredFunc(t *testing.T) {
	for line, want := range map[string]string{
		"func Sum(a int) int {": "Sum", "func Map[K, V any](m map[K]V) {": "Map", "func (s *Store) Peek() {": "Store.Peek",
		"func (Store) Peek() {": "Store.Peek", "func (*Pair[K, V]) Swap() {": "Pair.Swap", "func (p Pair[K, V]) Swap() {": "Pair.Swap",
		"var f = func() {": "", "func (": "", "": "",
	} {
		if got := declaredFunc(line); got != want {
			t.Errorf("declaredFunc(%q) = %q, want %q", line, got, want)
		}
	}
}

func TestMissingFileLineOne(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "gone.go")

	cols := make(sourceColumns)
	for i := range 2 {
		if text, ok := cols.line(missing, 1); ok || text != "" {
			t.Fatalf("call %d: sourceColumns.line(missing, 1) = (%q, %t), want (\"\", false)", i+1, text, ok)
		}
	}
	// An unreadable path (a directory) also reports unavailable on line 1.
	if text, ok := cols.line(root, 1); ok || text != "" {
		t.Fatalf("sourceColumns.line(dir, 1) = (%q, %t), want (\"\", false)", text, ok)
	}

	got := renderPretty(t, root, PrettyOptions{Dir: root}, Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, Message: "race on line 1",
		File: missing, Line: 1, Column: 5,
		Evidence: []EvidenceStep{
			{File: missing, Line: 1, Column: 5, Label: "access on line 1", Kind: StepConflict},
		},
	})
	want := "  line 1:5: access on line 1\n"
	if !strings.Contains(got, want) {
		t.Errorf("WritePretty missing no-source fallback %q:\n%s", want, got)
	}
	if strings.Contains(got, " 1 │") {
		t.Errorf("WritePretty rendered empty source box for missing file:\n%s", got)
	}
}

func TestWidthOf(t *testing.T) {
	paint := tty.Painter(true)
	for text, want := range map[string]int{
		"":                                       0,
		"naïve":                                  5,
		paint.Paint(tty.Red, "ab") + "c":         3,
		paint.Link("file:///tmp/m.go", "m.go:1"): 6,
		"in " + paint.Link("file:///m.go", paint.Paint(tty.Dim, "m.go")) + "!": 8,
	} {
		if got := widthOf(text); got != want {
			t.Errorf("widthOf(%q) = %d, want %d", text, got, want)
		}
	}
}

// The new line numbers of a fix do not depend on the order of its edits.
func TestPrettyDiffOrder(t *testing.T) {
	const src = "package p\n\nfunc f() {\n\ta()\n\tb()\n}\n"
	file := writeSource(t, t.TempDir(), "a.go", src)
	a, b := strings.Index(src, "a()"), strings.Index(src, "b()")
	fix := SuggestedFix{Edits: []TextEdit{
		{File: file, Start: b, End: b + 3, NewText: "b2()"},
		{File: file, Start: a, End: a + 3, NewText: "a1()\n\ta2()"},
	}}
	analyzed(t, Finding{Fixes: []SuggestedFix{fix}})
	p := &pretty{sources: make(sourceColumns)}
	got := p.diff(fix)
	want := []string{"4 - a()", "4 + a1()", "5 + a2()", "5 - b()", "6 + b2()"}
	if !slices.Equal(got, want) {
		t.Errorf("diff = %q, want %q", got, want)
	}
	if fix.Edits[0].Start != b {
		t.Error("diff changed the order of the edits in the finding")
	}
	// The source that the output shows and the source of the diff are the same.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if got := p.diff(fix); !slices.Equal(got, want) {
		t.Errorf("diff reads the file again: %q", got)
	}
}

// Multiple edits on one line must produce one combined diff pair.
func TestPrettyDiffSameLine(t *testing.T) {
	const src = "package p\n\nimport \"bytes\"\n\nfunc Strip(b []byte) []byte {\n\treturn bytes.TrimLeft(b, \"https://\")\n}\n"
	file := writeSource(t, t.TempDir(), "a.go", src)
	fn := strings.Index(src, "TrimLeft")
	arg := strings.Index(src, "\"https://\"")
	argEnd := arg + len("\"https://\"")
	fix := SuggestedFix{Edits: []TextEdit{
		{File: file, Start: fn, End: fn + len("TrimLeft"), NewText: "TrimPrefix"},
		{File: file, Start: arg, End: arg, NewText: "[]byte("},
		{File: file, Start: argEnd, End: argEnd, NewText: ")"},
	}}
	analyzed(t, Finding{Fixes: []SuggestedFix{fix}})
	p := &pretty{sources: make(sourceColumns)}
	got := p.diff(fix)
	want := []string{
		`6 - return bytes.TrimLeft(b, "https://")`,
		`6 + return bytes.TrimPrefix(b, []byte("https://"))`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("diff = %q, want %q", got, want)
	}
}

// Only a finding without assumptions stands out, and the color of the
// confidence is not the color of a warning.
func TestPrettyConfidence(t *testing.T) {
	for confidence, want := range map[string]string{
		ConfidenceProven: "\x1b[2m · \x1b[0m\x1b[1mproven\x1b[0m\x1b[2m · ",
		ConfidenceLikely: "\x1b[2m · \x1b[0m\x1b[2mlikely\x1b[0m\x1b[2m · ",
	} {
		got := renderPretty(t, "", PrettyOptions{Color: true}, Finding{
			Rule: RuleGoroutineRace, Severity: SeverityWarning, Message: "m", File: "a.go", Line: 1, Column: 1,
			Impact: Impact{Confidence: confidence, Consequence: ConsequenceWrong},
		})
		if !strings.Contains(got, want) {
			t.Errorf("%s: the output does not contain %q:\n%q", confidence, want, got)
		}
	}
}

// The impact goes below the rule if the terminal is too narrow for it.
func TestPrettyHeadlineWidth(t *testing.T) {
	f := Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, Message: "m", File: "a.go", Line: 1, Column: 1,
		Impact: Impact{Confidence: ConfidenceLikely, Consequence: ConsequenceWrong, Exposure: ExposureLibrary},
	}
	for width, want := range map[int]string{
		63: "error    goroutine-race · likely · wrong result in library code\n  m\n",
		62: "error    goroutine-race\n         likely · wrong result in library code\n  m\n",
		40: "error    goroutine-race\n         likely · wrong result in\n         library code\n  m\n",
	} {
		got := renderPretty(t, "", PrettyOptions{Width: width}, f)
		if !strings.HasPrefix(got, want) {
			t.Errorf("width %d: the output does not start with:\n%s\noutput:\n%s", width, want, got)
		}
	}
}

// An automatic fix is about one finding, so each finding shows it. The general
// fix of the rule appears with the first finding that has no automatic fix.
func TestPrettyRepeatedFix(t *testing.T) {
	root := t.TempDir()
	file := writeSource(t, root, "a.go", "package a\n\nvar x int\n")
	general := Finding{Rule: RuleGoroutineRace, Severity: SeverityError, Message: "m", File: file, Line: 3, Column: 5}
	automatic := general
	automatic.Fixes = []SuggestedFix{{Message: "Rename it", Edits: []TextEdit{{File: file, Start: 15, End: 16, NewText: "y"}}}}
	got := renderPretty(t, root, PrettyOptions{Dir: root}, automatic, general, automatic, general)
	info, _ := LookupRule(RuleGoroutineRace)
	for want, count := range map[string]int{
		"  fix  Rename it; run":                             2,
		"       3 + var y int\n":                            2,
		"  fix  " + tty.Wrap(info.Fix, prettyDefWidth-7)[0]: 1,
	} {
		if n := strings.Count(got, want); n != count {
			t.Errorf("the output contains %q %d times, want %d:\n%s", want, n, count, got)
		}
	}
}

// A trigger with the text of the general fix does not hide the fix.
func TestPrettySameNotes(t *testing.T) {
	info, _ := LookupRule(RuleGoroutineRace)
	got := renderPretty(t, "", PrettyOptions{}, Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, Message: "m", File: "a.go", Line: 1, Column: 1,
		Impact: Impact{Trigger: info.Fix},
	})
	if !strings.Contains(got, "  why  Hold") || !strings.Contains(got, "  fix  Hold") {
		t.Errorf("a note is not in the output:\n%s", got)
	}
}

// The packages and the time of the run stay on one line.
func TestPrettySummaryWrap(t *testing.T) {
	f := Finding{Rule: RuleGoroutineRace, Severity: SeverityWarning, Message: "m", File: "a.go", Line: 1, Column: 1}
	got := renderPretty(t, "", PrettyOptions{Width: 40, Packages: 529, Elapsed: 26300 * time.Millisecond}, f)
	if want := "✖ 1 warning in 1 file\n  529 packages · 26.3s\n"; !strings.Contains(got, want) {
		t.Errorf("the output does not contain:\n%s\noutput:\n%s", want, got)
	}
}

// The underline is below its expression if characters use two columns or none.
func TestPrettyWideCharacters(t *testing.T) {
	root := t.TempDir()
	line := "var 名前, target = \"e\u0301\", other // " + strings.Repeat("日本", 40)
	file := writeSource(t, root, "a.go", "package a\n\n"+line+"\n")
	at := func(text string) EvidenceStep {
		return EvidenceStep{File: file, Line: 3, Column: strings.Index(line, text) + 1, Label: "here"}
	}
	for _, width := range []int{0, 41, 50, 51} {
		got := renderPretty(t, root, PrettyOptions{Dir: root, Width: width}, Finding{
			Rule: RuleGoroutineRace, Severity: SeverityError, Message: "m", File: file, Line: 3, Column: 5,
			Evidence: []EvidenceStep{at("名前"), at("target"), at("other")},
		})
		for _, want := range []string{
			"     │     ^^^^ 1 here\n",
			"     │           ~~~~~~ 2 here\n",
			"     │                         ~~~~~",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("width %d: the output does not contain %q:\n%s", width, want, got)
			}
		}
		for shown := range strings.Lines(got) {
			if n := tty.Columns(strings.TrimRight(shown, "\n")); n > cmp.Or(width, prettyCut) {
				t.Errorf("width %d: a line has %d columns: %q", width, n, shown)
			}
		}
	}
}

// A mark after many wide characters stays visible on a narrow terminal.
func TestPrettyFarWideMark(t *testing.T) {
	root := t.TempDir()
	for _, pad := range []string{"", "a"} {
		line := "var x = \"" + pad + strings.Repeat("日本", 30) + "\" + target + \"" + strings.Repeat("語", 30) + "\""
		file := writeSource(t, root, "a.go", "package a\n\n"+line+"\n")
		got := renderPretty(t, root, PrettyOptions{Dir: root, Width: 50}, Finding{
			Rule: RuleGoroutineRace, Severity: SeverityError, Message: "m",
			File: file, Line: 3, Column: strings.Index(line, "target") + 1,
		})
		lines := strings.Split(got, "\n")
		code, under := lines[4], lines[5]
		before, _, found := strings.Cut(code, "target")
		mark, _, _ := strings.Cut(under, "^^^^^^")
		if !found || tty.Columns(before) != tty.Columns(mark) || tty.Columns(code) > 50 {
			t.Errorf("the mark is not below its expression:\n%s", got)
		}
	}
}

// The source, its names, and its path cannot control the terminal.
func TestPrettyControlCharacters(t *testing.T) {
	root := t.TempDir()
	src := "package a\n\nfunc f() {\n\tm[\"\x1b[41m\"].g(x) // \u202e\r\x07\u009b2J\n}\n"
	file := writeSource(t, root, "a\x1b[31m.go", src)
	finding := Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, Title: "race on m[\"\x1b[41m\"]", File: file, Line: 4, Column: 2,
		Evidence: []EvidenceStep{
			{File: file, Line: 4, Column: strings.Index(src, "(x)") - strings.Index(src, "\tm[") + 1, Label: "call", Kind: StepCall},
			{File: file, Line: 4, Column: 2, Label: "\x1b[41m written"},
		},
		Impact: Impact{Trigger: "\x1b[41m runs.", Assumptions: []string{"\x1b[41m"}},
		Fixes:  []SuggestedFix{{Message: "Remove \x1b", Edits: []TextEdit{{File: file, Start: 0, End: 7, NewText: "\x1b"}}}},
	}
	for _, noSource := range []bool{false, true} {
		got := renderPretty(t, root, PrettyOptions{Dir: root, NoSource: noSource}, finding)
		if i := strings.IndexFunc(got, func(r rune) bool { return r != '\n' && (unicode.IsControl(r) || r == '\u202e') }); i >= 0 {
			t.Errorf("a control character at %d of the output:\n%q", i, got)
		}
		if !noSource && !strings.Contains(got, "   4 │ m[\"\uFFFD[41m\"].g(x) // ") {
			t.Errorf("the source line is not in the output:\n%s", got)
		}
	}
}
