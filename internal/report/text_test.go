package report

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func renderText(t *testing.T, opts TextOptions, findings ...Finding) string {
	t.Helper()
	var buf bytes.Buffer
	if err := NewReport(analyzed(t, findings...), nil, opts.Dir).WriteText(&buf, opts); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestWriteTextEmpty(t *testing.T) {
	got := renderText(t, TextOptions{Accepted: 3, Filtered: 1, Unsure: 2, Unsupported: 4})
	if got != "" {
		t.Errorf("empty report must write nothing, got:\n%s", got)
	}
}

func TestWriteTextRich(t *testing.T) {
	rep, root := prettySample(t)
	// Give the first finding full impact metadata and the second a gap and assumptions.
	rep.Findings[0].Symbol = "(*Store).Peek"
	rep.Findings[0].Impact = Impact{
		Confidence:  ConfidenceProven,
		Consequence: ConsequenceWrong,
		Exposure:    ExposureRequest,
		Trigger:     "The goroutine writes s.n while Peek reads it.",
	}
	rep.Findings[1].Symbol = "(*Store).fill"
	rep.Findings[1].Impact = Impact{
		Confidence:  ConfidenceLikely,
		Consequence: ConsequenceWrong,
		Exposure:    ExposureLibrary,
		Assumptions: []string{"Another goroutine uses the same Store."},
		Gap:         &Gap{Step: GapRun, Detail: "gotcha knows no goroutine that runs Store.fill."},
	}

	var buf bytes.Buffer
	opts := TextOptions{Dir: root, Accepted: 2, Filtered: 1, Unsure: 3, Unsupported: 4}
	if err := rep.WriteText(&buf, opts); err != nil {
		t.Fatal(err)
	}
	got := buf.String()

	atomicRule, _ := LookupRule(RuleMixedAtomic)
	want := strings.Join([]string{
		"store/store.go:12:11: error: s.n is read here and written in the goroutine [goroutine-race]",
		"\timpact: proven | wrong-result | request-handler",
		"\tsymbol: (*Store).Peek",
		"\tstore/store.go:10:2: goroutine starts",
		"\tstore/store.go:7:27: written in the goroutine [conflict] (via f (line 15) -> s.set (line 4))",
		"\tstore/store.go:12:11: read after the goroutine starts [conflict]",
		"\twhy: The goroutine writes s.n while Peek reads it.",
		"\tfix: Hold the mutex (auto-fixable with \"gotcha --fix\")",
		"\t  12 - return s.n",
		"\t  12 + return s.get()",
		"",
		"store/store.go:3:1: warning: plain access [mixed-atomic-access]",
		"\timpact: likely | wrong-result | library",
		"\tsymbol: (*Store).fill",
		"\tif: Another goroutine uses the same Store.",
		"\tgap: gotcha knows no goroutine that runs Store.fill.",
		"\tfix: " + atomicRule.Fix,
		"",
		"summary: 2 findings (1 error, 1 warning) in 1 file | 1 proven | 1 auto-fixable with \"gotcha --fix\"",
		"rules: 1 goroutine-race, 1 mixed-atomic-access",
		"not shown: 2 findings accepted by baseline | 1 finding outside selected files | 3 findings without proof | 4 findings without support (--confidence=unsupported)",
		"hints: \"gotcha explain <rule>\" for details | \"//gotcha:ignore <rule> <reason>\" to suppress a false positive",
		"",
	}, "\n")
	if got != want {
		t.Errorf("WriteText mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestWriteTextPriorityOrder(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "a.go")
	findings := []Finding{
		{Rule: RuleUnsafeAlign, Severity: SeverityWarning, Message: "warn-likely-wrong", File: file, Line: 1, Column: 1,
			Impact: Impact{Confidence: ConfidenceLikely, Consequence: ConsequenceWrong}},
		{Rule: RuleUnlockedFieldAccess, Severity: SeverityWarning, Message: "warn-proven-crash", File: file, Line: 2, Column: 1,
			Impact: Impact{Confidence: ConfidenceProven, Consequence: ConsequenceCrash}},
		{Rule: RuleGoroutineRace, Severity: SeverityError, Message: "err-likely-leak", File: file, Line: 3, Column: 1,
			Impact: Impact{Confidence: ConfidenceLikely, Consequence: ConsequenceLeak}},
		{Rule: RuleGoroutineRace, Severity: SeverityError, Message: "err-proven-wrong", File: file, Line: 4, Column: 1,
			Impact: Impact{Confidence: ConfidenceProven, Consequence: ConsequenceWrong}},
		{Rule: RuleSelfDeadlock, Severity: SeverityError, Message: "err-proven-deadlock", File: file, Line: 5, Column: 1,
			Impact: Impact{Confidence: ConfidenceProven, Consequence: ConsequenceDeadlock}},
		{Rule: RuleMapAfterUnlock, Severity: SeverityError, Message: "err-proven-crash", File: file, Line: 6, Column: 1,
			Impact: Impact{Confidence: ConfidenceProven, Consequence: ConsequenceCrash}},
	}
	got := renderText(t, TextOptions{Dir: root}, findings...)
	order := []string{
		"err-proven-crash",
		"err-proven-deadlock",
		"err-proven-wrong",
		"err-likely-leak",
		"warn-proven-crash",
		"warn-likely-wrong",
	}
	prev := -1
	for _, msg := range order {
		idx := strings.Index(got, msg)
		if idx < 0 {
			t.Fatalf("missing %q in:\n%s", msg, got)
		}
		if idx <= prev {
			t.Errorf("%q appeared out of priority order in:\n%s", msg, got)
		}
		prev = idx
	}
}

func TestWriteTextDeduplicatesNotes(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "a.go")
	f1 := Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, Message: "first", File: file, Line: 1, Column: 1,
		Impact: Impact{Confidence: ConfidenceLikely, Trigger: "shared trigger", Assumptions: []string{"first assumption"}},
	}
	f2 := Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, Message: "second", File: file, Line: 2, Column: 1,
		Impact: Impact{Confidence: ConfidenceLikely, Trigger: "shared trigger", Assumptions: []string{"second assumption"}},
	}
	f3 := Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, Message: "third", File: file, Line: 3, Column: 1,
		Impact: Impact{Confidence: ConfidenceLikely, Trigger: "unique trigger"},
	}
	got := renderText(t, TextOptions{Dir: root}, f1, f2, f3)
	if n := strings.Count(got, "\twhy: shared trigger\n"); n != 1 {
		t.Errorf("shared trigger shown %d times, want 1:\n%s", n, got)
	}
	if !strings.Contains(got, "\twhy: unique trigger\n") {
		t.Errorf("missing unique trigger:\n%s", got)
	}
	if !strings.Contains(got, "\tif: first assumption\n") || !strings.Contains(got, "\tif: second assumption\n") {
		t.Errorf("per-finding assumptions must never be deduplicated:\n%s", got)
	}
	rule, _ := LookupRule(RuleGoroutineRace)
	if n := strings.Count(got, "\tfix: "+rule.Fix+"\n"); n != 1 {
		t.Errorf("rule fix shown %d times, want 1:\n%s", n, got)
	}
	// Single rule: omit the "rules:" breakdown line.
	if strings.Contains(got, "\nrules:") {
		t.Errorf("single-rule report should not print rules breakdown:\n%s", got)
	}
}

func TestWriteTextCollapseAndNoSource(t *testing.T) {
	root := t.TempDir()
	file := writeSource(t, root, "a.go", "package a\n\nfunc F() { call() }\n")
	other := filepath.Join(root, "b.go")
	finding := Finding{
		Rule: RuleUnlockedFieldAccess, Severity: SeverityWarning, Message: "unlocked", File: file, Line: 3, Column: 12,
		Evidence: []EvidenceStep{
			{File: file, Line: 1, Column: 1, Label: "access under mu"},
			{File: file, Line: 2, Column: 1, Label: "access under mu"},
			{File: other, Line: 9, Column: 2, Label: "access under mu"},
			// Two identical conflict steps stay separate (e.g., double lock).
			{File: file, Line: 3, Column: 12, Label: "lock acquired", Kind: StepConflict},
			{File: file, Line: 3, Column: 15, Label: "lock acquired", Kind: StepConflict},
			// Trailing StepCall is not dropped.
			{File: file, Line: 3, Column: 16, Label: "call here", Kind: StepCall},
		},
		Fixes: []SuggestedFix{{Message: "Replace call", Edits: []TextEdit{
			{File: file, Start: 22, End: 26, NewText: "safe"},
		}}},
	}

	got := renderText(t, TextOptions{Dir: root, NoSource: true}, finding)
	for _, want := range []string{
		"\ta.go:1:1: access under mu (+ 2 more: line 2, b.go:9)\n",
		"\ta.go:3:12: lock acquired [conflict]\n",
		"\ta.go:3:15: lock acquired [conflict]\n",
		"\ta.go:3:16: call here [call]\n",
		"\tfix: Replace call (auto-fixable with \"gotcha --fix\")\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	// NoSource must suppress fix diff lines.
	if strings.Contains(got, " - ") || strings.Contains(got, " + ") {
		t.Errorf("NoSource should omit fix diff:\n%s", got)
	}
}

func TestWriteTextCallWithoutSource(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "missing.go")
	finding := Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, Message: "race", File: file, Line: 10, Column: 1,
		Evidence: []EvidenceStep{
			{File: file, Line: 4, Column: 5, Label: "call", Kind: StepCall},
			{File: file, Line: 8, Column: 2, Label: "write", Kind: StepConflict},
		},
	}
	got := renderText(t, TextOptions{Dir: root}, finding)
	if !strings.Contains(got, "\tmissing.go:8:2: write [conflict] (via line 4)\n") {
		t.Errorf("unexpected call chain without source:\n%s", got)
	}
}

func TestWriteTextSanitizesControlChars(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "a.go")
	finding := Finding{
		Rule: RuleUnsafeAlign, Severity: SeverityWarning,
		Message: "bad\nline\tmsg",
		Symbol:  "Foo\r\nBar",
		File:    file, Line: 1, Column: 1,
		Impact: Impact{Confidence: ConfidenceProven, Trigger: "line1\nline2"},
	}
	got := renderText(t, TextOptions{Dir: root}, finding)
	for _, want := range []string{
		"a.go:1:1: warning: bad line msg [unsafe-align]\n",
		"\tsymbol: Foo Bar\n",
		"\twhy: line1 line2\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing sanitized %q in:\n%s", want, got)
		}
	}
}

func TestWriteTextMultiFileFixAndTruncation(t *testing.T) {
	root := t.TempDir()
	srcA := "package p\n\nfunc A() int {\n\treturn 1\n}\n"
	srcB := "package p\n\nfunc B() int {\n\treturn 2\n}\n"
	fileA := writeSource(t, root, "a.go", srcA)
	fileB := writeSource(t, root, "b.go", srcB)

	multiFix := Finding{
		Rule: RuleMixedAtomic, Severity: SeverityWarning, Message: "plain", File: fileA, Line: 4, Column: 9,
		Fixes: []SuggestedFix{{
			Message: "", // empty message should not produce a double space
			Edits: []TextEdit{
				{File: fileA, Start: strings.Index(srcA, "1"), End: strings.Index(srcA, "1") + 1, NewText: "10"},
				{File: fileB, Start: strings.Index(srcB, "2"), End: strings.Index(srcB, "2") + 1, NewText: "20"},
			},
		}},
	}
	got := renderText(t, TextOptions{Dir: root}, multiFix)
	for _, want := range []string{
		"\tfix: auto-fixable with \"gotcha --fix\"\n",
		"\t  a.go:\n\t  4 - return 1\n\t  4 + return 10\n",
		"\t  b.go:\n\t  4 - return 2\n\t  4 + return 20\n",
		"summary: 1 warning in 1 file | 1 auto-fixable with \"gotcha --fix\"\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("multi-file fix missing %q in:\n%s", want, got)
		}
	}
	// Unrated finding must omit the "proven" counter.
	if strings.Contains(got, "proven") {
		t.Errorf("unrated report should omit proven count:\n%s", got)
	}

	// Truncation past 8 diff lines.
	longSrc := "package p\nvar (\n\ta = 1\n\tb = 2\n\tc = 3\n\td = 4\n\te = 5\n)\n"
	longFile := writeSource(t, root, "long.go", longSrc)
	start := strings.Index(longSrc, "\ta = 1")
	end := strings.Index(longSrc, "\n)")
	truncFix := Finding{
		Rule: RuleMixedAtomic, Severity: SeverityWarning, Message: "many lines", File: longFile, Line: 3, Column: 2,
		Fixes: []SuggestedFix{{
			Message: "Rewrite block",
			Edits: []TextEdit{{
				File: longFile, Start: start, End: end,
				NewText: "\ta = 10\n\tb = 20\n\tc = 30\n\td = 40\n\te = 50",
			}},
		}},
	}
	got = renderText(t, TextOptions{Dir: root}, truncFix)
	if !strings.Contains(got, "\t  ... and 2 more lines\n") {
		t.Errorf("want truncation marker in:\n%s", got)
	}

	// Bad edit offsets omit diff lines without failing.
	badFix := Finding{
		Rule: RuleMixedAtomic, Severity: SeverityWarning, Message: "bad", File: fileA, Line: 4, Column: 9,
		Fixes: []SuggestedFix{{
			Message: "Invalid edit",
			Edits:   []TextEdit{{File: fileA, Start: 0, End: 1 << 20, NewText: "x"}},
		}},
	}
	got = renderText(t, TextOptions{Dir: root}, badFix)
	if !strings.Contains(got, "\tfix: Invalid edit (auto-fixable with \"gotcha --fix\")\n") || strings.Contains(got, " - ") {
		t.Errorf("bad fix should omit diff lines:\n%s", got)
	}
}

func TestWriteTextCallNoSourceAndCrossFileAndGapStep(t *testing.T) {
	root := t.TempDir()
	fileA := writeSource(t, root, "a.go", "package p\n\nfunc A() { helper() }\n")
	fileB := writeSource(t, root, "b.go", "package p\n\nfunc helper() { work() }\n")

	finding := Finding{
		Rule: RuleGoroutineRace, Severity: SeverityError, Message: "race", File: fileA, Line: 3, Column: 12,
		Evidence: []EvidenceStep{
			{File: fileA, Line: 3, Column: 18, Label: "call", Kind: StepCall},
			{File: fileB, Line: 3, Column: 21, Label: "call", Kind: StepCall},
			{File: fileB, Line: 3, Column: 17, Label: "write", Kind: StepConflict},
		},
		Impact: Impact{
			Gap: &Gap{Step: GapObject},
		},
	}

	// With source available, callees include identifiers and cross-file path.
	got := renderText(t, TextOptions{Dir: root}, finding)
	if !strings.Contains(got, "\tb.go:3:17: write [conflict] (via helper (line 3) -> work (b.go:3))\n") {
		t.Errorf("unexpected cross-file call chain:\n%s", got)
	}
	if !strings.Contains(got, "\tgap: object\n") {
		t.Errorf("expected Gap.Step fallback in:\n%s", got)
	}

	// With NoSource, callees omit source-derived identifiers.
	got = renderText(t, TextOptions{Dir: root, NoSource: true}, finding)
	if !strings.Contains(got, "\tb.go:3:17: write [conflict] (via line 3 -> b.go:3)\n") {
		t.Errorf("NoSource should omit callee names:\n%s", got)
	}
}
