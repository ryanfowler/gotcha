package report

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/tty"
)

// TextOptions tune the output of WriteText.
type TextOptions struct {
	// Dir is the directory that shown paths are relative to.
	Dir string
	// NoSource omits source-derived details such as fix diffs and callee names.
	// Set it if files changed after analysis (for example after --fix).
	NoSource bool
	// Accepted is the number of findings accepted by the baseline.
	// Filtered is the number of findings outside the selected files.
	// Unsure is the number of findings below the selected confidence.
	// Unsupported is the number of findings without whole-program evidence.
	// HarmlessInTests is the number of findings in tests that usually have no effect there.
	// The first three tell how many more findings the report would have without the filter.
	// These counts are printed in the summary only when the report has at
	// least one finding; clean runs write nothing.
	Accepted        int
	Filtered        int
	Unsure          int
	Unsupported     int
	HarmlessInTests int
}

// WriteText writes findings in a compact, deterministic plain-text format
// suited to editors, scripts, and AI agents.
//
// Each finding starts with a compiler-style "file:line:col: severity: message [rule]"
// line, followed by tab-indented lines for impact, symbol, evidence steps,
// trigger ("why"), assumptions ("if"), proof gap ("gap"), and remediation ("fix").
// Findings are ordered highest-priority first (errors before warnings, proven
// before likely, worse consequences first, and more exposed code first) so
// critical issues appear early when output is truncated.
//
// When the report has no findings, WriteText writes nothing.
func (r *Report) WriteText(w io.Writer, o TextOptions) error {
	if len(r.Findings) == 0 {
		return nil
	}
	t := &textWriter{
		opts:      o,
		sources:   make(sourceColumns),
		explained: make(map[string]bool),
	}
	findings := prioritized(r.Findings)
	for i, f := range findings {
		if i > 0 {
			t.buf.WriteByte('\n')
		}
		t.finding(f)
	}
	t.buf.WriteByte('\n')
	t.summary(findings)
	_, err := w.Write(t.buf.Bytes())
	return err
}

// prioritized returns the findings in the order of comparePriority. Equal
// findings keep their order.
func prioritized(findings []Finding) []Finding {
	return slices.SortedStableFunc(slices.Values(findings), comparePriority)
}

// comparePriority returns a negative number if a reader must see a before b.
// The exposure only decides between findings with equal evidence and an equal
// consequence, because gotcha finds it from the code of one package.
func comparePriority(a, b Finding) int {
	return cmp.Or(compareEvidence(a, b), cmp.Compare(rankIn(Exposures, a.Exposure), rankIn(Exposures, b.Exposure)))
}

// compareEvidence puts errors before warnings, proven before likely before
// unsupported, and more severe consequences first.
func compareEvidence(a, b Finding) int {
	return cmp.Or(
		cmp.Compare(rankIn(severityOrder, a.Severity), rankIn(severityOrder, b.Severity)),
		cmp.Compare(rankIn(confidenceOrder, a.Confidence), rankIn(confidenceOrder, b.Confidence)),
		cmp.Compare(rankIn(Consequences, a.Consequence), rankIn(Consequences, b.Consequence)),
	)
}

// The values of a finding, the most important first.
var (
	severityOrder   = []string{SeverityError, SeverityWarning}
	confidenceOrder = []string{ConfidenceProven, ConfidenceLikely, ConfidenceUnsupported}
)

// rankIn returns the index of value in order. An unknown value is after all the others.
func rankIn(order []string, value string) int {
	if i := slices.Index(order, value); i >= 0 {
		return i
	}
	return len(order)
}

type textWriter struct {
	opts      TextOptions
	buf       bytes.Buffer
	sources   sourceColumns
	explained map[string]bool
}

func (t *textWriter) firstTime(rule, name, text string) bool {
	key := rule + "\n" + name + "\n" + text
	seen := t.explained[key]
	t.explained[key] = true
	return !seen
}

func (t *textWriter) finding(f Finding) {
	fmt.Fprintf(&t.buf, "%s:%d:%d: %s: %s [%s]\n",
		sanitizeLine(RelPath(f.File, t.opts.Dir)), f.Line, f.Column,
		sanitizeLine(f.Severity), sanitizeLine(f.Message), sanitizeLine(f.Rule))

	var impact []string
	if f.Confidence != "" {
		impact = append(impact, sanitizeLine(f.Confidence))
	}
	if f.Consequence != "" {
		impact = append(impact, sanitizeLine(f.Consequence))
	}
	if f.Exposure != "" {
		impact = append(impact, sanitizeLine(f.Exposure))
	}
	if len(impact) > 0 {
		fmt.Fprintf(&t.buf, "\timpact: %s\n", strings.Join(impact, " | "))
	}
	if f.Symbol != "" {
		fmt.Fprintf(&t.buf, "\tsymbol: %s\n", sanitizeLine(f.Symbol))
	}

	t.evidence(f)
	t.notes(f)
}

type textStep struct {
	step  EvidenceStep
	calls []string
	extra string
}

func (t *textWriter) evidence(f Finding) {
	if len(f.Evidence) == 0 {
		return
	}
	var steps []textStep
	var pending []EvidenceStep
	var pendingCalls []string
	for _, step := range f.Evidence {
		if step.Kind == StepCall {
			pending = append(pending, step)
			pendingCalls = append(pendingCalls, t.callee(f, step))
			continue
		}
		steps = append(steps, textStep{step: step, calls: pendingCalls})
		pending = nil
		pendingCalls = nil
	}
	steps = t.collapse(f, steps)
	for _, step := range pending {
		steps = append(steps, textStep{step: step})
	}
	for _, ts := range steps {
		fmt.Fprintf(&t.buf, "\t%s:%d:%d:", sanitizeLine(RelPath(ts.step.File, t.opts.Dir)), ts.step.Line, ts.step.Column)
		if label := sanitizeLine(ts.step.Label); label != "" {
			t.buf.WriteString(" " + label)
		}
		switch ts.step.Kind {
		case StepConflict:
			t.buf.WriteString(" [conflict]")
		case StepCall:
			t.buf.WriteString(" [call]")
		}
		if len(ts.calls) > 0 {
			t.buf.WriteString(" (via " + strings.Join(ts.calls, " -> ") + ")")
		}
		if ts.extra != "" {
			t.buf.WriteString(" " + ts.extra)
		}
		t.buf.WriteByte('\n')
	}
}

// collapse replaces runs of 3 or more consecutive steps with the same label
// and kind (and no attached call chain) with one step that lists the other
// positions. Runs of 2 stay separate, as they may be the two halves of a defect.
func (t *textWriter) collapse(f Finding, steps []textStep) []textStep {
	const least = 3
	atFinding := func(ts textStep) bool {
		return ts.step.File == f.File && ts.step.Line == f.Line && ts.step.Column == f.Column
	}
	var out []textStep
	for start := 0; start < len(steps); {
		end := start + 1
		for end < len(steps) && steps[end].step.Label == steps[start].step.Label &&
			steps[end].step.Kind == steps[start].step.Kind {
			end++
		}
		same := steps[start:end]
		start = end
		if len(same) < least || slices.ContainsFunc(same, func(ts textStep) bool { return len(ts.calls) > 0 }) {
			out = append(out, same...)
			continue
		}
		kept := max(slices.IndexFunc(same, atFinding), 0)
		var others []string
		for i, ts := range same {
			if i != kept {
				others = append(others, t.where(f, ts.step))
			}
		}
		ts := same[kept]
		ts.extra = fmt.Sprintf("(+ %d more: %s)", len(others), strings.Join(others, ", "))
		out = append(out, ts)
	}
	return out
}

func (t *textWriter) where(f Finding, step EvidenceStep) string {
	if step.File != f.File {
		return fmt.Sprintf("%s:%d", sanitizeLine(RelPath(step.File, t.opts.Dir)), step.Line)
	}
	return fmt.Sprintf("line %d", step.Line)
}

func (t *textWriter) callee(f Finding, step EvidenceStep) string {
	where := t.where(f, step)
	if t.opts.NoSource {
		return where
	}
	raw, ok := t.sources.line(step.File, step.Line)
	if !ok {
		return where
	}
	text := []rune(raw[:min(max(step.Column-1, 0), len(raw))])
	start := operandStart(text, len(text))
	if start == len(text) {
		return where
	}
	return fmt.Sprintf("%s (%s)", sanitizeLine(string(text[start:])), where)
}

func (t *textWriter) notes(f Finding) {
	if f.Trigger != "" && t.firstTime(f.Rule, "why", f.Trigger) {
		fmt.Fprintf(&t.buf, "\twhy: %s\n", sanitizeLine(f.Trigger))
	}
	if len(f.Assumptions) > 0 {
		fmt.Fprintf(&t.buf, "\tif: %s\n", sanitizeLine(strings.Join(f.Assumptions, " ")))
	}
	if f.Gap != nil {
		if detail := sanitizeLine(cmp.Or(f.Gap.Detail, f.Gap.Step)); detail != "" {
			fmt.Fprintf(&t.buf, "\tgap: %s\n", detail)
		}
	}
	if len(f.Fixes) > 0 {
		if msg := sanitizeLine(f.Fixes[0].Message); msg != "" {
			fmt.Fprintf(&t.buf, "\tfix: %s (auto-fixable with \"gotcha --fix\")\n", msg)
		} else {
			t.buf.WriteString("\tfix: auto-fixable with \"gotcha --fix\"\n")
		}
		if !t.opts.NoSource {
			t.fixDiff(f.Fixes[0])
		}
	} else if info, ok := LookupRule(f.Rule); ok && info.Fix != "" && t.firstTime(f.Rule, "fix", info.Fix) {
		fmt.Fprintf(&t.buf, "\tfix: %s\n", sanitizeLine(info.Fix))
	}
}

func (t *textWriter) fixDiff(fix SuggestedFix) {
	const most = 8
	entries, maxLine, multiFile := formatFixDiff(t.sources, fix)
	if len(entries) == 0 {
		return
	}
	numW := len(fmt.Sprint(maxLine))
	shown := min(len(entries), most)
	lastFile := ""
	for _, e := range entries[:shown] {
		if multiFile && e.file != lastFile {
			lastFile = e.file
			fmt.Fprintf(&t.buf, "\t  %s:\n", sanitizeLine(RelPath(e.file, t.opts.Dir)))
		}
		sign := "-"
		if e.added {
			sign = "+"
		}
		fmt.Fprintf(&t.buf, "\t  %*d %s %s\n", numW, e.lineNo, sign, e.text)
	}
	if len(entries) > most {
		fmt.Fprintf(&t.buf, "\t  ... and %s\n", Plural(len(entries)-most, "more line"))
	}
}

func (t *textWriter) summary(findings []Finding) {
	bySeverity := make(map[string]int)
	byRule := make(map[string]int)
	files := make(map[string]bool)
	fixable, rated, proven := 0, 0, 0
	for _, f := range findings {
		bySeverity[f.Severity]++
		byRule[f.Rule]++
		files[f.File] = true
		if len(f.Fixes) > 0 {
			fixable++
		}
		if f.Confidence != "" {
			rated++
		}
		if f.Confidence == ConfidenceProven {
			proven++
		}
	}

	var severities []string
	for _, s := range []string{SeverityError, SeverityWarning} {
		if c := bySeverity[s]; c > 0 {
			severities = append(severities, Plural(c, s))
		}
	}
	count := Plural(len(findings), "finding")
	switch len(severities) {
	case 1:
		count = severities[0]
	case 2:
		count = fmt.Sprintf("%s (%s)", count, strings.Join(severities, ", "))
	}

	parts := []string{fmt.Sprintf("%s in %s", count, Plural(len(files), "file"))}
	if rated > 0 {
		parts = append(parts, fmt.Sprintf("%d proven", proven))
	}
	if fixable > 0 {
		parts = append(parts, fmt.Sprintf(`%d auto-fixable with "gotcha --fix"`, fixable))
	}
	fmt.Fprintf(&t.buf, "summary: %s\n", strings.Join(parts, " | "))

	if len(byRule) > 1 {
		rules := slices.SortedFunc(maps.Keys(byRule), func(a, b string) int {
			return cmp.Or(cmp.Compare(byRule[b], byRule[a]), cmp.Compare(a, b))
		})
		ruleParts := make([]string, len(rules))
		for i, rule := range rules {
			ruleParts[i] = fmt.Sprintf("%d %s", byRule[rule], sanitizeLine(rule))
		}
		fmt.Fprintf(&t.buf, "rules: %s\n", strings.Join(ruleParts, ", "))
	}

	var hidden []string
	if n := t.opts.Accepted; n > 0 {
		hidden = append(hidden, fmt.Sprintf("%s accepted by baseline", Plural(n, "finding")))
	}
	if n := t.opts.Filtered; n > 0 {
		hidden = append(hidden, fmt.Sprintf("%s outside selected files", Plural(n, "finding")))
	}
	if n := t.opts.Unsure; n > 0 {
		hidden = append(hidden, fmt.Sprintf("%s without proof", Plural(n, "finding")))
	}
	if n := t.opts.Unsupported; n > 0 {
		hidden = append(hidden, fmt.Sprintf("%s without support (--confidence=unsupported)", Plural(n, "finding")))
	}
	if n := t.opts.HarmlessInTests; n > 0 {
		hidden = append(hidden, fmt.Sprintf("%s in tests, usually without an effect there (--confidence=unsupported)", Plural(n, "finding")))
	}
	if len(hidden) > 0 {
		fmt.Fprintf(&t.buf, "not shown: %s\n", strings.Join(hidden, " | "))
	}

	t.buf.WriteString("hints: \"gotcha explain <rule>\" for details | \"//gotcha:ignore <rule> <reason>\" to suppress a false positive\n")
}

// sanitizeLine turns s into a single printable line safe for plain-text output.
func sanitizeLine(s string) string {
	s = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ", "\t", " ").Replace(s)
	return tty.Printable(s)
}
