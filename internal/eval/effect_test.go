package eval

import (
	"cmp"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// judgement is the result of the review of one finding. It keeps two questions separate: is the finding correct, and does the
// defect have a practical effect? A missing answer stays visible as its own value, and never counts as one of the others.
type judgement int

const (
	unjudged      judgement = iota // no person read the finding
	unsure                         // a person read it, and could not decide if it is correct
	wrong                          // no real run has the defect
	effectUnknown                  // correct, but the review does not tell if the defect has a practical effect
	noEffect                       // correct, but without a practical effect
	practical                      // correct, and with a practical effect
	judgements                     // the number of values
)

// Values of ledgerFinding.Effect.
const (
	effectPractical = "practical"
	effectNone      = "none"
)

// judgement returns the result of the review in the ledger. f is nil if there is no review.
func (f *ledgerFinding) judgement() judgement {
	switch {
	case f == nil:
		return unjudged
	case f.Wrong:
		return wrong
	case f.Effect == effectPractical:
		return practical
	case f.Effect == effectNone:
		return noEffect
	}
	return effectUnknown
}

// effectTally counts findings by rule, confidence, and judgement.
type effectTally map[effectGroup]judgementCounts

type effectGroup struct{ rule, confidence string }

type judgementCounts [judgements]int

func (t effectTally) add(rule, confidence string, j judgement) {
	group := effectGroup{rule, cmp.Or(confidence, "unknown")}
	counts := t[group]
	counts[j]++
	t[group] = counts
}

// table returns one line for all findings, for each confidence, and for each rule with each of its confidences. A rule with
// more than one confidence also has a line for all its findings.
func (t effectTally) table() []string {
	totals, rules := make(effectTally), maps.Clone(t)
	sum := func(tally effectTally, group effectGroup, counts judgementCounts) {
		total := tally[group]
		for j, n := range counts {
			total[j] += n
		}
		tally[group] = total
	}
	for group, counts := range t {
		sum(totals, effectGroup{"all", "all"}, counts)
		sum(totals, effectGroup{"all", group.confidence}, counts)
		sum(rules, effectGroup{group.rule, "all"}, counts)
	}
	for group, counts := range t {
		// The rule has only this confidence, so its total is the same line again.
		if total := (effectGroup{group.rule, "all"}); rules[total] == counts {
			delete(rules, total)
		}
	}
	lines := []string{fmt.Sprintf("%-30s %-11s %9s %9s %14s %5s %6s %8s  %-15s %s",
		"rule", "confidence", "practical", "no effect", "effect unknown", "wrong", "unsure", "unjudged", "practical share", "wrong share")}
	for _, part := range []effectTally{totals, rules} {
		for _, group := range slices.SortedFunc(maps.Keys(part), func(a, b effectGroup) int {
			return cmp.Or(cmp.Compare(a.rule, b.rule), cmp.Compare(a.confidence, b.confidence))
		}) {
			c := part[group]
			lines = append(lines, fmt.Sprintf("%-30s %-11s %9d %9d %14d %5d %6d %8d  %-15s %s", group.rule, group.confidence,
				c[practical], c[noEffect], c[effectUnknown], c[wrong], c[unsure], c[unjudged],
				c.share(practical, effectUnknown, unsure), c.share(wrong, unsure)))
		}
	}
	return lines
}

// share returns the part of the judged findings that have the judgement j. Each finding with one of the open judgements
// possibly has it too. Thus the result is a range if there are such findings. The range is not a statistical interval.
func (c judgementCounts) share(j judgement, open ...judgement) string {
	judged := -c[unjudged]
	for _, n := range c {
		judged += n
	}
	if judged == 0 {
		return "not known"
	}
	low, high := c[j], c[j]
	for _, o := range open {
		high += c[o]
	}
	percent := func(n int) string { return fmt.Sprintf("%.1f%%", 100*float64(n)/float64(judged)) }
	if low == high {
		return percent(low)
	}
	return percent(low) + " to " + percent(high)
}

func (t effectTally) log(tb testing.TB) {
	tb.Helper()
	for _, line := range t.table() {
		tb.Log(line)
	}
}

// reviewFinding is a finding of a JSON report, with the number that connects it to its verdict. A finding that nobody
// selected for the review has no number.
type reviewFinding struct {
	report.Finding
	Project string `json:"project"`
	No      *int   `json:"no"`
}

// verdict is the line of a reader for one finding.
type verdict struct {
	judgement judgement
	// noRun is set if the reader says that the run is not possible in the way that the finding describes it. It is a separate
	// answer: for a proven finding, it is a wrong proof, also if the code has the defect, or if the judgement is unsure.
	noRun bool
}

// verdictNames maps the second column of a verdict file to its meaning.
var verdictNames = map[string]judgement{
	"real":    practical,
	"minor":   noEffect,
	"correct": effectUnknown,
	"wrong":   wrong,
	"unsure":  unsure,
}

// runAnswers has the permitted values of the third column of a verdict file. An empty column is the same as no column. Only
// "no" has a meaning for the evaluation: the others do not show that a proof is wrong.
var runAnswers = []string{"yes", "no", "unsure", ""}

// addVerdicts reads lines with the columns "number, verdict, run" and adds them to verdicts. Tabs separate the columns. The
// third column is optional, and it ignores other columns. It returns a problem for each line with an error. Such a line gives
// no verdict, but if only the third column is wrong, the verdict counts and the answer about the run does not.
func addVerdicts(verdicts map[int]verdict, text string) []string {
	var problems []string
	for i, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		columns := strings.Split(strings.TrimRight(line, "\r"), "\t")
		problem := func(format string, args ...any) {
			problems = append(problems, fmt.Sprintf("line %d: ", i+1)+fmt.Sprintf(format, args...))
		}
		no, err := strconv.Atoi(columns[0])
		if err != nil {
			problem("no number: %q", columns[0])
			continue
		}
		if len(columns) < 2 {
			problem("finding %d has no verdict", no)
			continue
		}
		j, ok := verdictNames[columns[1]]
		if !ok {
			problem("finding %d has the unknown verdict %q", no, columns[1])
			continue
		}
		if _, ok := verdicts[no]; ok {
			problem("finding %d has a second verdict; give only the final one", no)
			continue
		}
		run := ""
		if len(columns) > 2 {
			run = columns[2]
		}
		if !slices.Contains(runAnswers, run) {
			problem("finding %d has the unknown answer %q about the run", no, run)
		}
		verdicts[no] = verdict{j, run == "no"}
	}
	return problems
}

// tallyReview counts the findings with their verdicts. If findings have the same number, the verdict counts only for the first
// one, and the others are unjudged. falseProofs are the proven findings whose described run is not possible, and that the tally
// does not count as wrong. They can be correct, and for a finding with the judgement unsure, this is not known. problems has an
// entry for each number that does not identify one finding.
func tallyReview(findings []reviewFinding, verdicts map[int]verdict) (tally effectTally, falseProofs []reviewFinding, problems []string) {
	tally = make(effectTally)
	seen := make(map[int]bool)
	for _, f := range findings {
		var v verdict
		if f.No != nil {
			if seen[*f.No] {
				problems = append(problems, fmt.Sprintf("two findings have the number %d", *f.No))
			} else {
				v = verdicts[*f.No]
			}
			seen[*f.No] = true
		}
		tally.add(f.Rule, f.Confidence, v.judgement)
		if f.Confidence == report.ConfidenceProven && v.noRun && v.judgement != wrong {
			falseProofs = append(falseProofs, f)
		}
	}
	for _, no := range slices.Sorted(maps.Keys(verdicts)) {
		if !seen[no] {
			problems = append(problems, fmt.Sprintf("no finding has the number %d of a verdict", no))
		}
	}
	return tally, falseProofs, problems
}

// TestReviewEffect logs how many findings of a review have a practical effect, by rule and confidence. It is for projects
// that are not in a ledger. It does not run gotcha. STATUS.md describes the files and how to make them:
//
//	GOTCHA_REVIEW_FINDINGS=/path/findings.json GOTCHA_REVIEW_VERDICTS=/path/a.tsv:/path/b.tsv \
//	  go test -count=1 -run 'TestReviewEffect$' -v ./internal/eval
func TestReviewEffect(t *testing.T) {
	file := os.Getenv("GOTCHA_REVIEW_FINDINGS")
	if file == "" {
		t.Skip("GOTCHA_REVIEW_FINDINGS is not set")
	}
	var findings []reviewFinding
	readJSON(t, file, &findings)
	verdicts := make(map[int]verdict)
	for _, file := range filepath.SplitList(os.Getenv("GOTCHA_REVIEW_VERDICTS")) {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, problem := range addVerdicts(verdicts, string(data)) {
			t.Errorf("%s: %s", file, problem)
		}
	}
	tally, falseProofs, problems := tallyReview(findings, verdicts)
	for _, problem := range problems {
		t.Error(problem)
	}
	tally.log(t)
	for _, f := range falseProofs {
		t.Logf("a false proof, the described run is not possible: number %d, %s %s:%d [%s]", *f.No, f.Project, f.File, f.Line, f.Rule)
	}
}

func TestLedgerJudgement(t *testing.T) {
	for _, tc := range []struct {
		name  string
		entry *ledgerFinding
		want  judgement
	}{
		{"no review", nil, unjudged},
		{"old entry", &ledgerFinding{}, effectUnknown},
		{"old entry that needs a caller", &ledgerFinding{OnlyWithCaller: true}, effectUnknown},
		{"wrong", &ledgerFinding{Wrong: true}, wrong},
		{"practical", &ledgerFinding{Effect: effectPractical}, practical},
		{"no effect", &ledgerFinding{Effect: effectNone, Proven: true}, noEffect},
	} {
		if got := tc.entry.judgement(); got != tc.want {
			t.Errorf("%s: judgement = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestShare(t *testing.T) {
	for _, tc := range []struct {
		counts           judgementCounts
		practical, wrong string
	}{
		{judgementCounts{unjudged: 3}, "not known", "not known"},
		{judgementCounts{unjudged: 3, practical: 1, noEffect: 2, wrong: 1}, "25.0%", "25.0%"},
		{judgementCounts{effectUnknown: 3, wrong: 1}, "0.0% to 75.0%", "25.0%"},
		{judgementCounts{practical: 2, unsure: 1, wrong: 1}, "50.0% to 75.0%", "25.0% to 50.0%"},
	} {
		if got := tc.counts.share(practical, effectUnknown, unsure); got != tc.practical {
			t.Errorf("%v: practical share = %q, want %q", tc.counts, got, tc.practical)
		}
		if got := tc.counts.share(wrong, unsure); got != tc.wrong {
			t.Errorf("%v: wrong share = %q, want %q", tc.counts, got, tc.wrong)
		}
	}
}

func TestEffectTable(t *testing.T) {
	tally := make(effectTally)
	tally.add("b", report.ConfidenceLikely, noEffect)
	tally.add("b", report.ConfidenceProven, practical)
	tally.add("a", report.ConfidenceLikely, wrong)
	tally.add("a", "", unjudged)
	tally.add("c", report.ConfidenceLikely, unjudged) // one confidence, so no total of the rule
	var got []string
	for _, line := range tally.table()[1:] {
		got = append(got, strings.Join(strings.Fields(line), " "))
	}
	want := []string{
		"all all 1 1 0 1 0 2 33.3% 33.3%",
		"all likely 0 1 0 1 0 1 0.0% 50.0%",
		"all proven 1 0 0 0 0 0 100.0% 0.0%",
		"all unknown 0 0 0 0 0 1 not known not known",
		"a all 0 0 0 1 0 1 0.0% 100.0%",
		"a likely 0 0 0 1 0 0 0.0% 100.0%",
		"a unknown 0 0 0 0 0 1 not known not known",
		"b all 1 1 0 0 0 0 50.0% 0.0%",
		"b likely 0 1 0 0 0 0 0.0% 0.0%",
		"b proven 1 0 0 0 0 0 100.0% 0.0%",
		"c likely 0 0 0 0 0 1 not known not known",
	}
	if !slices.Equal(got, want) {
		t.Errorf("table =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestReviewFiles(t *testing.T) {
	verdicts := make(map[int]verdict)
	problems := addVerdicts(verdicts, "001\treal\tno\tname\t\treason\n002\tminor\tyes\r\n\n003\tcorrect\n4\tunsure\tunsure\n5\twrong\tno\n"+
		"1\twrong\nx\treal\n6\n7\tReal\n9\treal\n")
	if len(problems) != 4 {
		t.Errorf("problems of the lines = %q, want 4", problems)
	}

	var findings []reviewFinding
	for i := 1; i <= 7; i++ {
		f := reviewFinding{No: &i}
		f.Rule, f.Confidence = "r", report.ConfidenceProven
		findings = append(findings, f)
	}
	findings = append(findings, findings[1]) // the same number again
	findings = append(findings, reviewFinding{Finding: report.Finding{Rule: "r"}})
	tally, falseProofs, problems := tallyReview(findings, verdicts)
	want := effectTally{
		{"r", report.ConfidenceProven}: {practical: 1, noEffect: 1, effectUnknown: 1, unsure: 1, wrong: 1, unjudged: 3},
		{"r", "unknown"}:               {unjudged: 1},
	}
	if !maps.Equal(tally, want) {
		t.Errorf("tally = %v, want %v", tally, want)
	}
	if len(falseProofs) != 1 || *falseProofs[0].No != 1 {
		t.Errorf("proven findings without a possible run = %v, want number 1", falseProofs)
	}
	if len(problems) != 2 {
		t.Errorf("problems of the numbers = %q, want the second 2 and the 9", problems)
	}
}

// The answer about the run must not disappear because of an error in the file: it can show a false proof.
func TestReviewRun(t *testing.T) {
	for _, tc := range []struct {
		name, line, confidence string
		problems               int
		want                   judgement
		falseProof             bool
	}{
		{"possible", "1\treal\tyes", report.ConfidenceProven, 0, practical, false},
		{"not possible", "1\treal\tno", report.ConfidenceProven, 0, practical, true},
		{"not possible, last column of a line with CRLF", "1\tminor\tno\r", report.ConfidenceProven, 0, noEffect, true},
		{"not possible, and not known if correct", "1\tunsure\tno", report.ConfidenceProven, 0, unsure, true},
		{"already wrong", "1\twrong\tno", report.ConfidenceProven, 0, wrong, false},
		{"no proof", "1\treal\tno", report.ConfidenceLikely, 0, practical, false},
		{"unsure", "1\treal\tunsure", report.ConfidenceProven, 0, practical, false},
		{"empty", "1\treal\t\tname", report.ConfidenceProven, 0, practical, false},
		{"omitted", "1\treal", report.ConfidenceProven, 0, practical, false},
		{"capital letter", "1\treal\tNo", report.ConfidenceProven, 1, practical, false},
		{"space", "1\treal\tno ", report.ConfidenceProven, 1, practical, false},
		{"missing column", "1\treal\tleak-name\treason", report.ConfidenceProven, 1, practical, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verdicts := make(map[int]verdict)
			if problems := addVerdicts(verdicts, tc.line); len(problems) != tc.problems {
				t.Errorf("problems = %q, want %d", problems, tc.problems)
			}
			no := 1
			finding := reviewFinding{Finding: report.Finding{Rule: "r"}, No: &no}
			finding.Confidence = tc.confidence
			tally, falseProofs, _ := tallyReview([]reviewFinding{finding}, verdicts)
			if got := tally[effectGroup{"r", tc.confidence}]; got[tc.want] != 1 {
				t.Errorf("counts = %v, want judgement %d", got, tc.want)
			}
			if got := len(falseProofs) == 1; got != tc.falseProof {
				t.Errorf("false proof = %t, want %t", got, tc.falseProof)
			}
		})
	}
}
