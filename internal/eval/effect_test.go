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

// table returns one line for all findings, for each confidence, and for each rule with each of its confidences.
func (t effectTally) table() []string {
	totals := make(effectTally)
	for group, counts := range t {
		for _, sum := range []effectGroup{{"all", "all"}, {"all", group.confidence}} {
			total := totals[sum]
			for j, n := range counts {
				total[j] += n
			}
			totals[sum] = total
		}
	}
	lines := []string{fmt.Sprintf("%-30s %-11s %9s %9s %14s %5s %6s %8s  %-15s %s",
		"rule", "confidence", "practical", "no effect", "effect unknown", "wrong", "unsure", "unjudged", "practical share", "wrong share")}
	for _, part := range []effectTally{totals, t} {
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
	// noRun is set if the run that the finding describes is not possible in the described way. For a proven finding, this is a
	// wrong proof, also if the code has the defect.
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

// addVerdicts reads lines with the columns "number, verdict, run" and adds them to verdicts. Tabs separate the columns. It
// ignores other columns. It returns a problem for each line that it cannot use.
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
		verdicts[no] = verdict{j, len(columns) > 2 && columns[2] == "no"}
	}
	return problems
}

// tallyReview counts the findings with their verdicts. It also returns the findings that are proven and correct, but with a
// run that is not possible, and a problem for each number that does not identify one finding.
func tallyReview(findings []reviewFinding, verdicts map[int]verdict) (tally effectTally, badRuns []reviewFinding, problems []string) {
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
			badRuns = append(badRuns, f)
		}
	}
	for _, no := range slices.Sorted(maps.Keys(verdicts)) {
		if !seen[no] {
			problems = append(problems, fmt.Sprintf("no finding has the number %d of a verdict", no))
		}
	}
	return tally, badRuns, problems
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
	tally, badRuns, problems := tallyReview(findings, verdicts)
	for _, problem := range problems {
		t.Error(problem)
	}
	tally.log(t)
	for _, f := range badRuns {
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
	var got []string
	for _, line := range tally.table()[1:] {
		got = append(got, strings.Join(strings.Fields(line), " "))
	}
	want := []string{
		"all all 1 1 0 1 0 1 33.3% 33.3%",
		"all likely 0 1 0 1 0 0 0.0% 50.0%",
		"all proven 1 0 0 0 0 0 100.0% 0.0%",
		"all unknown 0 0 0 0 0 1 not known not known",
		"a likely 0 0 0 1 0 0 0.0% 100.0%",
		"a unknown 0 0 0 0 0 1 not known not known",
		"b likely 0 1 0 0 0 0 0.0% 0.0%",
		"b proven 1 0 0 0 0 0 100.0% 0.0%",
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
	tally, badRuns, problems := tallyReview(findings, verdicts)
	want := effectTally{
		{"r", report.ConfidenceProven}: {practical: 1, noEffect: 1, effectUnknown: 1, unsure: 1, wrong: 1, unjudged: 3},
		{"r", "unknown"}:               {unjudged: 1},
	}
	if !maps.Equal(tally, want) {
		t.Errorf("tally = %v, want %v", tally, want)
	}
	if len(badRuns) != 1 || *badRuns[0].No != 1 {
		t.Errorf("proven findings without a possible run = %v, want number 1", badRuns)
	}
	if len(problems) != 2 {
		t.Errorf("problems of the numbers = %q, want the second 2 and the 9", problems)
	}
}
