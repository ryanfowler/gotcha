package eval

import (
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ryanfowler/gotcha/internal/cli"
	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// precisionLedger is the file that holds the reviewed findings of the
// default rules in real code.
const precisionLedger = "testdata/precision.json"

// optInPrecisionLedger holds reviewed findings for opt-in race/lock rules.
const optInPrecisionLedger = "testdata/precision_optin.json"

// optInRules names the rules of which a default run does not report all findings.
var optInRules = strings.Join(slices.Concat(report.RulesWith(report.IfSupported), report.RulesWith(report.OnRequest)), ",")

// withOptIn selects the rules of a default run, in the same way, and also the rules that run only on request. For a rule with
// report.IfProven, it selects all findings, so that the ledger also has those that a default run does not show. One position
// has only one finding. Thus an opt-in finding can hide a finding of a default run at the same position. The test logs each
// opt-in finding, so that a person can examine this.
var withOptIn = strings.Join(slices.Concat(report.Modules, report.RulesWith(report.OnRequest), report.RulesWith(report.IfProven)), ",")

// ledger maps the name of a module to its reviewed findings.
type ledger map[string]*ledgerModule

type ledgerModule struct {
	// URL is the Git repository of the module. The script
	// testdata/corpus.sh gets the module from it.
	URL string `json:"url,omitempty"`
	// Commit is the revision of the module at the time of the review. For
	// the standard library, it is the version of Go.
	Commit string `json:"commit,omitempty"`
	// Setup is the shell command that writes the generated code that the
	// repository does not contain. The script corpus.sh runs it.
	Setup string `json:"setup,omitempty"`
	// Skip tells why the test cannot analyze the module. The test fails for
	// any other module that the analysis does not complete.
	Skip     string          `json:"skip,omitempty"`
	Findings []ledgerFinding `json:"findings,omitempty"`
}

// ledgerFinding is one reviewed finding. Rule, File, Symbol, and Code
// identify it. They do not contain line numbers, so that a reviewed finding
// stays valid when its file changes in other places.
type ledgerFinding struct {
	Rule   string `json:"rule"`
	File   string `json:"file"` // relative to the root of the module
	Symbol string `json:"symbol"`
	// Code is the source line of the finding, without the space around it.
	Code string `json:"code"`
	// Wrong is set if the code is correct, and the analysis cannot see why.
	Wrong bool `json:"wrong,omitempty"`
	// OnlyWithCaller is set if the defect needs a caller from a different goroutine, and the module has no such caller. The finding
	// can be correct for a user of the module, but no run of the module shows the defect. It thus must not be proven.
	OnlyWithCaller bool `json:"onlyWithCaller,omitempty"`
	// Effect tells if a correct finding has a practical effect: "practical" or "none". It is empty if the review does not tell
	// this, as in each entry from before this field. Do not set it without a new look at the code. It is not about the
	// correctness: a finding without an effect is not wrong.
	Effect string `json:"effect,omitempty"`
	// Proven is set if the finding has the confidence "proven". The test fails if the finding
	// loses this confidence, and for a proven finding that has only Wrong.
	Proven bool `json:"proven,omitempty"`
	// Why tells how the defect occurs. If Wrong is set, it tells why the
	// defect cannot occur.
	Why string `json:"why"`
}

func (f ledgerFinding) key() string {
	return f.Rule + " " + f.File + " " + f.Symbol + " `" + f.Code + "`"
}

// proofs counts the findings with the confidence "proven", the findings that have a gap, by its step, and the practical effect
// of all findings.
type proofs struct {
	all, wrong int
	real       int // proven findings with a review that are real
	callers    int // findings with ledgerFinding.OnlyWithCaller
	gaps       map[string]int
	likely     map[reason]*verdicts
	effects    effectTally
}

// reason tells why a finding is likely, and not proven.
type reason string

const (
	openCondition     reason = "a condition in the code is open"
	generalAssumption reason = "an assumption without a place in the code"
)

// reasonOf returns the reason of a likely finding. An open condition has a place; see outcome.Doubt.
func reasonOf(f report.Finding) reason {
	for _, assumption := range f.Assumptions {
		if !strings.HasPrefix(assumption, "The condition at ") {
			return generalAssumption
		}
	}
	return openCondition
}

// verdicts counts the reviewed findings that are real, and those in correct code.
type verdicts struct{ real, wrong int }

// log shows how many findings are proven, and which parts of the other proofs are missing.
func (p *proofs) log(t *testing.T, kind string) {
	t.Helper()
	t.Logf("%s findings: %d proven, %d of them in correct code; %d are defects only with a concurrent caller", kind, p.all, p.wrong, p.callers)
	real := p.real
	for _, why := range []reason{openCondition, generalAssumption} {
		if v := p.likely[why]; v != nil {
			real += v.real
			t.Logf("  likely, %-42s %4d real, %d in correct code", why, v.real, v.wrong)
		}
	}
	t.Logf("  %d of the %d real findings are proven", p.real, real)
	for _, step := range report.GapSteps {
		t.Logf("  proof without the step %-10s %4d", step, p.gaps[step])
	}
	p.effects.log(t)
}

// check compares the confidence of f with its entry in the ledger, which is nil if there is no review. A proven finding in
// correct code is a defect of the analysis. The entry says "proven" and "wrong" only while this defect is known.
func (p *proofs) check(t *testing.T, f report.Finding, entry *ledgerFinding, sameCommit bool) {
	t.Helper()
	if p.effects == nil {
		p.effects = make(effectTally)
	}
	p.effects.add(f.Rule, f.Confidence, entry.judgement())
	proven := f.Confidence == report.ConfidenceProven
	if proven {
		p.all++
	}
	if f.Gap != nil {
		if p.gaps == nil {
			p.gaps = make(map[string]int)
		}
		p.gaps[f.Gap.Step]++
	}
	if entry != nil {
		p.count(f, entry)
	}
	switch {
	case entry == nil:
	case proven && entry.OnlyWithCaller:
		t.Errorf("a false proof, no code of the module makes the concurrent call: %s", entry.key())
	case proven && entry.Wrong:
		p.wrong++
		if !entry.Proven {
			t.Errorf("a false proof, the code is correct: %s", entry.key())
		}
	case proven && !entry.Proven:
		t.Logf("a new proof, set \"proven\" in the ledger: %s", entry.key())
	case !proven && entry.Proven && sameCommit:
		t.Errorf("the finding is %s, and the ledger says proven: %s\n\tassumptions: %q", f.Confidence, entry.key(), f.Assumptions)
	}
}

// count adds the reviewed finding f to the numbers of p.
func (p *proofs) count(f report.Finding, entry *ledgerFinding) {
	if entry.OnlyWithCaller {
		p.callers++
	}
	if f.Confidence == report.ConfidenceProven {
		if !entry.Wrong {
			p.real++
		}
		return
	}
	if p.likely == nil {
		p.likely = map[reason]*verdicts{openCondition: {}, generalAssumption: {}}
	}
	if v := p.likely[reasonOf(f)]; entry.Wrong {
		v.wrong++
	} else {
		v.real++
	}
}

// find returns the entry with the key, or nil.
func (m *ledgerModule) find(key string) *ledgerFinding {
	if i := slices.IndexFunc(m.Findings, func(f ledgerFinding) bool { return f.key() == key }); i >= 0 {
		return &m.Findings[i]
	}
	return nil
}

// TestPrecision measures how often the default rules report correct code. It
// runs them on real code and fails for each finding that the ledger does not
// contain. The ledger holds only findings that a person reviewed.
//
// If the test fails, read the code at the finding. If the code has the
// defect, add the finding to the ledger and say why. If the code is correct,
// the analysis has a bug: correct it, and add the code to the tests of the
// module. If you cannot correct it, set "wrong" in the ledger. The test logs
// the number of these findings. For a defect, also set "effect" if the code
// shows whether it has a practical effect. The test logs a table of this. It also logs which part of a proof is missing; see report.Gap. A proven finding in correct code is worse: the
// test fails for it.
//
// The same run examines the rules that run only on request, because the load of
// a large module takes most of the time. The test logs their findings, and it
// fails if a finding of the opt-in ledger is not there. After a change of a
// rule with report.IfSupported, run TestPrecisionOptIn too.
//
// The corpus is a directory of Go modules, one in each subdirectory, and
// the standard library. The script testdata/corpus.sh gets the modules of the
// ledger. Name the directory to run the test:
//
//	GOTCHA_CORPUS=/path/to/modules go test -run 'TestPrecision$' -v -timeout 2h ./internal/eval
//
// A module that is not at the revision of the ledger can have other
// findings. The test checks them in the same way, but it does not fail for
// a finding of the ledger that is not there.
//
// The test also fails if the analysis of a module does not complete. If a
// module cannot load, give the cause in the field "skip" of its entry.
func TestPrecision(t *testing.T) {
	corpus := corpusDir(t)
	reviewed, reviewedOptIn := readLedgerFile(t, precisionLedger), readLedgerFile(t, optInPrecisionLedger)

	type module struct{ name, dir, pattern, commit string }
	modules := []module{{"std", filepath.Join(goEnv(t, "GOROOT"), "src"), "std", goEnv(t, "GOVERSION")}}
	entries, err := os.ReadDir(corpus)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		dir := filepath.Join(corpus, e.Name())
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err != nil {
			continue
		}
		modules = append(modules, module{e.Name(), dir, "./...", revision(dir)})
	}

	logEvalEnv(t, currentEvalEnv(withOptIn, "default"))

	// The analysis also counts where it stays silent; see logSilence.
	stats := filepath.Join(t.TempDir(), "stats.jsonl")
	t.Setenv("GOTCHA_RACES_STATS", stats)
	defer logSilence(t, stats)

	start := time.Now()
	var total, wrong, analyzed, skipped int
	var proven proofs
	defer func() {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		proven.log(t, "default")
		t.Logf("%d findings, %d of them in correct code (modules=%d skipped=%d elapsed=%s total_alloc=%dMiB sys=%dMiB proc_peak_rss=%dMiB)",
			total, wrong, analyzed, skipped, time.Since(start).Round(time.Millisecond), ms.TotalAlloc>>20, ms.Sys>>20, peakRSSMiB())
	}()

	for _, m := range modules {
		t.Run(m.name, func(t *testing.T) {
			want := reviewed[m.name]
			if want == nil {
				want = &ledgerModule{}
			}
			if want.Skip != "" {
				skipped++
				t.Skip(want.Skip)
			}
			analyzed++
			if want.Commit != "" && want.Commit != m.commit {
				t.Logf("the module is at revision %s; the review was at %s", m.commit, want.Commit)
			}
			seen := make(map[string]bool)
			for _, f := range rulesFindings(t, m.dir, m.pattern, withOptIn) {
				rel, err := filepath.Rel(m.dir, f.File)
				if err != nil {
					t.Fatal(err)
				}
				key := ledgerFinding{Rule: f.Rule, File: filepath.ToSlash(rel), Symbol: f.Symbol, Code: sourceLine(t, f.File, f.Line)}.key()
				seen[key] = true
				if runsOnRequest(f.Rule) {
					t.Logf("opt-in finding (%s): %s:%d: %s [%s]", f.Confidence, rel, f.Line, f.Message, f.Rule)
					continue
				}
				total++
				entry := want.find(key)
				proven.check(t, f, entry, want.Commit == m.commit)
				switch {
				case entry != nil && entry.Wrong:
					wrong++
				case entry == nil:
					t.Errorf("finding without a review: %s:%d: %s\n\tkey: %s", rel, f.Line, f.Message, key)
				}
			}
			for _, w := range want.Findings {
				if seen[w.key()] {
					continue
				}
				if want.Commit == m.commit {
					t.Errorf("reviewed finding is not reported: %s", w.key())
				} else {
					t.Logf("reviewed finding is not reported at revision %s (reviewed at %s): %s", m.commit, want.Commit, w.key())
				}
			}
			if optIn := reviewedOptIn[m.name]; optIn != nil && optIn.Skip == "" && optIn.Commit == m.commit {
				for _, w := range optIn.Findings {
					if runsOnRequest(w.Rule) && !seen[w.key()] {
						t.Errorf("reviewed opt-in finding is not reported: %s", w.key())
					}
				}
			}
		})
	}
}

func runsOnRequest(rule string) bool {
	info, ok := report.LookupRule(rule)
	return ok && info.Selection == report.OnRequest
}

// TestPrecisionOptIn measures precision of the opt-in race/lock rules against
// the separate opt-in review ledger (testdata/precision_optin.json).
func TestPrecisionOptIn(t *testing.T) {
	corpus := corpusDir(t)
	reviewed := readLedgerFile(t, optInPrecisionLedger)
	logEvalEnv(t, currentEvalEnv(optInRules, "default"))

	stats := filepath.Join(t.TempDir(), "stats.jsonl")
	t.Setenv("GOTCHA_RACES_STATS", stats)
	defer logSummaryTruncations(t, stats)

	entries, err := os.ReadDir(corpus)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	var total, wrong, unreviewed, analyzed, skipped int
	var proven proofs
	byPath := make(map[string]int) // the findings of protected-data
	byPathWrong := make(map[string]int)
	byPathUnreviewed := make(map[string]int)
	defer func() {
		proven.log(t, "opt-in")
		t.Logf("opt-in: %d findings (%d wrong, %d unreviewed, modules=%d skipped=%d elapsed=%s proc_peak_rss=%dMiB)",
			total, wrong, unreviewed, analyzed, skipped, time.Since(start).Round(time.Millisecond), peakRSSMiB())
		for _, path := range slices.Sorted(maps.Keys(byPath)) {
			t.Logf("  protected-data path %-20s %4d (%d wrong, %d unreviewed)", path, byPath[path], byPathWrong[path], byPathUnreviewed[path])
		}
	}()

	for _, e := range entries {
		dir := filepath.Join(corpus, e.Name())
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err != nil {
			continue
		}
		commit := revision(dir)
		t.Run(e.Name(), func(t *testing.T) {
			want := reviewed[e.Name()]
			if want == nil {
				want = &ledgerModule{}
			}
			if want.Skip != "" {
				skipped++
				t.Skip(want.Skip)
			}
			analyzed++
			if want.Commit != "" && want.Commit != commit {
				t.Logf("the module is at revision %s; the review was at %s", commit, want.Commit)
			}
			seen := make(map[string]bool)
			for _, f := range rulesFindings(t, dir, "./...", optInRules) {
				total++
				rel, err := filepath.Rel(dir, f.File)
				if err != nil {
					t.Fatal(err)
				}
				key := ledgerFinding{Rule: f.Rule, File: filepath.ToSlash(rel), Symbol: f.Symbol, Code: sourceLine(t, f.File, f.Line)}.key()
				seen[key] = true
				entry := want.find(key)
				proven.check(t, f, entry, want.Commit == commit)
				path := ""
				if f.Rule == report.RuleProtectedData {
					path = protectedDataPath(f.Message)
					if path == "" {
						t.Errorf("no detection path for the message: %s", f.Message)
						path = "unknown"
					}
					byPath[path]++
					t.Logf("protected-data path %q: %s", path, key)
				}
				switch {
				case entry != nil && entry.Wrong:
					wrong++
					if path != "" {
						byPathWrong[path]++
					}
				case entry == nil:
					unreviewed++
					if path != "" {
						byPathUnreviewed[path]++
					}
					t.Logf("unreviewed opt-in candidate (%s): %s:%d: %s [%s]", f.Confidence, rel, f.Line, f.Message, f.Rule)
				}
			}
			for _, w := range want.Findings {
				if seen[w.key()] {
					continue
				}
				if want.Commit == commit {
					t.Errorf("reviewed opt-in finding is not reported: %s", w.key())
				} else {
					t.Logf("reviewed opt-in finding is not reported at revision %s (reviewed at %s): %s", commit, want.Commit, w.key())
				}
			}
		})
	}
}

// protectedDataPath names the check of protected-data that wrote a message, or
// returns "" for an unknown message. The precision of the checks differs much,
// so the test counts each one separately.
func protectedDataPath(message string) string {
	for _, path := range []struct{ name, text string }{
		{"after release", "after the release of "},
		{"wrong lock", " held, but not "},
		{"no lock", " without a lock; every known write holds "},
		{"unlocked call", "this call reads "},
		{"handout", " returns the same object at "},
		{"snapshot", " publishes is changed in place"},
		{"published", "an object sent on "},
		{"replaced", "this goroutine reads "},
		{"early write", " is written here, before the function takes "},
	} {
		if strings.Contains(message, path.text) {
			return path.name
		}
	}
	return ""
}

// TestProtectedDataPath checks the names against messages that the rule writes.
func TestProtectedDataPath(t *testing.T) {
	for _, tc := range []struct{ path, src string }{
		{"after release", `package demo

import "sync"

type item struct{ on bool }

type Store struct {
	mu    sync.Mutex
	items map[string]*item
}

func (s *Store) Set(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[id].on = true
}

func (s *Store) On(id string) bool {
	s.mu.Lock()
	it := s.items[id]
	s.mu.Unlock()
	return it.on
}
`},
		{"wrong lock", `package demo

import "sync"

type Store struct {
	mu    sync.Mutex
	other sync.Mutex
	n     int
}

func (s *Store) Set(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n = n
}

func (s *Store) Get() int {
	s.other.Lock()
	defer s.other.Unlock()
	return s.n
}
`},
		{"no lock", `package demo

import "sync"

type Store struct {
	mu sync.Mutex
	n  int
}

func (s *Store) Set(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n = n
}

func (s *Store) Get() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n
}

func (s *Store) Double() int { return 2 * s.n }
`},
		{"handout", `package demo

import "sync"

type Item struct{ Tags []string }

type Store struct {
	mu    sync.Mutex
	items map[string]*Item
}

func (s *Store) Item(id string) *Item {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.items[id]
}

func (s *Store) Clear(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[id].Tags = nil
}
`},
		{"early write", `package demo

import "sync"

type Store struct {
	mu sync.Mutex
	n  int
}

func (s *Store) Set(n int) {
	s.n = n
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
}
`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			dir := clitest.Module(t, map[string]string{"demo.go": tc.src})
			var got []string
			for _, f := range rulesFindings(t, dir, "./...", report.RuleProtectedData) {
				if f.Rule == report.RuleProtectedData {
					got = append(got, protectedDataPath(f.Message))
				}
			}
			if !slices.Equal(got, []string{tc.path}) {
				t.Errorf("paths = %q, want %q", got, tc.path)
			}
		})
	}
	if got := protectedDataPath("another message"); got != "" {
		t.Errorf("path of an unknown message = %q", got)
	}
}

// TestOptInLedger checks the opt-in review ledger structure.
func TestOptInLedger(t *testing.T) {
	validateLedger(t, readLedgerFile(t, optInPrecisionLedger))
}

// TestLedger checks the ledger itself.
func TestLedger(t *testing.T) {
	validateLedger(t, readLedgerFile(t, precisionLedger))
}

func validateLedger(t *testing.T, l ledger) {
	t.Helper()
	for name, m := range l {
		if m.Skip == "" && m.Commit == "" {
			t.Errorf("%s: no commit", name)
		}
		if name != "std" && m.Skip == "" && (m.URL == "" || len(m.Commit) != 40) {
			t.Errorf("%s: corpus.sh needs a URL and a full commit", name)
		}
		seen := make(map[string]bool)
		for _, f := range m.Findings {
			if f.Why == "" {
				t.Errorf("%s: no reason: %s", name, f.key())
			}
			if f.OnlyWithCaller && (f.Wrong || f.Proven) {
				t.Errorf("%s: a defect that needs a concurrent caller is not wrong, and has no proof: %s", name, f.key())
			}
			if f.Effect != "" && f.Effect != effectPractical && f.Effect != effectNone {
				t.Errorf("%s: unknown effect %q: %s", name, f.Effect, f.key())
			}
			if f.Wrong && f.Effect != "" {
				t.Errorf("%s: a wrong finding has no effect to judge: %s", name, f.key())
			}
			if seen[f.key()] {
				t.Errorf("%s: two entries: %s", name, f.key())
			}
			seen[f.key()] = true
		}
	}
}

// corpusDir returns the absolute path of GOTCHA_CORPUS, or skips the test if unset.
func corpusDir(t *testing.T) string {
	t.Helper()
	corpus := os.Getenv("GOTCHA_CORPUS")
	if corpus == "" {
		t.Skip("GOTCHA_CORPUS is not set")
	}
	// Subtests change the working directory.
	corpus, err := filepath.Abs(corpus)
	if err != nil {
		t.Fatal(err)
	}
	return corpus
}

func readLedgerFile(t *testing.T, path string) ledger {
	t.Helper()
	var l ledger
	readJSON(t, path, &l)
	return l
}

// logSilence logs the sum of the numbers that the races module wrote to
// the file: the pairs of accesses to the same memory by the result of the
// check, and the code that the analysis could not follow. Run the test
// with -v to see the numbers. They tell which rule keeps the most pairs
// silent; see races.Stats for each number.
func logSilence(t *testing.T, file string) {
	total, err := readRaceStats(file)
	if err != nil {
		t.Logf("no measurement: %v", err)
		return
	}
	t.Log("pairs of accesses to the same memory, by the result of the check:")
	logRankedReasons(t, total.Pairs)
	t.Log("code that the analysis did not follow:")
	t.Logf("  %-34s %6d", "accesses under a condition", total.Conditional)
	t.Logf("  %-34s %6d", "go statements, function not known", total.UnknownGo)
	t.Logf("  %-34s %6d", "calls through an interface", total.InterfaceCalls)
	t.Logf("  %-34s %6d", "calls of a function value", total.FuncValueCalls)
	t.Logf("  %-34s %6d", "truncated access summaries", total.TruncatedAccesses)
	t.Logf("  %-34s %6d", "truncated spawn summaries", total.TruncatedSpawns)
	t.Logf("  %-34s %6d", "truncated imported facts", total.TruncatedFacts)
	t.Logf("  %-34s %6d", "refined starter summaries", total.RefinedSummaries)
}

// runFindings runs gotcha with --config= and --format=json, returning the
// decoded findings or an error if the analysis did not complete.
func runFindings(t *testing.T, args ...string) ([]report.Finding, error) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "findings.json")
	status, _, errOut := clitest.Run(t, append([]string{"--config=", "--format=json", "--out=" + out}, args...)...)
	if status != cli.ExitClean && status != cli.ExitFindings {
		return nil, fmt.Errorf("status %d: %s", status, firstLine(errOut))
	}
	var doc struct {
		Findings []report.Finding `json:"findings"`
	}
	readJSON(t, out, &doc)
	clitest.CheckDecided(t, doc.Findings)
	return doc.Findings, nil
}

// rulesFindings runs the rules on the packages of pattern in dir.
// The configuration file and the baseline of the module do not apply. The
// test fails if the analysis does not complete.
func rulesFindings(t *testing.T, dir, pattern, rules string) []report.Finding {
	t.Helper()
	t.Chdir(dir)
	findings, err := runFindings(t, "--enable="+rules, pattern)
	if err != nil {
		t.Fatalf("the analysis did not complete (%v)", err)
	}
	return findings
}

// sourceLine returns line number line of a file, without the space around
// it.
func sourceLine(t *testing.T, file string, line int) string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	if line < 1 || line > len(lines) {
		t.Fatalf("%s has no line %d", file, line)
	}
	return strings.TrimSpace(lines[line-1])
}

// goEnv returns the value of a variable of the go command.
func goEnv(t *testing.T, name string) string {
	t.Helper()
	out, err := exec.Command("go", "env", name).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// revision returns the commit of the Git repository in dir, or "".
func revision(dir string) string {
	cmd := exec.Command("git", "rev-parse", "HEAD")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	if len(line) > 200 {
		line = line[:200] + "..."
	}
	return line
}
