package leaks

import (
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestParallelChecksMatchSequential(t *testing.T) {
	cfg := Config{}
	enabled := enabledChecks(cfg)

	var seqFindings, parFindings []claim.Finding
	var seqDiags, parDiags []analysis.Diagnostic
	probe := &analysis.Analyzer{
		Name:     "gotchaparallelprobe",
		Doc:      "compares sequential and parallel execution of all leaks and security checks",
		Requires: append([]*analysis.Analyzer{engine.Syntax, report.MetaAnalyzer, engine.Analyzer}, FactAnalyzers(cfg)...),
		Run: func(pass *analysis.Pass) (any, error) {
			makeChecker := func(diags *[]analysis.Diagnostic) *inspect.Checker {
				p := *pass
				p.Report = func(d analysis.Diagnostic) { *diags = append(*diags, d) }
				c := inspect.NewChecker(&p, cfg)
				c.Helpers, c.HelpersFound = pass.ResultOf[inspect.HelperAnalyzer].(inspect.Helpers)
				return c
			}
			seqFindings = runChecks(makeChecker(&seqDiags), enabled, math.MaxInt)
			parFindings = runChecks(makeChecker(&parDiags), enabled, 0)
			return nil, nil
		},
	}

	dir := analyzertest.WriteFiles(t, map[string]string{
		"p/p.go": `package p

import (
	"context"
	"crypto/md5"
	"os"
	"strings"
)

func Leak(ctx context.Context) int {
	ch := make(chan int)
	go func() { ch <- 1 }()
	select {
	case v := <-ch:
		return v
	case <-ctx.Done():
		return 0
	}
}

func FileMode(name string) error {
	return os.WriteFile(name, []byte("hi"), 644)
}

func WeakHash(data []byte) [16]byte {
	return md5.Sum(data)
}

func BadTrim(s string) string {
	return strings.TrimLeft(s, "prefix_")
}

func BadCount(s string) []string {
	return strings.SplitN(s, ",", 0)
}
`,
	})
	analyzertest.Run(t, dir, probe, "p")

	if len(seqFindings) < 4 {
		t.Fatalf("expected at least 4 findings from test package, got %d", len(seqFindings))
	}
	if !reflect.DeepEqual(seqFindings, parFindings) {
		t.Fatalf("parallel findings differ from sequential:\nseq (%d): %+v\npar (%d): %+v", len(seqFindings), seqFindings, len(parFindings), parFindings)
	}
	if !reflect.DeepEqual(seqDiags, parDiags) {
		t.Fatalf("parallel diagnostics differ from sequential:\nseq (%d): %+v\npar (%d): %+v", len(seqDiags), seqDiags, len(parDiags), parDiags)
	}
}

func TestParallelChecksFirstCheckWins(t *testing.T) {
	var seqFindings, parFindings []claim.Finding
	var seqDiags, parDiags []analysis.Diagnostic
	probe := &analysis.Analyzer{
		Name:     "gotchaparallelorderprobe",
		Doc:      "verifies first-check-wins deduplication in parallel mode",
		Requires: []*analysis.Analyzer{engine.Syntax, report.MetaAnalyzer, engine.Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			var synthetic []checkEntry
			rules := []string{
				report.RuleGoroutineLeak,
				report.RuleGoroutineLeak,
				report.RuleResourceLeak,
				report.RuleHTTPBodyLeak,
				report.RuleMissingSignal,
				report.RuleAfterCancel,
				report.RuleUseAfterError,
				report.RuleEarlyUse,
				report.RuleTypedNil,
			}
			for idx, rule := range rules {
				r := rule
				i := idx
				synthetic = append(synthetic, checkEntry{
					rule: r,
					run: func(c *inspect.Checker) {
						if len(c.Prog.Funcs) == 0 {
							return
						}
						fn := c.Prog.Funcs[0]
						// Checks 0 and 1 of one rule emit at the exact same position; check 0 must win.
						if i == 0 || i == 1 {
							c.Emit(fn, r, fn.Pos(), fn.Name(), "title "+strconv.Itoa(i), "msg", nil)
						}
					},
				})
			}
			makeChecker := func(diags *[]analysis.Diagnostic) *inspect.Checker {
				p := *pass
				p.Report = func(d analysis.Diagnostic) { *diags = append(*diags, d) }
				return inspect.NewChecker(&p, Config{})
			}
			seqFindings = runChecks(makeChecker(&seqDiags), synthetic, math.MaxInt)
			parFindings = runChecks(makeChecker(&parDiags), synthetic, 0)
			return nil, nil
		},
	}

	dir := analyzertest.WriteFiles(t, map[string]string{
		"p/p.go": `package p

func F() {}
`,
	})
	analyzertest.Run(t, dir, probe, "p")

	if len(seqFindings) != 1 || seqFindings[0].Title != "title 0" {
		t.Fatalf("unexpected sequential findings: %+v", seqFindings)
	}
	if !reflect.DeepEqual(seqFindings, parFindings) {
		t.Fatalf("parallel findings %+v != sequential findings %+v", parFindings, seqFindings)
	}
	if !reflect.DeepEqual(seqDiags, parDiags) {
		t.Fatalf("parallel diagnostics %+v != sequential diagnostics %+v", parDiags, seqDiags)
	}
}

// The driver can handle a panic only in the goroutine of the analyzer.
func TestParallelChecksPanic(t *testing.T) {
	enabled := make([]checkEntry, 8)
	for i := range enabled {
		enabled[i].run = func(*inspect.Checker) { panic("defect") }
	}
	probe := &analysis.Analyzer{
		Name:     "gotchaparallelpanicprobe",
		Doc:      "a check with a defect",
		Requires: []*analysis.Analyzer{engine.Syntax, report.MetaAnalyzer, engine.Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			defer func() {
				if text := fmt.Sprint(recover()); !strings.Contains(text, "defect") || !strings.Contains(text, "parallel_test.go") {
					t.Errorf("want the panic of the check with its stack, got %q", text)
				}
			}()
			runChecks(inspect.NewChecker(pass, Config{}), enabled, 0)
			return nil, nil
		},
	}
	analyzertest.Run(t, analyzertest.WriteFiles(t, map[string]string{"p/p.go": "package p\n\nfunc F() {}\n"}), probe, "p")
}
