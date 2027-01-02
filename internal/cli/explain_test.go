package cli_test

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/cli"
	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestExplain(t *testing.T) {
	status, out, _ := clitest.Run(t, "explain")
	if status != cli.ExitClean || strings.Count(out, "\n") < len(report.Rules) ||
		!strings.Contains(out, "Races:\n") ||
		!regexp.MustCompile(`(?m)^  goroutine-race +error  `).MatchString(out) ||
		!strings.Contains(out, "(opt-in)") || !strings.Contains(out, "(if supported)") {
		t.Errorf("explain: status = %d, output:\n%s", status, out)
	}
	status, out, _ = clitest.Run(t, "explain", "mixed-atomic-access")
	for _, want := range []string{
		"mixed-atomic-access · races module · warning\n",
		"gotcha --enable=races,mixed-atomic-access ./...\n",
		"//gotcha:ignore mixed-atomic-access <reason>\n",
	} {
		if status != cli.ExitClean || !strings.Contains(out, want) {
			t.Errorf("explain mixed-atomic-access: status = %d, want %q in the output:\n%s", status, want, out)
		}
	}
	if _, out, _ = clitest.Run(t, "explain", "goroutine-race"); !strings.Contains(out, "gotcha --disable=goroutine-race ./...\n") {
		t.Errorf("explain goroutine-race:\n%s", out)
	}
	if _, out, _ = clitest.Run(t, "explain", "header-after-reply"); !strings.Contains(out, "_test.go") {
		t.Errorf("explain header-after-reply does not tell about tests:\n%s", out)
	}
	if status, _, errOut := clitest.Run(t, "explain", "nope"); status != cli.ExitError || !strings.Contains(errOut, `unknown rule "nope"`) {
		t.Errorf("explain nope: status = %d, stderr = %q", status, errOut)
	}
}

func TestExplainFlags(t *testing.T) {
	for _, arg := range []string{"-h", "--help"} {
		status, out, errOut := clitest.Run(t, "explain", arg)
		if status != cli.ExitClean || errOut != "" || !strings.Contains(out, "gotcha explain [flags] [rule]") || !strings.Contains(out, "--color") || strings.Contains(out, "--baseline") {
			t.Errorf("explain %s: status = %d, stdout = %q, stderr = %q", arg, status, out, errOut)
		}
	}
	for _, args := range [][]string{nil, {"goroutine-race"}} {
		if _, out, _ := clitest.Run(t, append([]string{"explain", "--color=always"}, args...)...); !strings.Contains(out, "\x1b[") {
			t.Errorf("explain --color=always %q has no colors", args)
		}
	}
	if status, _, errOut := clitest.Run(t, "explain", "--color=blue"); status != cli.ExitError || !strings.Contains(errOut, `"gotcha explain -h"`) {
		t.Errorf("explain --color=blue: status = %d, stderr = %q", status, errOut)
	}
}

func TestExplainFlag(t *testing.T) {
	src := `package demo

import "os"

func LeakFile(path string, fail bool) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if fail {
		return nil, os.ErrInvalid
	}
	return f, nil
}

func SafeClosedFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return nil
}

func UnknownHandoff(path string, ch chan<- *os.File) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	ch <- f
	return nil
}

func CloseThenSend(path string, ch chan<- *os.File) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	f.Close()
	ch <- f
	return nil
}
`
	invSrc := `package inv

import (
	"sync"
	"time"
)

type account struct{ mu sync.Mutex }

type export struct {
	mu   sync.Mutex
	acc  *account
	rtmr *time.Timer
}

func NewExport() *export {
	e := &export{acc: &account{}}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rtmr = time.AfterFunc(time.Second, e.check)
	return e
}

func (e *export) check() {
	if e.acc == nil {
		if e.rtmr != nil {
			e.rtmr.Stop()
		}
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.rtmr != nil {
		e.rtmr.Stop()
	}
}
`
	dir := clitest.WriteModule(t, map[string]string{
		"demo.go":       src,
		"inv/inv.go":    invSrc,
		"other/skip.go": "package other\nfunc F() {}\n",
	})

	t.Run("reported-leak", func(t *testing.T) {
		t.Parallel()
		// 1. Reported resource-leak: explanation on stderr, normal findings on stdout.
		status, out, errOut := clitest.RunIn(t, dir, "--config=", "--enable=resource-leak", "--explain=demo.go:6", ".")
		if status != cli.ExitFindings {
			t.Fatalf("expected cli.ExitFindings, got %d (stderr=%s)", status, errOut)
		}
		if !strings.Contains(out, "resource-leak") {
			t.Errorf("expected normal finding on stdout, got: %s", out)
		}
		if !strings.Contains(errOut, "resource-leak: file from Open reported") || !strings.Contains(errOut, "demo.go:11") {
			t.Errorf("expected resource-leak explanation with leaking exit on stderr, got: %s", errOut)
		}
	})

	t.Run("disproven-suppression", func(t *testing.T) {
		t.Parallel()
		// 2. Disproven suppression (all paths release): explains why suppressed.
		_, _, errOut := clitest.RunIn(t, dir, "--config=", "--enable=resource-leak", "--explain=demo.go:17", ".")
		if !strings.Contains(errOut, "disproven: every feasible path releases or transfers ownership") {
			t.Errorf("expected disproven suppression explanation, got: %s", errOut)
		}
	})

	t.Run("unknown-handoff", func(t *testing.T) {
		t.Parallel()
		// 3. Unknown handoff suppression: distinguishes unknown from disproven.
		_, _, errOut := clitest.RunIn(t, dir, "--config=", "--enable=resource-leak", "--explain=demo.go:26", ".")
		if !strings.Contains(errOut, "unknown: ownership handed to unknown use") || !strings.Contains(errOut, "demo.go:30") {
			t.Errorf("expected unknown-use explanation with source location, got: %s", errOut)
		}
	})

	t.Run("close-before-send", func(t *testing.T) {
		t.Parallel()
		// 4. Close before send: path was terminated by release, NOT unknown handoff.
		_, _, errOut := clitest.RunIn(t, dir, "--config=", "--enable=resource-leak", "--explain=demo.go:35", ".")
		if !strings.Contains(errOut, "disproven: every feasible path releases or transfers ownership") {
			t.Errorf("expected disproven release explanation for CloseThenSend, got: %s", errOut)
		}
	})

	t.Run("explain-race-scope", func(t *testing.T) {
		t.Parallel()
		// 5. --explain-race preserves race-only scope and does not emit resource-leak traces.
		_, _, errOut := clitest.RunIn(t, dir, "--config=", "--explain-race=demo.go:6", ".")
		if strings.Contains(errOut, "resource-leak:") {
			t.Errorf("--explain-race should not emit resource-leak explanation, got: %s", errOut)
		}
	})

	t.Run("lock-only-analyzed", func(t *testing.T) {
		t.Parallel()
		// 6. Lock-only run still marks analyzed files (must not say "file not analyzed").
		_, _, errOut := clitest.RunIn(t, dir, "--config=", "--enable=locks", "--explain=demo.go:6", ".")
		if strings.Contains(errOut, "file not analyzed") {
			t.Errorf("lock-only --explain should mark analyzed file, got: %s", errOut)
		}
	})

	t.Run("constructor-invariant", func(t *testing.T) {
		t.Parallel()
		// 7. Constructor-invariant branch exclusion traced via --explain.
		_, _, errOut := clitest.RunIn(t, dir, "--config=", "--enable=goroutine-race", "--explain=inv/inv.go:26", "./inv")
		if !strings.Contains(errOut, "constructor invariant: export.acc is always non-nil") {
			t.Errorf("expected constructor invariant explanation, got: %s", errOut)
		}
	})

	t.Run("unanalyzed-file", func(t *testing.T) {
		t.Parallel()
		// 8. Unanalyzed file: clearly distinguished from suppressed candidate.
		_, _, errOut := clitest.RunIn(t, dir, "--config=", "--enable=resource-leak", "--explain=other/skip.go:2", ".")
		if !strings.Contains(errOut, "file not analyzed") {
			t.Errorf("expected file not analyzed, got: %s", errOut)
		}
	})

	t.Run("validation-errors", func(t *testing.T) {
		t.Parallel()
		// 9. Validation errors: empty, serve conflict, and combining with --explain-race.
		for _, args := range [][]string{
			{"--explain="},
			{"--explain=demo.go:6", "--serve"},
			{"--explain=demo.go:6", "--explain-race=demo.go:6"},
		} {
			if st, _, _ := clitest.RunIn(t, dir, args...); st != cli.ExitError {
				t.Errorf("args %v: expected cli.ExitError, got %d", args, st)
			}
		}
	})
}

func TestExplainRaceSelection(t *testing.T) {
	dir := clitest.WriteModule(t, map[string]string{"demo.go": demo, "other/other.go": "package other\n"})
	for _, args := range [][]string{{"--explain-race="}, {"--explain-race=missing.go:1"}, {"--explain-race=demo.go:1", "--disable=races"}, {"--explain-race=demo.go:1", "--serve"}} {
		if status, _, msg := clitest.RunIn(t, dir, args...); status != cli.ExitError {
			t.Errorf("%v: %d %s", args, status, msg)
		}
	}
	t.Run("unanalyzed", func(t *testing.T) {
		t.Parallel()
		if _, _, msg := clitest.RunIn(t, dir, "--explain-race=other/other.go:1", "."); !strings.Contains(msg, "file not analyzed") {
			t.Error(msg)
		}
	})
	t.Run("inferred", func(t *testing.T) {
		t.Parallel()
		line := strings.Count(strings.Split(demo, "return n + s.n")[0], "\n") + 1
		if _, _, msg := clitest.RunIn(t, dir, "--explain-race=demo.go:"+strconv.Itoa(line), "."); !strings.Contains(msg, "Store.n: inferred") {
			t.Error(msg)
		}
	})
}
