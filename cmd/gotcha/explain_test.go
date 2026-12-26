package main

import (
	"strings"
	"testing"
)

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
	module(t, map[string]string{
		"demo.go":       src,
		"inv/inv.go":    invSrc,
		"other/skip.go": "package other\nfunc F() {}\n",
	})

	// 1. Reported resource-leak: explanation on stderr, normal findings on stdout.
	status, out, errOut := gotcha(t, "--config=", "--enable=resource-leak", "--explain=demo.go:6", ".")
	if status != exitFindings {
		t.Fatalf("expected exitFindings, got %d (stderr=%s)", status, errOut)
	}
	if !strings.Contains(out, "resource-leak") {
		t.Errorf("expected normal finding on stdout, got: %s", out)
	}
	if !strings.Contains(errOut, "resource-leak: file from Open reported") || !strings.Contains(errOut, "demo.go:11") {
		t.Errorf("expected resource-leak explanation with leaking exit on stderr, got: %s", errOut)
	}

	// 2. Disproven suppression (all paths release): explains why suppressed.
	_, _, errOut = gotcha(t, "--config=", "--enable=resource-leak", "--explain=demo.go:17", ".")
	if !strings.Contains(errOut, "disproven: every feasible path releases or transfers ownership") {
		t.Errorf("expected disproven suppression explanation, got: %s", errOut)
	}

	// 3. Unknown handoff suppression: distinguishes unknown from disproven.
	_, _, errOut = gotcha(t, "--config=", "--enable=resource-leak", "--explain=demo.go:26", ".")
	if !strings.Contains(errOut, "unknown: ownership handed to unknown use") || !strings.Contains(errOut, "demo.go:30") {
		t.Errorf("expected unknown-use explanation with source location, got: %s", errOut)
	}

	// 4. Close before send: path was terminated by release, NOT unknown handoff.
	_, _, errOut = gotcha(t, "--config=", "--enable=resource-leak", "--explain=demo.go:35", ".")
	if !strings.Contains(errOut, "disproven: every feasible path releases or transfers ownership") {
		t.Errorf("expected disproven release explanation for CloseThenSend, got: %s", errOut)
	}

	// 5. --explain-race preserves race-only scope and does not emit resource-leak traces.
	_, _, errOut = gotcha(t, "--config=", "--explain-race=demo.go:6", ".")
	if strings.Contains(errOut, "resource-leak:") {
		t.Errorf("--explain-race should not emit resource-leak explanation, got: %s", errOut)
	}

	// 6. Lock-only run still marks analyzed files (must not say "file not analyzed").
	_, _, errOut = gotcha(t, "--config=", "--enable=locks", "--explain=demo.go:6", ".")
	if strings.Contains(errOut, "file not analyzed") {
		t.Errorf("lock-only --explain should mark analyzed file, got: %s", errOut)
	}

	// 7. Constructor-invariant branch exclusion traced via --explain.
	_, _, errOut = gotcha(t, "--config=", "--enable=goroutine-race", "--explain=inv/inv.go:26", "./inv")
	if !strings.Contains(errOut, "constructor invariant: export.acc is always non-nil") {
		t.Errorf("expected constructor invariant explanation, got: %s", errOut)
	}

	// 8. Unanalyzed file: clearly distinguished from suppressed candidate.
	_, _, errOut = gotcha(t, "--config=", "--enable=resource-leak", "--explain=other/skip.go:2", ".")
	if !strings.Contains(errOut, "file not analyzed") {
		t.Errorf("expected file not analyzed, got: %s", errOut)
	}

	// 9. Validation errors: empty, serve conflict, and combining with --explain-race.
	for _, args := range [][]string{
		{"--explain="},
		{"--explain=demo.go:6", "--serve"},
		{"--explain=demo.go:6", "--explain-race=demo.go:6"},
	} {
		if st, _, _ := gotcha(t, args...); st != exitError {
			t.Errorf("args %v: expected exitError, got %d", args, st)
		}
	}
}
