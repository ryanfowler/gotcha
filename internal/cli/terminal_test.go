package cli

import (
	"bytes"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRepositoryRoot(t *testing.T) {
	repo := t.TempDir()
	module := filepath.Join(repo, "svc", "api")
	if err := os.MkdirAll(module, 0o755); err != nil {
		t.Fatal(err)
	}
	// Without a repository here, the answer is not this directory tree.
	if got := repositoryRoot(module); got == repo {
		t.Errorf("without a repository, got %q", got)
	}
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := repositoryRoot(module); got != repo {
		t.Errorf("repositoryRoot = %q, want %q", got, repo)
	}
}

func TestStatusFormatLine(t *testing.T) {
	st := &status{c: newConsole(io.Discard, "never")}
	st.Packages(10, false)
	st.Done(false)
	st.Done(true)
	if got := st.formatLine('⠋', "analyzing", "1.2s", 80); got != "⠋ analyzing 2/10 packages (1 cached) · 1.2s" {
		t.Errorf("formatLine = %q", got)
	}
	st.Packages(72, true)
	for range 36 {
		st.Done(true)
	}
	if got := st.formatLine('⠋', "analyzing", "2.4s", 80); got != "⠋ analyzing 36/72 packages & deps (36 cached) · 2.4s" {
		t.Errorf("formatLine(deps) = %q", got)
	}
	// Narrow terminal must keep visible length below maxWidth so eraseLine stays on one row.
	narrow := st.formatLine('⠋', "analyzing", "2.4s", 35)
	if n := len([]rune(narrow)); n >= 35 {
		t.Errorf("narrow status line has %d runes, want < 35: %q", n, narrow)
	}
}

func TestFlagGroupsCoverAllFlags(t *testing.T) {
	var out, errOut bytes.Buffer
	status := Run(t.Context(), []string{"-h"}, &out, &errOut)
	if status != ExitClean || errOut.String() != "" {
		t.Fatalf("-h: status=%d stderr=%q", status, errOut.String())
	}
	var opts options
	fs := flag.NewFlagSet("gotcha", flag.ContinueOnError)
	opts.register(fs)
	fs.VisitAll(func(f *flag.Flag) {
		if !strings.Contains(out.String(), "  --"+f.Name) {
			t.Errorf("-h does not show --%s: it is in no group", f.Name)
		}
	})
}
