package cli_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ryanfowler/gotcha/internal/cli"
	"github.com/ryanfowler/gotcha/internal/clitest"
)

// A command whose context ends before the analysis is complete gives no report.
func TestCanceledRun(t *testing.T) {
	dir := clitest.Module(t, map[string]string{"demo.go": demo})
	report := filepath.Join(dir, "report.txt")
	for _, args := range [][]string{
		{"."},
		{"--out=" + report, "."},
		{"--write-baseline=" + report, "."},
		{"--serve", "--port=0", "."},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		var out, errOut strings.Builder
		status := cli.Run(ctx, args, &out, &errOut)
		if want := "gotcha: the analysis stopped: context canceled\n"; status != cli.ExitInterrupted || out.String() != "" || errOut.String() != want {
			t.Errorf("%q: status = %d, stdout = %q, stderr = %q; want status %d and the error %q", args, status, out.String(), errOut.String(), cli.ExitInterrupted, want)
		}
		if _, err := os.Stat(report); !os.IsNotExist(err) {
			t.Errorf("%q wrote a file (stat error: %v)", args, err)
		}
	}
	// The next run is not different.
	if status, _, errOut := clitest.Run(t, "."); status != cli.ExitFindings {
		t.Errorf("after the canceled runs: status = %d, stderr = %q", status, errOut)
	}
}

// An interrupt signal stops the analysis, also while the go command runs.
func TestInterrupt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a process cannot send itself an interrupt")
	}
	clitest.Module(t, map[string]string{"demo.go": demo})
	// This go command tells that it started, and then does not end by itself.
	bin := t.TempDir()
	started := filepath.Join(bin, "started")
	script := "#!/bin/sh\n: >'" + started + "'\nexec sleep 60\n"
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	var out, errOut strings.Builder
	done := make(chan int, 1)
	go func() { done <- cli.Run(t.Context(), []string{"."}, &out, &errOut) }()
	// The go command starts after gotcha takes the signal. Before that, an
	// interrupt would end the test.
	for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Since(start) > 30*time.Second {
			t.Fatal("the go command did not start")
		}
	}
	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := self.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	select {
	case status := <-done:
		if status != cli.ExitInterrupted || out.String() != "" || !strings.Contains(errOut.String(), "the analysis stopped: interrupt") {
			t.Errorf("status = %d, stdout = %q, stderr = %q", status, out.String(), errOut.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the interrupt did not stop the analysis")
	}
}
