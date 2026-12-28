package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/cli"
	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

const rlockWrites = `package demo

import "sync"

type Options struct{ Rate, Burst int }

type Cache struct {
	mu      sync.RWMutex
	other   sync.RWMutex
	options Options
	name    string
	size    int
}

func (c *Cache) Set(rate, burst int, name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.options.Rate = rate
	c.options.Burst = burst
	c.name = name
}

func (c *Cache) Resize(n int) {
	c.other.Lock()
	defer c.other.Unlock()
	c.size = n
}

func (c *Cache) Reload(rate, burst int, name string) {
	c.mu.RLock()
	c.options.Rate = rate
	c.options.Burst = burst
	func() { c.name = name }()
	c.mu.RUnlock()

	c.other.RLock()
	c.size = 0
	c.other.RUnlock()
}

func (c *Cache) Rename(name string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	c.name = name
}
`

// rlockMessages returns the start of the message of each write-under-rlock finding.
func rlockMessages(t *testing.T, args ...string) string {
	t.Helper()
	var out []string
	for _, f := range clitest.JSONReport(t, append(args, "--enable=write-under-rlock", ".")...).Findings {
		if f.Rule == report.RuleWriteUnderRLock {
			fields, _, _ := strings.Cut(f.Message, " written")
			fn, _, _ := strings.Cut(f.Symbol, ":")
			out = append(out, fn+" "+fields)
		}
	}
	return strings.Join(out, "\n")
}

func TestReadLockWritesOfOneFunction(t *testing.T) {
	const (
		all    = "(*Cache).Reload fields Options.Rate, Options.Burst, and Cache.name are"
		size   = "(*Cache).Reload field Cache.size is" // a different lock
		rename = "(*Cache).Rename field Cache.name is"
	)
	dir := clitest.Module(t, map[string]string{"demo.go": rlockWrites})
	source := filepath.Join(dir, "demo.go")
	want := strings.Join([]string{all, size, rename}, "\n")
	for _, run := range []string{"first", "cached"} {
		if got := rlockMessages(t); got != want {
			t.Errorf("%s run:\n%s\nwant:\n%s", run, got, want)
		}
	}

	// A comment removes only the write on its line, also if this is the first write.
	for _, tc := range []struct{ line, left string }{
		{"\tc.mu.RLock()\n\tc.options.Rate = rate", "(*Cache).Reload fields Options.Burst and Cache.name are"},
		{"\tc.mu.RLock()\n\tc.options.Rate = rate\n\tc.options.Burst = burst", "(*Cache).Reload fields Options.Rate and Cache.name are"},
	} {
		clitest.Write(t, source, strings.Replace(rlockWrites, tc.line, tc.line+" //gotcha:ignore write-under-rlock checked", 1))
		if got, want := rlockMessages(t), strings.Join([]string{tc.left, size, rename}, "\n"); got != want {
			t.Errorf("with a comment after %q:\n%s\nwant:\n%s", tc.line, got, want)
		}
	}

	// A baseline has the single writes, so it does not accept a write that comes later.
	clitest.Write(t, source, strings.Replace(rlockWrites, "\tc.options.Burst = burst\n\tfunc()", "\tfunc()", 1))
	baseline := filepath.Join(dir, "baseline.json")
	if status, _, errOut := clitest.Run(t, "--enable=write-under-rlock", "--write-baseline="+baseline, "."); status != cli.ExitClean {
		t.Fatalf("status = %d: %s", status, errOut)
	}
	data, err := os.ReadFile(baseline)
	if err != nil {
		t.Fatal(err)
	}
	for _, symbol := range []string{"(*Cache).Reload:Options.Rate", "(*Cache).Reload:Cache.name", "(*Cache).Reload:Cache.size", "(*Cache).Rename:Cache.name"} {
		if !strings.Contains(string(data), `"`+symbol+`"`) {
			t.Errorf("the baseline has no entry for %s:\n%s", symbol, data)
		}
	}
	if got := rlockMessages(t, "--baseline="+baseline); got != "" {
		t.Errorf("the baseline does not accept its findings:\n%s", got)
	}
	clitest.Write(t, source, rlockWrites)
	if got, want := rlockMessages(t, "--baseline="+baseline), "(*Cache).Reload field Options.Burst is"; got != want {
		t.Errorf("a new write with the baseline:\n%s\nwant:\n%s", got, want)
	}
}
