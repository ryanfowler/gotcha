package cli_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/cli"
	"github.com/ryanfowler/gotcha/internal/clitest"
)

func TestCacheEnvFalseCLI(t *testing.T) {
	dir := clitest.Module(t, map[string]string{
		"p.go": "package demo\n\nfunc F() int { return 1 }\n",
	})
	t.Setenv("GOTCHA_CACHE", "false")
	if status, out, errOut := clitest.Run(t, "./..."); status != cli.ExitClean || out != "" {
		t.Fatalf("GOTCHA_CACHE=false: status=%d out=%q err=%q", status, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "false")); !os.IsNotExist(err) {
		t.Fatalf("GOTCHA_CACHE=false must not create a ./false directory (stat err=%v)", err)
	}
}

// Without a flag, a variable, or a config file, a run uses the user's cache.
func TestCacheDefault(t *testing.T) {
	// The build cache of the go command must not move with the user's cache.
	goCache, err := exec.Command("go", "env", "GOCACHE").Output()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOCACHE", strings.TrimSpace(string(goCache)))
	t.Setenv("GOTCHA_CACHE", "")
	temp := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", temp)
	base, err := os.UserCacheDir()
	if err != nil || !strings.HasPrefix(base, temp) {
		t.Skipf("the test cannot move the user's cache %q: %v", base, err)
	}
	clitest.Module(t, map[string]string{"demo.go": demo})
	entries := func() int {
		files, err := filepath.Glob(filepath.Join(base, "gotcha", "*", "*.json"))
		if err != nil {
			t.Fatal(err)
		}
		return len(files)
	}

	const enable = "--enable=unsafe"
	_, want, _ := clitest.Run(t, enable, "--cache=false", ".")
	clitest.Run(t, enable, "--cache-dir=off", ".")
	clitest.Run(t, enable, "--explain=demo.go:28", ".")
	if n := entries(); n != 0 {
		t.Fatalf("runs without a cache stored %d results", n)
	}
	for _, label := range []string{"cold", "warm"} {
		if status, out, errOut := clitest.Run(t, enable, "."); status != cli.ExitFindings || out != want || errOut != "" {
			t.Errorf("%s: status = %d, stdout = %q, stderr = %q, want %q", label, status, out, errOut, want)
		}
		if n := entries(); n != 1 {
			t.Errorf("%s: the cache has %d results, want 1", label, n)
		}
	}

	// A cache directory that gotcha cannot use has no effect on the report.
	notDir := filepath.Join(temp, "file")
	if err := os.WriteFile(notDir, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	readOnly := filepath.Join(temp, "read-only")
	if err := os.Mkdir(readOnly, 0o555); err != nil {
		t.Fatal(err)
	}
	for _, cache := range []string{notDir, readOnly, "relative"} {
		t.Setenv("XDG_CACHE_HOME", cache)
		if status, out, errOut := clitest.Run(t, enable, "."); status != cli.ExitFindings || out != want || errOut != "" {
			t.Errorf("cache in %s: status = %d, stdout = %q, stderr = %q, want %q", cache, status, out, errOut, want)
		}
	}
}

// A run with a different selection of rules must use the facts of the first run.
func TestCacheKeepsFactsForOtherRules(t *testing.T) {
	clitest.Module(t, map[string]string{
		"dep/dep.go": "package dep\n\nfunc F() int { return 1 }\n",
		"app/app.go": "package app\n\nimport \"example.com/demo/dep\"\n\nfunc G() int { return dep.F() }\n",
	})
	cacheDir := t.TempDir()
	facts := func() []string {
		files, err := filepath.Glob(filepath.Join(cacheDir, "*", "*.facts"))
		if err != nil || len(files) == 0 {
			t.Fatalf("facts: %v, %v", files, err)
		}
		return files
	}
	run := func(args ...string) {
		if status, out, errOut := clitest.Run(t, append(args, "--cache-dir="+cacheDir, "./app")...); status != cli.ExitClean {
			t.Fatalf("%v: status=%d out=%q err=%q", args, status, out, errOut)
		}
	}
	run()
	first := facts()
	run("--disable=time-layout")
	if again := facts(); !slices.Equal(first, again) {
		t.Errorf("a rule without facts changed the stored facts:\n%q\n%q", first, again)
	}
	run("--disable=goroutine-race")
	if again := facts(); len(again) <= len(first) {
		t.Error("a rule that changes the facts uses the old ones")
	}
}

func TestDiskCache(t *testing.T) {
	dir := clitest.Module(t, map[string]string{
		"dep/dep.go": `package dep

func Spawn(f func()) {
	go f()
}
`,
		"app/app.go": `package app

import "example.com/demo/dep"

func Run() int {
	x := 0
	dep.Spawn(func() { x = 1 })
	return x
}
`,
	})
	cacheDir := filepath.Join(t.TempDir(), "cache")

	// 1. Cold run with --cache-dir populates cache and matches the output without a cache.
	status1, out1, err1 := clitest.Run(t, "--format=json", "--cache-dir="+cacheDir, "./...")
	if status1 != cli.ExitFindings {
		t.Fatalf("cold run: status=%d err=%s", status1, err1)
	}
	statusNoCache, outNoCache, errNoCache := clitest.Run(t, "--format=json", "--cache=false", "./...")
	if statusNoCache != cli.ExitFindings || out1 != outNoCache {
		t.Fatalf("cold vs uncached mismatch: status=%d err=%s\ncold:\n%s\nuncached:\n%s", statusNoCache, errNoCache, out1, outNoCache)
	}

	// Verify cache files were written.
	var cacheFiles []string
	filepath.WalkDir(cacheDir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".json") {
			cacheFiles = append(cacheFiles, p)
		}
		return nil
	})
	if len(cacheFiles) < 2 {
		t.Fatalf("expected at least 2 cache entries, got %d", len(cacheFiles))
	}

	// 2. Warm run returns identical output.
	status2, out2, err2 := clitest.Run(t, "--format=json", "--cache-dir="+cacheDir, "./...")
	if status2 != cli.ExitFindings || out2 != out1 {
		t.Fatalf("warm run mismatch: status=%d err=%s\nwarm:\n%s\ncold:\n%s", status2, err2, out2, out1)
	}

	// 3. Corrupting a cache file recovers transparently.
	clitest.Write(t, cacheFiles[0], "{corrupt")
	statusCorrupt, outCorrupt, errCorrupt := clitest.Run(t, "--format=json", "--cache-dir="+cacheDir, "./...")
	if statusCorrupt != cli.ExitFindings || outCorrupt != out1 {
		t.Fatalf("corrupt cache recovery failed: status=%d err=%s", statusCorrupt, errCorrupt)
	}

	// 4. Editing a dependency invalidates the importer's cache entry.
	clitest.Write(t, filepath.Join(dir, "dep/dep.go"), `package dep

func Spawn(f func()) {
	f()
}
`)
	if status, out, errOut := clitest.Run(t, "--cache-dir="+cacheDir, "./..."); status != cli.ExitClean || out != "" {
		t.Errorf("editing dependency should invalidate cache: status=%d out=%q err=%q", status, out, errOut)
	}

	// 5. --cache=false and --cache-dir=off override GOTCHA_CACHE.
	envCacheDir := filepath.Join(t.TempDir(), "env-cache")
	t.Setenv("GOTCHA_CACHE", envCacheDir)
	if status, _, errOut := clitest.Run(t, "--cache=false", "./..."); status != cli.ExitClean {
		t.Fatalf("--cache=false: status=%d err=%s", status, errOut)
	}
	if _, err := os.Stat(envCacheDir); !os.IsNotExist(err) {
		t.Errorf("--cache=false should not create cache dir: %v", err)
	}
	if status, _, errOut := clitest.Run(t, "--cache-dir=off", "./..."); status != cli.ExitClean {
		t.Fatalf("--cache-dir=off: status=%d err=%s", status, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "off")); !os.IsNotExist(err) {
		t.Errorf("--cache-dir=off must not create an 'off' directory")
	}
	if _, err := os.Stat(envCacheDir); !os.IsNotExist(err) {
		t.Errorf("--cache-dir=off should not create envCacheDir: %v", err)
	}
	// Enabling via GOTCHA_CACHE=<dir> writes entries into that directory.
	if status, _, errOut := clitest.Run(t, "./..."); status != cli.ExitClean {
		t.Fatalf("GOTCHA_CACHE=<dir>: status=%d err=%s", status, errOut)
	}
	if _, err := os.Stat(envCacheDir); err != nil {
		t.Errorf("GOTCHA_CACHE=<dir> should populate cache dir: %v", err)
	}
}

func TestDiskCacheEdgeCases(t *testing.T) {
	// 1. File-list pattern (command-line-arguments) reports findings on cold and warm runs.
	clitest.Module(t, map[string]string{
		"a.go": `package demo

func Race() int {
	x := 0
	go func() { x = 1 }()
	return x
}
`,
	})
	cacheDir := filepath.Join(t.TempDir(), "cache")
	for _, label := range []string{"cold", "warm"} {
		status, out, errOut := clitest.Run(t, "--cache-dir="+cacheDir, "a.go")
		if status != cli.ExitFindings || !strings.Contains(out, "[goroutine-race]") {
			t.Fatalf("file-list %s: status=%d out=%q err=%q", label, status, out, errOut)
		}
	}

	// 2. Changing go version in go.mod (1.22 -> 1.21) invalidates cache.
	loopDir := clitest.Module(t, map[string]string{
		"loop.go": `package demo

func Loop() {
	for i := 0; i < 3; i++ {
		go func() { _ = i }()
	}
}
`,
	})
	clitest.Write(t, filepath.Join(loopDir, "go.mod"), "module example.com/loop\n\ngo 1.22\n")
	loopCache := filepath.Join(t.TempDir(), "loop-cache")
	if status, out, errOut := clitest.Run(t, "--cache-dir="+loopCache, "."); status != cli.ExitClean || out != "" {
		t.Fatalf("go 1.22 should be clean: status=%d out=%q err=%q", status, out, errOut)
	}
	clitest.Write(t, filepath.Join(loopDir, "go.mod"), "module example.com/loop\n\ngo 1.21\n")
	if status, out, errOut := clitest.Run(t, "--cache-dir="+loopCache, "."); status != cli.ExitFindings || !strings.Contains(out, "[goroutine-race]") {
		t.Errorf("go 1.21 should invalidate cache and report loop-var race: status=%d out=%q err=%q", status, out, errOut)
	}

	// 3. Changing GOARCH via GOENV invalidates cache.
	archCache := filepath.Join(t.TempDir(), "arch-cache")
	envFile := filepath.Join(t.TempDir(), "go.env")
	// Go has no darwin/386, so the file also selects the system.
	setArch := func(arch string) { clitest.Write(t, envFile, "GOOS=linux\nGOARCH="+arch+"\n") }
	setArch("amd64")
	t.Setenv("GOENV", envFile)
	// unsafe-align is silent on amd64 and reports on 386.
	clitest.Module(t, map[string]string{
		"align.go": `package demo

import "unsafe"

func Cast() int64 {
	var x int
	return *(*int64)(unsafe.Pointer(&x))
}
`,
	})
	if status, out, errOut := clitest.Run(t, "--enable=unsafe-align", "--cache-dir="+archCache, "."); status != cli.ExitClean || out != "" {
		t.Fatalf("amd64 unsafe-align should be clean: status=%d out=%q err=%q", status, out, errOut)
	}
	setArch("386")
	if status, out, errOut := clitest.Run(t, "--enable=unsafe-align", "--cache-dir="+archCache, "."); status != cli.ExitFindings || !strings.Contains(out, "[unsafe-align]") {
		t.Errorf("GOENV GOARCH=386 should invalidate cache and report unsafe-align: status=%d out=%q err=%q", status, out, errOut)
	}
	// Restore amd64 for remaining checks in this test.
	setArch("amd64")

	// 4. --fix works from a warm cache.
	fixDir := clitest.Module(t, map[string]string{
		"fix.go": `package demo

import "sync/atomic"

type C struct{ n int64 }

func (c *C) Add()       { atomic.AddInt64(&c.n, 1) }
func (c *C) Get() int64 { return c.n }
`,
	})
	fixCache := filepath.Join(t.TempDir(), "fix-cache")
	if status, _, errOut := clitest.Run(t, "--enable=mixed-atomic-access", "--cache-dir="+fixCache, "."); status != cli.ExitFindings {
		t.Fatalf("warm-up before --fix: status=%d err=%s", status, errOut)
	}
	if status, out, errOut := clitest.Run(t, "--enable=mixed-atomic-access", "--cache-dir="+fixCache, "--fix", "."); status != cli.ExitClean || out != "" || !strings.Contains(errOut, "applied 1 fix ") {
		t.Fatalf("--fix from warm cache: status=%d out=%q err=%q", status, out, errOut)
	}
	gotFix, _ := os.ReadFile(filepath.Join(fixDir, "fix.go"))
	if !strings.Contains(string(gotFix), "atomic.LoadInt64(&c.n)") {
		t.Errorf("fix.go not updated from warm cache:\n%s", gotFix)
	}
}

func TestDiskCacheFactRuleInvalidation(t *testing.T) {
	clitest.Module(t, map[string]string{
		"c/c.go": `package c

import "sync/atomic"

type S struct {
	N int64
}

func (s *S) Inc() { atomic.AddInt64(&s.N, 1) }
`,
		"a/a.go": `package a

import "example.com/demo/c"

func Set(s *c.S) { s.N = 3 }
`,
	})
	cacheDir := filepath.Join(t.TempDir(), "fact-rule-cache")

	// 1. Default rules do not enable mixed-atomic-access, so c's cached
	// facts do not contain AtomicFields.
	if status, out, errOut := clitest.Run(t, "--cache-dir="+cacheDir, "./a"); status != cli.ExitClean || out != "" {
		t.Fatalf("default rules: status=%d out=%q err=%q", status, out, errOut)
	}

	// 2. Enabling mixed-atomic-access must use a distinct fact cache key
	// so c is re-analyzed with AtomicFields exported and ./a reports it.
	if status, out, errOut := clitest.Run(t, "--cache-dir="+cacheDir, "--enable=locks,unsafe,races,mixed-atomic-access", "./a"); status != cli.ExitFindings || !strings.Contains(out, "[mixed-atomic-access]") {
		t.Fatalf("with mixed-atomic-access: status=%d out=%q err=%q", status, out, errOut)
	}
}

func TestDiskCacheCorruptFactsRecovery(t *testing.T) {
	clitest.Module(t, map[string]string{
		"b/b.go": `package b

import "sync/atomic"

type S struct {
	N int64
}

func (s *S) Inc() { atomic.AddInt64(&s.N, 1) }
`,
		"a/a.go": `package a

import "example.com/demo/b"

func Set(s *b.S) { s.N = 3 }
`,
	})
	cacheDir := filepath.Join(t.TempDir(), "corrupt-cache")

	// Warm the cache.
	if status, out, errOut := clitest.Run(t, "--cache-dir="+cacheDir, "--enable=mixed-atomic-access", "./a"); status != cli.ExitFindings || !strings.Contains(out, "[mixed-atomic-access]") {
		t.Fatalf("warm-up: status=%d out=%q err=%q", status, out, errOut)
	}

	// Find all .facts files and overwrite them with garbage, then with empty files.
	var factFiles []string
	if err := filepath.WalkDir(cacheDir, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, ".facts") {
			factFiles = append(factFiles, path)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(factFiles) == 0 {
		t.Fatal("expected at least one .facts file in cache")
	}

	// Delete .json root entries so ./a must re-read dependency .facts files.
	clearJSON := func() {
		_ = filepath.WalkDir(cacheDir, func(path string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(path, ".json") {
				_ = os.Remove(path)
			}
			return nil
		})
	}

	for _, payload := range []string{"corrupt-garbage-data", ""} {
		clearJSON()
		for _, f := range factFiles {
			clitest.Write(t, f, payload)
		}
		status, out, errOut := clitest.Run(t, "--cache-dir="+cacheDir, "--enable=mixed-atomic-access", "./a")
		if status != cli.ExitFindings || !strings.Contains(out, "[mixed-atomic-access]") {
			t.Fatalf("recovery (payload len=%d): status=%d out=%q err=%q", len(payload), status, out, errOut)
		}
	}
}

func TestCachePartialRebuildTypeIdentity(t *testing.T) {
	dir := clitest.Module(t, map[string]string{
		"c/c.go": `package c

type T struct{ V int }
`,
		"b/b.go": `package b

import (
	"time"
	"example.com/demo/c"
)

func F() *c.T { return &c.T{V: 1} }
func G(d time.Duration) time.Duration { return d }
`,
		"a/a.go": `package a

import (
	"time"
	"example.com/demo/b"
	"example.com/demo/c"
)

func Use() (*c.T, time.Duration) {
	var t *c.T = b.F()
	return t, b.G(time.Second)
}
`,
	})
	cacheDir := t.TempDir()

	// Cold cache with --enable=unsafe-align (no dep analyzers, so the dependencies give only their types).
	if status, out, errOut := clitest.Run(t, "--enable=unsafe-align", "--cache-dir="+cacheDir, "./..."); status != cli.ExitClean {
		t.Fatalf("cold unsafe-align cache: status=%d out=%q err=%q", status, out, errOut)
	}

	// Cold cache with default rules.
	statusUncached, outUncached, errUncached := clitest.Run(t, "--cache=false", "./...")
	if statusUncached != cli.ExitClean {
		t.Fatalf("uncached: status=%d out=%q err=%q", statusUncached, outUncached, errUncached)
	}
	if status, out, errOut := clitest.Run(t, "--cache-dir="+cacheDir, "./..."); status != statusUncached || out != outUncached {
		t.Fatalf("cold default cache: status=%d out=%q err=%q", status, out, errOut)
	}

	// Edit middle package b so c is a cache hit while b and a rebuild.
	bPath := filepath.Join(dir, "b", "b.go")
	src, err := os.ReadFile(bPath)
	if err != nil {
		t.Fatal(err)
	}
	clitest.Write(t, bPath, string(src)+"\n// edited\n")
	if status, out, errOut := clitest.Run(t, "--cache-dir="+cacheDir, "./..."); status != statusUncached || out != outUncached {
		t.Fatalf("partial cache rebuild: status=%d out=%q err=%q", status, out, errOut)
	}
}
