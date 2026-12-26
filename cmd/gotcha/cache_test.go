package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCacheEnvFalse(t *testing.T) {
	t.Run("disables the cache", func(t *testing.T) {
		for _, val := range []string{"false", "FALSE", "False"} {
			t.Run(val, func(t *testing.T) {
				t.Setenv("GOTCHA_CACHE", val)
				if dir := (&options{cache: true}).cachePath(); dir != "" {
					t.Fatalf("GOTCHA_CACHE=%s: got dir=%q, want no cache", val, dir)
				}
			})
		}
	})

	t.Run("dash-cache flag uses user cache dir instead of ./false", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_CACHE_HOME", xdg)
		base, err := os.UserCacheDir()
		if err != nil || base == "" {
			t.Skipf("os.UserCacheDir unavailable: %v", err)
		}
		wantDir := filepath.Join(base, "gotcha")

		for _, val := range []string{"false", "FALSE", "False"} {
			t.Run(val, func(t *testing.T) {
				t.Setenv("GOTCHA_CACHE", val)
				if dir := (&options{cache: true, cacheExplicit: true}).cachePath(); dir != wantDir {
					t.Fatalf("GOTCHA_CACHE=%s with --cache: got dir=%q, want %q", val, dir, wantDir)
				}
			})
		}
	})

	t.Run("CLI does not create ./false directory", func(t *testing.T) {
		dir := module(t, map[string]string{
			"p.go": "package demo\n\nfunc F() int { return 1 }\n",
		})
		t.Setenv("GOTCHA_CACHE", "false")
		if status, out, errOut := gotcha(t, "./..."); status != exitClean || out != "" {
			t.Fatalf("GOTCHA_CACHE=false: status=%d out=%q err=%q", status, out, errOut)
		}
		if _, err := os.Stat(filepath.Join(dir, "false")); !os.IsNotExist(err) {
			t.Fatalf("GOTCHA_CACHE=false must not create a ./false directory (stat err=%v)", err)
		}
	})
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
	module(t, map[string]string{"demo.go": demo})
	entries := func() int {
		files, err := filepath.Glob(filepath.Join(base, "gotcha", "*", "*.json"))
		if err != nil {
			t.Fatal(err)
		}
		return len(files)
	}

	const enable = "--enable=unsafe"
	_, want, _ := gotcha(t, enable, "--cache=false", ".")
	gotcha(t, enable, "--cache-dir=off", ".")
	gotcha(t, enable, "--explain=demo.go:28", ".")
	if n := entries(); n != 0 {
		t.Fatalf("runs without a cache stored %d results", n)
	}
	for _, label := range []string{"cold", "warm"} {
		if status, out, errOut := gotcha(t, enable, "."); status != exitFindings || out != want || errOut != "" {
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
		if status, out, errOut := gotcha(t, enable, "."); status != exitFindings || out != want || errOut != "" {
			t.Errorf("cache in %s: status = %d, stdout = %q, stderr = %q, want %q", cache, status, out, errOut, want)
		}
	}
}

// A run with a different selection of rules must use the facts of the first run.
func TestCacheKeepsFactsForOtherRules(t *testing.T) {
	module(t, map[string]string{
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
		if status, out, errOut := gotcha(t, append(args, "--cache-dir="+cacheDir, "./app")...); status != exitClean {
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
