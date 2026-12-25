package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestCacheEnvFalse(t *testing.T) {
	t.Run("disables cache by default", func(t *testing.T) {
		for _, val := range []string{"false", "FALSE", "False"} {
			t.Run(val, func(t *testing.T) {
				t.Setenv("GOTCHA_CACHE", val)
				if dir := (&options{}).cachePath(); dir != "" {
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
				if dir := (&options{cache: true}).cachePath(); dir != wantDir {
					t.Fatalf("GOTCHA_CACHE=%s with -cache: got dir=%q, want %q", val, dir, wantDir)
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
		if status, out, errOut := gotcha(t, append(args, "-cache-dir="+cacheDir, "./app")...); status != exitClean {
			t.Fatalf("%v: status=%d out=%q err=%q", args, status, out, errOut)
		}
	}
	run()
	first := facts()
	run("-disable=time-layout")
	if again := facts(); !slices.Equal(first, again) {
		t.Errorf("a rule without facts changed the stored facts:\n%q\n%q", first, again)
	}
	run("-disable=goroutine-race")
	if again := facts(); len(again) <= len(first) {
		t.Error("a rule that changes the facts uses the old ones")
	}
}
