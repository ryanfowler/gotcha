package main

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/suite"
)

func TestCacheEnvFalse(t *testing.T) {
	s, err := suite.New(suite.Config{Locks: locks.DefaultConfig()})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("disables cache by default", func(t *testing.T) {
		for _, val := range []string{"false", "FALSE", "False"} {
			t.Run(val, func(t *testing.T) {
				t.Setenv("GOTCHA_CACHE", val)
				if c := openDiskCache(&options{}, s, time.Now()); c != nil {
					t.Fatalf("GOTCHA_CACHE=%s: expected nil diskCache, got dir=%q", val, c.dir)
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
				c := openDiskCache(&options{cache: true}, s, time.Now())
				if c == nil {
					t.Fatalf("GOTCHA_CACHE=%s with -cache: expected non-nil diskCache", val)
				}
				if c.dir != wantDir {
					t.Fatalf("GOTCHA_CACHE=%s with -cache: got dir=%q, want %q", val, c.dir, wantDir)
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

func TestCachePrune(t *testing.T) {
	now := time.Now()
	old, recent := now.Add(-maxUnused-time.Hour), now.Add(-maxUnused+time.Hour)
	key := strings.Repeat("ab", sha256.Size)
	c := &diskCache{dir: t.TempDir()}
	write := func(name string, at time.Time) {
		t.Helper()
		file := filepath.Join(c.dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, at, at); err != nil {
			t.Fatal(err)
		}
	}
	exists := func(name string) bool {
		_, err := os.Stat(filepath.Join(c.dir, filepath.FromSlash(name)))
		return err == nil
	}
	removed := []string{"ab/" + key + ".facts", "ab/" + key + ".json", "ab/" + tempPrefix + "123"}
	kept := []string{"notes.json", "ab/notes.json", "ab/" + key + ".txt", "cd/" + key + ".json", "src/" + key + ".json", "ab/" + key + "0.json"}
	for _, name := range slices.Concat(removed, kept) {
		write(name, old)
	}
	used := "ab/" + strings.Repeat("ab", sha256.Size-1) + "cd.json"
	write(used, recent)

	c.prune(now)
	for _, name := range removed {
		if exists(name) {
			t.Errorf("%s is old, but the cache keeps it", name)
		}
	}
	for _, name := range append(kept, used) {
		if !exists(name) {
			t.Errorf("the cache removed %s", name)
		}
	}

	// The next run on the same day does not search again.
	write(removed[0], old)
	c.prune(now.Add(time.Hour))
	if !exists(removed[0]) {
		t.Error("the cache searched for old files two times in one day")
	}
	c.prune(now.Add(pruneInterval + time.Minute))
	if exists(removed[0]) {
		t.Error("the cache did not search for old files after one day")
	}

	// A file that a run uses again becomes new.
	write(removed[0], old)
	markUsed(filepath.Join(c.dir, filepath.FromSlash(removed[0])), now)
	c.prune(now.Add(2*pruneInterval + time.Hour))
	if !exists(removed[0]) {
		t.Error("the cache removed a file that a run used")
	}

	var off *diskCache
	off.prune(now)
	(&diskCache{dir: filepath.Join(c.dir, "missing")}).prune(now)
	if exists("missing") {
		t.Error("prune made the directory of the cache")
	}
}
