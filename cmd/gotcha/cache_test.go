package main

import (
	"os"
	"path/filepath"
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
