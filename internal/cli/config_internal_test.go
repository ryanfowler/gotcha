package cli

import (
	"bytes"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCacheEnvFalseUnit(t *testing.T) {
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
}

// TestCachePath checks the order of the flags, the environment, and the config file.
func TestCachePath(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	base, err := os.UserCacheDir()
	if err != nil {
		t.Skip(err)
	}
	standard, dir := filepath.Join(base, "gotcha"), t.TempDir()
	inDir := filepath.Join(dir, "c")
	for _, tc := range []struct {
		config, env string
		args        []string
		want        string
	}{
		// The cache is on by default.
		{`{}`, "", nil, standard},
		{`{}`, "off", nil, ""},
		{`{}`, "0", nil, ""},
		{`{}`, "on", nil, standard},
		{`{}`, "/env", nil, "/env"},
		{`{}`, "", []string{"--cache=false"}, ""},
		{`{}`, "/env", []string{"--cache=false"}, ""},
		{`{}`, "", []string{"--cache-dir=off"}, ""},
		{`{}`, "", []string{"--cache=false", "--cache-dir=/flag"}, ""},
		{`{}`, "off", []string{"--cache"}, standard},
		{`{}`, "on", []string{"--explain=a.go:1"}, ""},
		{`{}`, "on", []string{"--explain-race=a.go:1"}, ""},
		{`{"cache_dir": "off"}`, "", nil, ""},
		{`{"cache": true}`, "", nil, standard},
		{`{"cache": false}`, "", nil, ""},
		{`{"cache_dir": "c"}`, "", nil, inDir},
		{`{"cache": true, "cache_dir": "c"}`, "", nil, inDir},
		{`{"cache": false, "cache_dir": "c"}`, "", nil, ""},
		{`{"cache": true, "cache_dir": "off"}`, "", nil, ""},
		// The environment has priority over the file.
		{`{"cache_dir": "c"}`, "off", nil, ""},
		{`{"cache_dir": "c"}`, "on", nil, inDir},
		{`{"cache_dir": "c"}`, "/env", nil, "/env"},
		{`{"cache": false}`, "on", nil, standard},
		// The flags have priority over both.
		{`{"cache_dir": "c"}`, "", []string{"--cache=false"}, ""},
		{`{"cache_dir": "c"}`, "", []string{"--cache-dir=off"}, ""},
		{`{"cache_dir": "c"}`, "/env", []string{"--cache-dir=/flag"}, "/flag"},
		{`{"cache": false, "cache_dir": "c"}`, "", []string{"--cache"}, inDir},
		{`{"cache_dir": "off"}`, "", []string{"--cache"}, standard},
	} {
		t.Setenv("GOTCHA_CACHE", tc.env)
		if err := os.WriteFile(filepath.Join(dir, defaultConfigName), []byte(tc.config), 0o644); err != nil {
			t.Fatal(err)
		}
		var o options
		fs := flag.NewFlagSet("gotcha", flag.ContinueOnError)
		o.register(fs)
		if _, err := parseFlags(fs, tc.args); err != nil {
			t.Fatal(err)
		}
		set := visitedFlags(fs)
		o.cacheExplicit = set["cache"]
		lc, err := loadConfig("", filepath.Join(dir, defaultConfigName), true)
		if err != nil {
			t.Fatal(err)
		}
		if err := lc.apply(&o, nil, set); err != nil {
			t.Fatal(err)
		}
		if got := o.cachePath(); got != tc.want {
			t.Errorf("config %s, GOTCHA_CACHE=%q, flags %q: cache %q, want %q", tc.config, tc.env, tc.args, got, tc.want)
		}
	}
}

// Two branches without a common commit have no merge base, as in a shallow clone.
func TestDiffBaseWithoutMergeBase(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"go.mod": "module example.com/demo\n\ngo 1.24\n",
		"ok.go":  "package demo\n\nfunc OK() int { return 1 }\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	gitRun := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	gitRun("init", "-b", "base")
	gitRun("add", ".")
	gitRun("commit", "-m", "base")
	gitRun("checkout", "--orphan", "other")
	if err := os.WriteFile(filepath.Join(dir, "new.go"), []byte("package demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun("add", ".")
	gitRun("commit", "-m", "other")

	var warnings []string
	warn := func(format string, args ...any) { warnings = append(warnings, format) }
	files, err := gitChangedFiles("", "base", warn)
	if err != nil || len(files) != 1 || files[0] != filepath.Join(dir, "new.go") || len(warnings) != 1 {
		t.Errorf("files = %q, error = %v, warnings = %q; want new.go and one warning", files, err, warnings)
	}
	var out, errOut bytes.Buffer
	Run(t.Context(), []string{"--enable=unsafe-align", "--diff-base=base", "."}, &out, &errOut)
	if !strings.Contains(errOut.String(), `warning: --diff-base: found no merge base of "base" and HEAD (git merge-base:`) {
		t.Errorf("stderr = %q", errOut.String())
	}

	// With a merge base, there is no warning.
	warnings = nil
	if _, err := gitChangedFiles("", "HEAD", warn); err != nil || len(warnings) != 0 {
		t.Errorf("HEAD: error = %v, warnings = %q", err, warnings)
	}
	// An error names the git command. For a wrong revision, it is the only message.
	if _, err := gitChangedFiles("", "no-such-ref", warn); err == nil || !strings.Contains(err.Error(), "git diff: ") || len(warnings) != 0 {
		t.Errorf("no-such-ref: error = %v, warnings = %q", err, warnings)
	}
}
