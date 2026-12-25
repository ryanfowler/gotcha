package main

import (
	"context"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// writeConfig writes .gotcha.json to the directory dir.
func writeConfig(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, defaultConfigName), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const cleanCode = "package demo\n\nfunc OK() int { return 1 }\n"

// A wrong value in the file is an error that names the file, also if a flag replaces it.
func TestConfigValues(t *testing.T) {
	dir := module(t, map[string]string{"ok.go": cleanCode})
	path := filepath.Join(dir, defaultConfigName)
	for content, want := range map[string]string{
		`{"confidence": "sure"}`: `unknown confidence "sure"`,
		`{"format": "xml"}`:      `unknown format "xml"`,
		`{"color": "blue"}`:      `unknown color "blue"`,
	} {
		writeConfig(t, dir, content)
		for _, args := range [][]string{{"."}, {"-confidence=proven", "-format=text", "-color=never", "."}} {
			if status, _, errOut := gotcha(t, args...); status != exitError || !strings.Contains(errOut, want) || !strings.Contains(errOut, path) {
				t.Errorf("%s with %q: status = %d, stderr = %q; want %q and the path of the file", content, args, status, errOut, want)
			}
		}
	}
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// The web UI uses no format and no confidence, so a wrong value of them does not stop it.
func TestServeConfig(t *testing.T) {
	dir := module(t, map[string]string{"ok.go": cleanCode})
	serve := func() (int, string, string) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var out, errOut strings.Builder
		// The server stops as soon as it tells its address.
		stdout := writerFunc(func(p []byte) (int, error) {
			if strings.Contains(string(p), "http://") {
				cancel()
			}
			return out.Write(p)
		})
		status := run(ctx, []string{"-serve", "-port=0", "-enable=unsafe-align", "."}, stdout, &errOut)
		return status, out.String(), errOut.String()
	}
	writeConfig(t, dir, `{"format": "xml", "confidence": "sure", "baseline": "none.json", "color": "always"}`)
	if status, out, errOut := serve(); status != exitClean || !strings.Contains(out, "http://127.0.0.1:") || !strings.Contains(out, "\x1b[") {
		t.Errorf("status = %d, stdout = %q, stderr = %q; want a server and colors", status, out, errOut)
	}
	writeConfig(t, dir, `{"color": "blue"}`)
	if status, _, errOut := serve(); status != exitError || !strings.Contains(errOut, "blue") {
		t.Errorf("a wrong color: status = %d, stderr = %q", status, errOut)
	}
}

func TestConfigColor(t *testing.T) {
	dir := module(t, map[string]string{"ok.go": cleanCode})
	writeConfig(t, dir, `{"color": "always", "format": "pretty", "enable": ["unsafe-align"]}`)
	if _, out, _ := gotcha(t, "."); !strings.Contains(out, "\x1b[") {
		t.Errorf("no colors: %q", out)
	}
	if _, out, _ := gotcha(t, "-color=never", "."); strings.Contains(out, "\x1b[") {
		t.Errorf("-color=never does not replace the config file: %q", out)
	}
	// The messages on standard error have the colors also.
	if _, _, errOut := gotcha(t, "-baseline=none.json", "."); !strings.Contains(errOut, "\x1b[") {
		t.Errorf("no colors in the error: %q", errOut)
	}
}

func TestTags(t *testing.T) {
	dir := module(t, map[string]string{
		"ok.go":    cleanCode,
		"extra.go": "//go:build extra\n\n" + demo,
	})
	for _, tc := range []struct {
		config string
		args   []string
		want   int
	}{
		{`{}`, nil, exitClean},
		{`{}`, []string{"-tags=extra"}, exitFindings},
		{`{}`, []string{"-tags=other,extra"}, exitFindings},
		{`{}`, nil, exitClean}, // not the stored result of the runs with the tag
		{`{"tags": ["other", "extra"]}`, nil, exitFindings},
		{`{"tags": ["extra"]}`, []string{"-tags=other"}, exitClean},
		{`{"tags": ["extra"]}`, []string{"-tags="}, exitClean},
	} {
		writeConfig(t, dir, tc.config)
		if status, out, errOut := gotcha(t, append(tc.args, ".")...); status != tc.want {
			t.Errorf("config %s, flags %q: status = %d, want %d; stdout = %q, stderr = %q", tc.config, tc.args, status, tc.want, out, errOut)
		}
	}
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
		{`{}`, "", []string{"-cache=false"}, ""},
		{`{}`, "/env", []string{"-cache=false"}, ""},
		{`{}`, "", []string{"-cache-dir=off"}, ""},
		{`{}`, "off", []string{"-cache"}, standard},
		{`{}`, "on", []string{"-explain=a.go:1"}, ""},
		{`{}`, "on", []string{"-explain-race=a.go:1"}, ""},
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
		{`{"cache_dir": "c"}`, "", []string{"-cache=false"}, ""},
		{`{"cache_dir": "c"}`, "", []string{"-cache-dir=off"}, ""},
		{`{"cache_dir": "c"}`, "/env", []string{"-cache-dir=/flag"}, "/flag"},
		{`{"cache": false, "cache_dir": "c"}`, "", []string{"-cache"}, inDir},
		{`{"cache_dir": "off"}`, "", []string{"-cache"}, standard},
	} {
		t.Setenv("GOTCHA_CACHE", tc.env)
		writeConfig(t, dir, tc.config)
		var o options
		fs := flag.NewFlagSet("gotcha", flag.ContinueOnError)
		o.register(fs)
		if err := fs.Parse(tc.args); err != nil {
			t.Fatal(err)
		}
		set := visitedFlags(fs)
		o.cacheExplicit = set["cache"]
		lc, err := loadConfig(filepath.Join(dir, defaultConfigName), true)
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

// An analysis flag or a package has no effect on a finished report, so it is an error.
func TestFromJSONArguments(t *testing.T) {
	for want, args := range map[string][]string{
		"-enable cannot":        {"-enable=locks"},
		"-cache cannot":         {"-cache=false"},
		"-config cannot":        {"-config="},
		"the package ./... can": {"./..."},
	} {
		if status, _, errOut := gotcha(t, append([]string{"-serve", "-from-json=none.json"}, args...)...); status != exitError || !strings.Contains(errOut, want) {
			t.Errorf("%q: status = %d, stderr = %q, want %q", args, status, errOut, want)
		}
	}
	// The permitted flags lead to the error about the file.
	if _, _, errOut := gotcha(t, "-serve", "-port=0", "-color=never", "-from-json=none.json"); !strings.Contains(errOut, "none.json") || strings.Contains(errOut, "cannot be combined") {
		t.Errorf("permitted flags: stderr = %q", errOut)
	}
}

func TestExplainFlags(t *testing.T) {
	for _, arg := range []string{"-h", "--help"} {
		status, out, errOut := gotcha(t, "explain", arg)
		if status != exitClean || errOut != "" || !strings.Contains(out, "gotcha explain [flags] [rule]") || !strings.Contains(out, "-color") || strings.Contains(out, "-baseline") {
			t.Errorf("explain %s: status = %d, stdout = %q, stderr = %q", arg, status, out, errOut)
		}
	}
	for _, args := range [][]string{nil, {"goroutine-race"}} {
		if _, out, _ := gotcha(t, append([]string{"explain", "-color=always"}, args...)...); !strings.Contains(out, "\x1b[") {
			t.Errorf("explain -color=always %q has no colors", args)
		}
	}
	if status, _, errOut := gotcha(t, "explain", "-color=blue"); status != exitError || !strings.Contains(errOut, `"gotcha explain -h"`) {
		t.Errorf("explain -color=blue: status = %d, stderr = %q", status, errOut)
	}
}

// Two branches without a common commit have no merge base, as in a shallow clone.
func TestDiffBaseWithoutMergeBase(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := module(t, map[string]string{"ok.go": cleanCode})
	git := func(args ...string) {
		t.Helper()
		args = append([]string{"-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"}, args...)
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-b", "base")
	git("add", ".")
	git("commit", "-m", "base")
	git("checkout", "--orphan", "other")
	if err := os.WriteFile(filepath.Join(dir, "new.go"), []byte("package demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-m", "other")

	var warnings []string
	warn := func(format string, args ...any) { warnings = append(warnings, format) }
	files, err := gitChangedFiles("base", warn)
	if err != nil || len(files) != 1 || files[0] != filepath.Join(dir, "new.go") || len(warnings) != 1 {
		t.Errorf("files = %q, error = %v, warnings = %q; want new.go and one warning", files, err, warnings)
	}
	if _, _, errOut := gotcha(t, "-enable=unsafe-align", "-diff-base=base", "."); !strings.Contains(errOut, `warning: -diff-base: found no merge base of "base" and HEAD (git merge-base:`) {
		t.Errorf("stderr = %q", errOut)
	}

	// With a merge base, there is no warning.
	warnings = nil
	if _, err := gitChangedFiles("HEAD", warn); err != nil || len(warnings) != 0 {
		t.Errorf("HEAD: error = %v, warnings = %q", err, warnings)
	}
	// An error names the git command. For a wrong revision, it is the only message.
	if _, err := gitChangedFiles("no-such-ref", warn); err == nil || !strings.Contains(err.Error(), "git diff: ") || len(warnings) != 0 {
		t.Errorf("no-such-ref: error = %v, warnings = %q", err, warnings)
	}
}
