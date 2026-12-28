package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/cli"
	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// writeConfig writes .gotcha.json to the directory dir.
func writeConfig(t *testing.T, dir, content string) {
	t.Helper()
	clitest.Write(t, filepath.Join(dir, ".gotcha.json"), content)
}

// A wrong value in the file is an error that names the file, also if a flag replaces it.
func TestConfigValues(t *testing.T) {
	dir := clitest.Module(t, map[string]string{"ok.go": cleanCode})
	path := filepath.Join(dir, ".gotcha.json")
	for content, want := range map[string]string{
		`{"confidence": "sure"}`: `unknown confidence "sure"`,
		`{"format": "xml"}`:      `unknown format "xml"`,
		`{"color": "blue"}`:      `unknown color "blue"`,
	} {
		writeConfig(t, dir, content)
		for _, args := range [][]string{{"."}, {"--confidence=proven", "--format=text", "--color=never", "."}} {
			if status, _, errOut := clitest.Run(t, args...); status != cli.ExitError || !strings.Contains(errOut, want) || !strings.Contains(errOut, path) {
				t.Errorf("%s with %q: status = %d, stderr = %q; want %q and the path of the file", content, args, status, errOut, want)
			}
		}
	}
}

func TestConfigColor(t *testing.T) {
	dir := clitest.Module(t, map[string]string{"ok.go": cleanCode})
	writeConfig(t, dir, `{"color": "always", "format": "pretty", "enable": ["unsafe-align"]}`)
	if _, out, _ := clitest.Run(t, "."); !strings.Contains(out, "\x1b[") {
		t.Errorf("no colors: %q", out)
	}
	if _, out, _ := clitest.Run(t, "--color=never", "."); strings.Contains(out, "\x1b[") {
		t.Errorf("--color=never does not replace the config file: %q", out)
	}
	// The messages on standard error have the colors also.
	if _, _, errOut := clitest.Run(t, "--baseline=none.json", "."); !strings.Contains(errOut, "\x1b[") {
		t.Errorf("no colors in the error: %q", errOut)
	}
}

func TestTags(t *testing.T) {
	dir := clitest.Module(t, map[string]string{
		"ok.go":    cleanCode,
		"extra.go": "//go:build extra\n\n" + demo,
	})
	for _, tc := range []struct {
		config string
		args   []string
		want   int
	}{
		{`{}`, nil, cli.ExitClean},
		{`{}`, []string{"--tags=extra"}, cli.ExitFindings},
		{`{}`, []string{"--tags=other,extra"}, cli.ExitFindings},
		{`{}`, nil, cli.ExitClean}, // not the stored result of the runs with the tag
		{`{"tags": ["other", "extra"]}`, nil, cli.ExitFindings},
		{`{"tags": ["extra"]}`, []string{"--tags=other"}, cli.ExitClean},
		{`{"tags": ["extra"]}`, []string{"--tags="}, cli.ExitClean},
	} {
		writeConfig(t, dir, tc.config)
		if status, out, errOut := clitest.Run(t, append(tc.args, ".")...); status != tc.want {
			t.Errorf("config %s, flags %q: status = %d, want %d; stdout = %q, stderr = %q", tc.config, tc.args, status, tc.want, out, errOut)
		}
	}
}

func TestConfigFile(t *testing.T) {
	dir := clitest.Module(t, map[string]string{
		"demo.go": demo,
		"sub/sub.go": `package sub

func OK() int { return 1 }
`,
		".gotcha.json": `{
  "enable": ["unsafe"],
  "format": "json"
}`,
	})

	// Auto-discovered .gotcha.json runs only unsafe and outputs JSON.
	status, out, errOut := clitest.Run(t, ".")
	if status != cli.ExitFindings {
		t.Fatalf("status = %d, stderr = %s", status, errOut)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("expected JSON from config: %v\n%s", err, out)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Rule != report.RuleReadonlyMutation {
		t.Fatalf("findings = %+v, want 1 readonly-mutation", rep.Findings)
	}

	// CLI flags override config values.
	status, out, errOut = clitest.Run(t, "--enable=locks", "--format=text", ".")
	if status != cli.ExitFindings || !strings.Contains(out, "[unlocked-field-access]") || strings.Contains(out, "readonly-mutation") {
		t.Errorf("CLI override failed: status=%d out=%q err=%q", status, out, errOut)
	}

	// --config="" disables auto-discovery.
	status, out, errOut = clitest.Run(t, "--config=", ".")
	if status != cli.ExitFindings || !strings.Contains(out, "[unlocked-field-access]") || !strings.Contains(out, "[readonly-mutation]") {
		t.Errorf("--config=\"\" failed: status=%d out=%q err=%q", status, out, errOut)
	}

	// Auto-discovery walks up from a subdirectory, and resolves relative baseline
	// paths against the config file's directory.
	basePath := filepath.Join(dir, "base.json")
	if status, _, errOut := clitest.Run(t, "--config=", "--write-baseline="+basePath, "."); status != cli.ExitClean {
		t.Fatalf("write-baseline: status=%d err=%s", status, errOut)
	}
	cfgWithBase := filepath.Join(dir, ".gotcha.json")
	clitest.Write(t, cfgWithBase, `{"baseline": "base.json", "min_accesses": 4, "dominance_ratio": 0.75, "include_tests": false}`)
	t.Chdir(filepath.Join(dir, "sub"))
	if status, out, errOut := clitest.Run(t, ".."); status != cli.ExitClean || out != "" {
		t.Errorf("subdir auto-discovery with relative baseline: status=%d out=%q err=%q", status, out, errOut)
	}

	// --include-tests=false overrides include_tests: true from config.
	t.Chdir(dir)
	clitest.Write(t, filepath.Join(dir, "demo_test.go"), `package demo

import "unsafe"

func badInTest(s string) byte {
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	pause()
	b[0] = 'x'
	return b[0]
}
`)
	clitest.Write(t, filepath.Join(dir, ".gotcha.json"), `{"enable": ["unsafe"], "include_tests": true}`)
	if _, out, _ := clitest.Run(t, "."); !strings.Contains(out, "demo_test.go:") {
		t.Errorf("include_tests: true in config should analyze demo_test.go:\n%s", out)
	}
	if _, out, _ := clitest.Run(t, "--include-tests=false", "."); strings.Contains(out, "demo_test.go:") {
		t.Errorf("--include-tests=false should override config:\n%s", out)
	}

	// Config with a baseline that does not exist yet still allows --write-baseline.
	newBase := filepath.Join(dir, "fresh-base.json")
	clitest.Write(t, filepath.Join(dir, ".gotcha.json"), `{"baseline": "fresh-base.json"}`)
	if status, _, errOut := clitest.Run(t, "--write-baseline="+newBase, "."); status != cli.ExitClean {
		t.Fatalf("write-baseline with missing config baseline: status=%d err=%s", status, errOut)
	}

	// Explicit --config path and error cases (errors name the config file).
	t.Chdir(dir)
	for name, content := range map[string]string{
		"unknown field": `{"nope": true}`,
		"bad json":      `{`,
		"trailing json": `{}{}`,
		"bad format":    `{"format": "xml"}`,
		"bad rule":      `{"disable": ["not-a-rule"]}`,
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
		clitest.Write(t, p, content)
		if status, _, errOut := clitest.Run(t, "--config="+p, "."); status != cli.ExitError || !strings.Contains(errOut, p) {
			t.Errorf("%s: status=%d err=%q, want cli.ExitError naming %s", name, status, errOut, p)
		}
	}
	if status, _, errOut := clitest.Run(t, "--config="+filepath.Join(dir, "missing.json"), "."); status != cli.ExitError || errOut == "" {
		t.Errorf("missing config: status=%d err=%q, want cli.ExitError", status, errOut)
	}

	// serve --from-json ignores a broken .gotcha.json.
	ui := filepath.Join(dir, "ui.json")
	if status, _, errOut := clitest.Run(t, "--config=", "--out="+os.DevNull, "--export-ui-data="+ui, "."); status != cli.ExitFindings {
		t.Fatalf("export ui data: status=%d err=%s", status, errOut)
	}
	clitest.Write(t, filepath.Join(dir, ".gotcha.json"), `{"broken": 1}`)
	if status, _, errOut := serveOnce(t, "--serve", "--port=0", "--from-json="+ui); status != cli.ExitClean {
		t.Errorf("serve --from-json status = %d, stderr = %s", status, errOut)
	}
}

func TestConfigDiscoveryStopsAtGitRoot(t *testing.T) {
	// Place an invalid config outside the git repo.
	dir := clitest.Module(t, map[string]string{
		".gotcha.json":   `{"unknown_field": 1}`,
		"repo/.git/HEAD": "",
		"repo/go.mod":    "module example.com/r\n\ngo 1.24\n",
		"repo/ok.go":     "package r\n\nfunc OK() int { return 1 }\n",
	})
	t.Chdir(filepath.Join(dir, "repo"))
	if status, out, errOut := clitest.Run(t, "."); status != cli.ExitClean || out != "" {
		t.Fatalf("config outside .git should be ignored: status=%d out=%q err=%q", status, out, errOut)
	}
}
