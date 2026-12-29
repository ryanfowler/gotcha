package cli_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/cli"
	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// serveOnce starts gotcha --serve and cancels it as soon as it prints its address.
func serveOnce(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var out, errOut strings.Builder
	stdout := writerFunc(func(p []byte) (int, error) {
		if strings.Contains(string(p), "http://") {
			cancel()
		}
		return out.Write(p)
	})
	status := cli.Run(ctx, args, stdout, &errOut)
	return status, out.String(), errOut.String()
}

// The web UI uses no format and no confidence, so a wrong value of them does not stop it.
func TestServeConfig(t *testing.T) {
	dir := clitest.Module(t, map[string]string{"ok.go": cleanCode})
	serve := func() (int, string, string) {
		return serveOnce(t, "--serve", "--port=0", "--enable=unsafe-align", ".")
	}
	writeConfig(t, dir, `{"format": "xml", "confidence": "sure", "baseline": "none.json", "color": "always"}`)
	if status, out, errOut := serve(); status != cli.ExitClean || !strings.Contains(out, "http://127.0.0.1:") || !strings.Contains(out, "\x1b[") {
		t.Errorf("status = %d, stdout = %q, stderr = %q; want a server and colors", status, out, errOut)
	}
	writeConfig(t, dir, `{"color": "blue"}`)
	if status, _, errOut := serve(); status != cli.ExitError || !strings.Contains(errOut, "blue") {
		t.Errorf("a wrong color: status = %d, stderr = %q", status, errOut)
	}
}

// An analysis flag or a package has no effect on a finished report, so it is an error.
func TestFromJSONArguments(t *testing.T) {
	for want, args := range map[string][]string{
		"--enable cannot":       {"--enable=locks"},
		"--cache cannot":        {"--cache=false"},
		"--config cannot":       {"--config="},
		"the package ./... can": {"./..."},
	} {
		if status, _, errOut := clitest.Run(t, append([]string{"--serve", "--from-json=none.json"}, args...)...); status != cli.ExitError || !strings.Contains(errOut, want) {
			t.Errorf("%q: status = %d, stderr = %q, want %q", args, status, errOut, want)
		}
	}
	// The permitted flags lead to the error about the file.
	if _, _, errOut := clitest.Run(t, "--serve", "--port=0", "--color=never", "--from-json=none.json"); !strings.Contains(errOut, "none.json") || strings.Contains(errOut, "cannot be combined") {
		t.Errorf("permitted flags: stderr = %q", errOut)
	}
}

// TestServe starts the server from a UI data file and from an
// analysis, reads the report through HTTP, and stops the server.
func TestServe(t *testing.T) {
	dir := clitest.Module(t, map[string]string{
		"demo.go":       demo,
		"broken/bad.go": "package broken\n\nfunc F() int { return undefined }\n",
		"user/user.go":  "package user\n\nimport \"example.com/demo/broken\"\n\nvar X = broken.F()\n",
	})
	ui := filepath.Join(dir, "ui.json")
	if status, _, errOut := clitest.Run(t, "--out="+os.DevNull, "--export-ui-data="+ui, "."); status != cli.ExitFindings {
		t.Fatalf("status = %d: %s", status, errOut)
	}
	// The UI finds each lock finding through the matrix of its struct.
	data, err := os.ReadFile(ui)
	if err != nil {
		t.Fatal(err)
	}
	var exported report.Report
	if err := json.Unmarshal(data, &exported); err != nil {
		t.Fatal(err)
	}
	for _, f := range exported.Findings {
		if f.Rule != report.RuleUnlockedFieldAccess {
			continue
		}
		if !slices.ContainsFunc(exported.LockMatrices, func(m report.LockMatrixReport) bool {
			return m.Package == f.Package && m.Struct == f.Struct && m.Outliers > 0
		}) {
			t.Errorf("no lock matrix with outliers for the finding %s in %s.%s", f.ID, f.Package, f.Struct)
		}
	}
	for name, args := range map[string][]string{
		"from a file":      {"--serve", "--port=0", "--from-json=" + ui},
		"from an analysis": {"--serve", "--port=0", "--enable=unsafe", "."},
		// The server shows the packages that compile.
		"with broken packages": {"--serve", "--port=0", "--enable=unsafe", "./..."},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stdout, w := io.Pipe()
			var errOut bytes.Buffer
			done := make(chan int, 1)
			go func() {
				done <- cli.Run(ctx, args, w, &errOut)
				w.Close()
			}()
			// The start message ends with the line that has the address.
			lines := bufio.NewReader(stdout)
			var message, addr string
			for addr == "" {
				line, err := lines.ReadString('\n')
				if err != nil {
					t.Fatalf("no address in the start message %q: %v", message, err)
				}
				message += line
				addr = regexp.MustCompile(`http://127\.0\.0\.1:\d+`).FindString(line)
			}
			go io.Copy(io.Discard, lines)
			if !strings.Contains(message, "source root "+dir) {
				t.Errorf("the start message does not name the source root %s: %q", dir, message)
			}
			res, err := http.Get(addr + "/api/report")
			if err != nil {
				t.Fatal(err)
			}
			var rep report.Report
			err = json.NewDecoder(res.Body).Decode(&rep)
			res.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			want := 1 // only the unsafe module ran
			if name == "from a file" {
				want = 2
			}
			if len(rep.Findings) != want {
				t.Errorf("got %d findings, want %d", len(rep.Findings), want)
			}
			if missing := len(rep.Missing) == 2; missing != (name == "with broken packages") {
				t.Errorf("missing packages %q", rep.Missing)
			}
			// The source of the first finding is available.
			res, err = http.Get(addr + "/api/source?line=" + "22" + "&file=demo.go")
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Errorf("source: status = %d", res.StatusCode)
			}
			cancel()
			if status := <-done; status != cli.ExitClean {
				t.Errorf("status = %d after a stop, want %d", status, cli.ExitClean)
			}
			// The warning names the broken package and its importer.
			warned := strings.Contains(errOut.String(), "example.com/demo/broken") && strings.Contains(errOut.String(), "example.com/demo/user")
			if want := name == "with broken packages"; warned != want {
				t.Errorf("warning about broken packages = %t, want %t: %q", warned, want, errOut.String())
			}
		})
	}
	if status, _, errOut := clitest.Run(t, "--serve", "--from-json="+filepath.Join(dir, "none.json")); status != cli.ExitError || errOut == "" {
		t.Errorf("a missing file: status = %d, stderr = %q", status, errOut)
	}
	if status, _, errOut := clitest.Run(t, "--serve", "--port=0", "./broken", "./user"); status != cli.ExitError || !strings.Contains(errOut, "undefined") {
		t.Errorf("only broken packages: status = %d, stderr = %q", status, errOut)
	}
	if status, _, errOut := clitest.Run(t, "--serve", "--port=70000", "--from-json="+ui); status != cli.ExitError || errOut == "" {
		t.Errorf("an invalid port: status = %d, stderr = %q", status, errOut)
	}
}
