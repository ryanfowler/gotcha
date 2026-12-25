package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ryanfowler/gotcha/internal/report"
)

// project makes a module root with one Go file of 40 lines, one file
// that is not Go source, and a secret file next to the root.
func project(t *testing.T) (root string) {
	t.Helper()
	dir := t.TempDir()
	root = filepath.Join(dir, "module")
	if err := os.MkdirAll(filepath.Join(root, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	var src strings.Builder
	for i := 1; i <= 40; i++ {
		fmt.Fprintf(&src, "// line %d\n", i)
	}
	for name, content := range map[string]string{
		filepath.Join(root, "pkg", "a.go"): src.String(),
		filepath.Join(root, ".env"):        "TOKEN=inside\n",
		filepath.Join(dir, "secret.go"):    "// outside the module\n",
	} {
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// serve returns a test server for a report with the given root.
func serve(t *testing.T, rep *report.Report) *httptest.Server {
	t.Helper()
	s, err := NewServer(rep)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() {
		ts.Close()
		s.Close()
	})
	return ts
}

func get(t *testing.T, target string) (int, http.Header, string) {
	t.Helper()
	res, err := http.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, res.Header, string(body)
}

func sourceURL(ts *httptest.Server, file string, extra string) string {
	return ts.URL + "/api/source?file=" + url.QueryEscape(file) + extra
}

func TestSource(t *testing.T) {
	root := project(t)
	ts := serve(t, report.NewReport(nil, nil, root))

	for name, file := range map[string]string{
		"absolute path, as in the report": filepath.Join(root, "pkg", "a.go"),
		"relative path":                   "pkg/a.go",
		"path that is not clean":          "pkg/../pkg/./a.go",
	} {
		status, _, body := get(t, sourceURL(ts, file, "&line=20&context=2"))
		if status != http.StatusOK {
			t.Errorf("%s: status = %d: %s", name, status, body)
			continue
		}
		var got Snippet
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatal(err)
		}
		want := []string{"// line 18", "// line 19", "// line 20", "// line 21", "// line 22"}
		if got.File != "pkg/a.go" || got.Line != 20 || got.Start != 18 || strings.Join(got.Lines, "|") != strings.Join(want, "|") {
			t.Errorf("%s: got %+v", name, got)
		}
	}

	// The start and the end of the file cut the context.
	var first, last Snippet
	_, _, body := get(t, sourceURL(ts, "pkg/a.go", "&line=2&context=5"))
	json.Unmarshal([]byte(body), &first)
	_, _, body = get(t, sourceURL(ts, "pkg/a.go", "&line=39"))
	json.Unmarshal([]byte(body), &last)
	if first.Start != 1 || len(first.Lines) != 7 {
		t.Errorf("at the start: got start %d and %d lines, want 1 and 7", first.Start, len(first.Lines))
	}
	if last.Start != 24 || len(last.Lines) != 17 {
		t.Errorf("with the default context of 15: got start %d and %d lines, want 24 and 17", last.Start, len(last.Lines))
	}

	for name, query := range map[string]string{
		"no line":          "",
		"line zero":        "&line=0",
		"line not numeric": "&line=x",
		"negative context": "&line=3&context=-1",
	} {
		if status, _, _ := get(t, sourceURL(ts, "pkg/a.go", query)); status != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, status)
		}
	}
	if status, _, _ := get(t, sourceURL(ts, "pkg/a.go", "&line=500")); status != http.StatusNotFound {
		t.Errorf("a line after the end: status = %d, want 404", status)
	}
	if status, _, _ := get(t, sourceURL(ts, "pkg/none.go", "&line=1")); status != http.StatusNotFound {
		t.Errorf("a missing file: status = %d, want 404", status)
	}
}

// TestSourceTraversal checks that the source endpoint gives nothing
// outside the module root, and no file that is not Go source.
func TestSourceTraversal(t *testing.T) {
	root := project(t)
	outside := filepath.Join(filepath.Dir(root), "secret.go")
	// Links inside the root that point out of it.
	linked := true
	if err := os.Symlink(outside, filepath.Join(root, "pkg", "link.go")); err != nil {
		linked = false
	}
	os.Symlink(filepath.Dir(root), filepath.Join(root, "up"))
	ts := serve(t, report.NewReport(nil, nil, root))

	attacks := map[string]string{
		"parent directories":         "../../etc/passwd",
		"parent, Go file":            "../secret.go",
		"parent inside the path":     "pkg/../../secret.go",
		"absolute path":              "/etc/passwd",
		"absolute Go file outside":   outside,
		"root prefix without a sep":  root + "x/a.go",
		"backslashes":                `..\..\etc\passwd`,
		"not a Go file":              ".env",
		"not a Go file, absolute":    filepath.Join(root, ".env"),
		"directory":                  "pkg",
		"empty":                      "",
		"NUL byte":                   "pkg/a.go\x00.txt",
		"trailing NUL":               "../secret.go\x00",
		"link to a directory above":  "up/secret.go",
		"encoded twice":              "%2e%2e/secret.go",
		"module root as a file name": ".",
	}
	if linked {
		attacks["link to a file outside"] = "pkg/link.go"
	}
	for name, file := range attacks {
		status, _, body := get(t, sourceURL(ts, file, "&line=1"))
		if status == http.StatusOK {
			t.Errorf("%s (%q): the server gave the file:\n%s", name, file, body)
		}
		if strings.Contains(body, "// outside the module") || strings.Contains(body, "TOKEN") || strings.Contains(body, "root:") {
			t.Errorf("%s (%q): the response leaks content: %s", name, file, body)
		}
		if strings.Contains(body, root) {
			t.Errorf("%s (%q): the response names a path of the machine: %s", name, file, body)
		}
	}
	// The raw form, which a client can send without a query encoder.
	if status, _, _ := get(t, ts.URL+"/api/source?file=../../etc/passwd&line=1"); status != http.StatusForbidden {
		t.Errorf("../../etc/passwd: status = %d, want 403", status)
	}
	// The static handler serves only the embedded directory.
	for _, path := range []string{"/..%2f..%2fserver.go", "/..%2fserver.go", "/static/app.js", "/pkg/a.go"} {
		if status, _, _ := get(t, ts.URL+path); status != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", path, status)
		}
	}
}

// TestSourceSpecialFiles checks files that have a Go name but are not
// plain source files.
func TestSourceSpecialFiles(t *testing.T) {
	root := project(t)
	if err := os.Symlink(filepath.Join(root, ".env"), filepath.Join(root, "pkg", "env.go")); err != nil {
		t.Skip("no symbolic links:", err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "pkg", "pipe.go"), 0o644); err != nil {
		t.Skip("no named pipes:", err)
	}
	ts := serve(t, report.NewReport(nil, nil, root))
	client := &http.Client{Timeout: 5 * time.Second} // a read of the pipe does not end
	for _, file := range []string{"pkg/env.go", "pkg/pipe.go"} {
		res, err := client.Get(sourceURL(ts, file, "&line=1"))
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden || strings.Contains(string(body), "TOKEN") {
			t.Errorf("%s: status = %d, body %q; want 403", file, res.StatusCode, body)
		}
	}
}

// TestSourceLimits checks the limits on the size of an answer.
func TestSourceLimits(t *testing.T) {
	root := project(t)
	long := "// " + strings.Repeat("x", 3*maxLineBytes) + "\n// after\n"
	if err := os.WriteFile(filepath.Join(root, "pkg", "long.go"), []byte(long), 0o644); err != nil {
		t.Fatal(err)
	}
	ts := serve(t, report.NewReport(nil, nil, root))
	read := func(file, extra string) Snippet {
		t.Helper()
		status, _, body := get(t, sourceURL(ts, file, extra))
		var snippet Snippet
		if err := json.Unmarshal([]byte(body), &snippet); err != nil || status != http.StatusOK {
			t.Fatalf("%s: status %d, error %v", file, status, err)
		}
		return snippet
	}
	// A long line is cut, and the next line is still the next line.
	got := read("pkg/long.go", "&line=1&context=1")
	if len(got.Lines) != 2 || len(got.Lines[0]) > maxLineBytes+8 || !strings.HasSuffix(got.Lines[0], "…") || got.Lines[1] != "// after" {
		t.Errorf("long line: %d lines, first has %d bytes, last is %q", len(got.Lines), len(got.Lines[0]), got.Lines[len(got.Lines)-1])
	}
	// The context has an upper limit.
	got = read("pkg/a.go", "&line=20&context=100000")
	if want := min(40, 20+maxContext) - max(1, 20-maxContext) + 1; len(got.Lines) != want {
		t.Errorf("context: got %d lines, want %d", len(got.Lines), want)
	}
}

// A report without a root gives no source at all.
func TestSourceWithoutRoot(t *testing.T) {
	root := project(t)
	ts := serve(t, report.NewReport(nil, nil, ""))
	if status, _, _ := get(t, sourceURL(ts, filepath.Join(root, "pkg", "a.go"), "&line=1")); status != http.StatusForbidden {
		t.Errorf("status = %d, want 403", status)
	}
}

func TestReportAndStatic(t *testing.T) {
	root := project(t)
	findings := report.Prepare([]report.Finding{{
		Rule: report.RuleLegacyHeader, Severity: report.SeverityWarning, Message: "use of reflect.SliceHeader",
		File: filepath.Join(root, "pkg", "a.go"), Line: 3, Column: 1, Package: "example.com/pkg", Symbol: "F",
	}})
	ts := serve(t, report.NewReport(findings, []report.LockMatrixReport{{Struct: "Store"}}, root))

	status, header, body := get(t, ts.URL+"/api/report")
	var rep report.Report
	if err := json.Unmarshal([]byte(body), &rep); err != nil || status != http.StatusOK {
		t.Fatalf("status %d, error %v:\n%s", status, err, body)
	}
	if len(rep.Findings) != 1 || len(rep.LockMatrices) != 1 || rep.Summary.Total != 1 || rep.Root != root {
		t.Errorf("unexpected report: %+v", rep)
	}
	if ct := header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q", ct)
	}

	for path, want := range map[string]string{
		"/":            "<title>gotcha</title>",
		"/app.js":      "/api/report",
		"/styles.css":  ".matrix",
		"/favicon.svg": "<svg",
	} {
		status, header, body := get(t, ts.URL+path)
		if status != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("%s: status %d, want the text %q", path, status, want)
		}
		for name, want := range map[string]string{
			"Content-Security-Policy":      "default-src 'self'; frame-ancestors 'none'",
			"X-Content-Type-Options":       "nosniff",
			"Cross-Origin-Resource-Policy": "same-origin",
		} {
			if got := header.Get(name); got != want {
				t.Errorf("%s: %s = %q, want %q", path, name, got, want)
			}
		}
	}
	// The page loads only files that the server has.
	_, _, index := get(t, ts.URL+"/")
	for _, ref := range []string{`href="styles.css"`, `src="app.js"`, `href="favicon.svg"`} {
		if !strings.Contains(index, ref) {
			t.Errorf("index.html does not have %s", ref)
		}
	}
	if strings.Contains(index, "http://") || strings.Contains(index, "https://") {
		t.Error("index.html must not load anything from the network")
	}
	if status, _, _ := get(t, ts.URL+"/missing.js"); status != http.StatusNotFound {
		t.Errorf("/missing.js: status = %d, want 404", status)
	}
}

// TestGuard checks the protection against other web sites.
func TestGuard(t *testing.T) {
	ts := serve(t, report.NewReport(nil, nil, project(t)))
	request := func(method, host string) int {
		req, err := http.NewRequest(method, ts.URL+"/api/report", nil)
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			req.Host = host
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	for host, want := range map[string]int{
		"":                 http.StatusOK, // 127.0.0.1:port
		"localhost:8080":   http.StatusOK,
		"[::1]:8080":       http.StatusOK,
		"evil.example":     http.StatusForbidden,
		"evil.example:80":  http.StatusForbidden,
		"127.0.0.1.nip.io": http.StatusForbidden,
		"192.168.1.5:8080": http.StatusForbidden,
	} {
		if got := request(http.MethodGet, host); got != want {
			t.Errorf("Host %q: status = %d, want %d", host, got, want)
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		if got := request(method, ""); got != http.StatusMethodNotAllowed {
			t.Errorf("%s: status = %d, want 405", method, got)
		}
	}
}

func TestListenFallback(t *testing.T) {
	busy, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	addr := busy.Addr().(*net.TCPAddr)
	if !addr.IP.IsLoopback() {
		t.Errorf("the server listens on %s; want the loopback interface", addr.IP)
	}
	other, err := Listen(addr.Port)
	if err != nil {
		t.Fatalf("a port that is in use must give a free port: %v", err)
	}
	defer other.Close()
	if got := other.Addr().(*net.TCPAddr); got.Port == addr.Port || !got.IP.IsLoopback() {
		t.Errorf("got %s; want another port on the loopback interface", got)
	}
}

func TestServeStops(t *testing.T) {
	s, err := NewServer(report.NewReport(nil, nil, project(t)))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()

	if status, _, _ := get(t, "http://"+ln.Addr().String()+"/api/report"); status != http.StatusOK {
		t.Errorf("status = %d", status)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve returned %v after a normal stop", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not stop")
	}
	if _, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err == nil {
		t.Error("the listener is still open")
	}
}

func TestLoadReport(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ui.json")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	want := report.NewReport(nil, []report.LockMatrixReport{{Struct: "Store", Methods: []string{"Get"}}}, dir)
	if err := want.WriteJSON(f); err != nil {
		t.Fatal(err)
	}
	f.Close()
	got, err := LoadReport(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Root != dir || len(got.LockMatrices) != 1 || got.LockMatrices[0].Struct != "Store" {
		t.Errorf("got %+v", got)
	}
	if _, err := LoadReport(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("want an error for a missing file")
	}
	for name, content := range map[string]string{
		"broken JSON":     "{",
		"null":            "null",
		"empty object":    "{}",
		"SARIF":           `{"version": "2.1.0", "runs": []}`,
		"relative root":   `{"findings": [], "root": "module"}`,
		"filesystem root": `{"findings": [], "root": "/"}`,
	} {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadReport(path); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	// A report of an analysis with no findings and no root is valid.
	if err := os.WriteFile(path, []byte(`{"findings": []}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadReport(path); err != nil {
		t.Errorf("a report without findings: %v", err)
	}
}

// TestAppRulesCoverage parses static/app.js and asserts that every rule in
// report.Rules appears in the matching *_RULES list, and that no list contains
// unknown, duplicate, or miscategorized rules.
func TestAppRulesCoverage(t *testing.T) {
	data, err := static.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("read static/app.js: %v", err)
	}
	moduleConst := map[string]string{
		report.ModuleLocks:    "LOCK_RULES",
		report.ModuleRaces:    "RACE_RULES",
		report.ModuleLeaks:    "LEAK_RULES",
		report.ModuleSecurity: "SECURITY_RULES",
		report.ModuleUnsafe:   "UNSAFE_RULES",
	}

	jsLists := make(map[string]map[string]bool)
	src := string(data)
	for {
		idx := strings.Index(src, "const ")
		if idx < 0 {
			break
		}
		src = src[idx+len("const "):]
		name, after, ok := strings.Cut(src, "=")
		if !ok {
			break
		}
		name = strings.TrimSpace(name)
		if !strings.HasSuffix(name, "_RULES") || strings.ContainsAny(name, " \t\r\n") {
			continue
		}
		_, body, ok := strings.Cut(after, "[")
		if !ok {
			t.Fatalf("%s in app.js has no opening '['", name)
		}
		body, rest, ok := strings.Cut(body, "]")
		if !ok {
			t.Fatalf("%s in app.js has no closing ']'", name)
		}
		src = rest
		if _, dup := jsLists[name]; dup {
			t.Errorf("duplicate %s declaration in app.js", name)
		}
		rules := make(map[string]bool)
		for {
			_, afterQuote, ok := strings.Cut(body, `"`)
			if !ok {
				break
			}
			id, next, ok := strings.Cut(afterQuote, `"`)
			if !ok {
				t.Fatalf("%s in app.js has an unterminated string", name)
			}
			body = next
			if rules[id] {
				t.Errorf("%s in app.js lists duplicate rule %q", name, id)
			}
			rules[id] = true
		}
		jsLists[name] = rules
	}

	expectedConsts := make(map[string]bool)
	for mod, name := range moduleConst {
		expectedConsts[name] = true
		if _, ok := jsLists[name]; !ok {
			t.Errorf("app.js is missing %s for module %q", name, mod)
		}
	}
	for name := range jsLists {
		if !expectedConsts[name] {
			t.Errorf("app.js has unexpected rule list %s", name)
		}
	}

	known := make(map[string]string, len(report.Rules))
	for _, rule := range report.Rules {
		known[rule.ID] = rule.Module
		wantList, ok := moduleConst[rule.Module]
		if !ok {
			t.Errorf("rule %q has unknown module %q", rule.ID, rule.Module)
			continue
		}
		if !jsLists[wantList][rule.ID] {
			t.Errorf("rule %q (module %s) is missing from %s in app.js", rule.ID, rule.Module, wantList)
		}
	}

	for name, rules := range jsLists {
		for id := range rules {
			mod, ok := known[id]
			if !ok {
				t.Errorf("%s in app.js contains unknown rule %q", name, id)
				continue
			}
			if wantList := moduleConst[mod]; wantList != name {
				t.Errorf("rule %q is in %s in app.js, want %s (module %s)", id, name, wantList, mod)
			}
		}
	}
}
