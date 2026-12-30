package prooftest

import (
	"maps"
	"os/exec"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// reachedCases have a defect that occurs in each run that gets to it. The finding is thus proven if a run surely gets there.
var reachedCases = []pathCase{
	// Here, nil is the answer for "no data", and the caller knows this.
	{name: "nilreturnnodata", rule: report.RuleNilError, code: `
func demo() {
	server := serve(404)
	defer server.Close()
	data, err := fetch(server.URL)
	if err != nil || data != nil {
		panic("there is data")
	}
}

func fetch(address string) ([]byte, error) {
	resp, err := http.Get(address)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, err
	}
	return io.ReadAll(resp.Body)
}
` + statusServer},
	{name: "lostcontext", rule: report.RuleLostResult, shows: "panic", code: `
func demo() {
	server := serve(200)
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if send(ctx, server.URL) == nil {
		panic("the request does not have the context")
	}
}

func send(ctx context.Context, address string) error {
	req, err := http.NewRequest("GET", address, nil)
	if err != nil {
		return err
	}
	req.WithContext(ctx)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
` + statusServer},
	// The call has an effect, because it runs a function of the program.
	{name: "lostmap", rule: report.RuleLostResult, code: `
func demo() {
	if letters("a b") != 2 {
		panic("wrong number")
	}
}

func letters(text string) (n int) {
	strings.Map(func(r rune) rune {
		if r != ' ' {
			n++
		}
		return r
	}, text)
	return n
}
`},
	{name: "secondreply", rule: report.RuleReplyAfterError, shows: "panic", code: `
func demo() {
	w := httptest.NewRecorder()
	show(w, httptest.NewRequest("GET", "/", nil))
	if w.Code == 500 && strings.Contains(w.Body.String(), "404 page not found") {
		panic("the reply has an error and a result")
	}
}

func show(w http.ResponseWriter, r *http.Request) {
	if _, err := os.ReadFile("missing"); err != nil {
		http.Error(w, "failed", http.StatusInternalServerError)
	}
	http.NotFound(w, r)
}
`},
	// Each response has the same last line.
	{name: "lastline", rule: report.RuleReplyAfterError, code: `
func demo() {
	w := httptest.NewRecorder()
	show(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 500 || !strings.HasSuffix(w.Body.String(), "end") {
		panic("the last line is missing")
	}
}

func show(w http.ResponseWriter, r *http.Request) {
	if _, err := os.ReadFile("missing"); err != nil {
		http.Error(w, "failed", http.StatusInternalServerError)
	}
	fmt.Fprint(w, "end")
}
`},
	// The function never gives an error, but the code does not show this.
	{name: "secondreplynever", rule: report.RuleReplyAfterError, code: `
func demo() {
	w := httptest.NewRecorder()
	show(signer{})(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 302 {
		panic("an error")
	}
}

type tokens interface{ sign() (string, error) }

type signer struct{}

func (signer) sign() (string, error) { return "a", nil }

func show(t tokens) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		text, err := t.sign()
		if err != nil {
			http.Error(w, "failed", http.StatusInternalServerError)
		}
		http.Redirect(w, r, "/"+text, http.StatusFound)
	}
}
`},
	// No run gets to the defect, because the conditions around it exclude each other.
	{name: "lostcontextdead", code: `
func demo() { Send(context.Background(), 7) }

func Send(ctx context.Context, n int) {
	req, err := http.NewRequest("GET", "http://localhost", nil)
	if err != nil {
		return
	}
	if n > 10 {
		if n < 5 {
			req.WithContext(ctx)
		}
	}
}
`},
	{name: "lostcontextdeadcaller", code: `
func demo() { Send(context.Background(), 7) }

func Send(ctx context.Context, n int) {
	if n > 10 {
		if n < 5 {
			send(ctx)
		}
	}
}

func send(ctx context.Context) {
	req, err := http.NewRequest("GET", "http://localhost", nil)
	if err != nil {
		return
	}
	req.WithContext(ctx)
}
`},
	{name: "stalecheckdead", code: `
func demo() { Load(1) }

func Load(n int) error {
	_, err := os.Stat(".")
	if err != nil {
		return err
	}
	if n == 1 {
		if n == 2 {
			os.Remove("missing")
			if err != nil {
				return err
			}
		}
	}
	return nil
}
`},
	{name: "stalecheckdeadcaller", code: `
func demo() { Load(1) }

func Load(n int) error {
	if n == 1 {
		if n == 2 {
			return load()
		}
	}
	return nil
}

func load() error {
	_, err := os.Stat(".")
	if err != nil {
		return err
	}
	os.Remove("missing")
	if err != nil {
		return err
	}
	return nil
}
`},
	{name: "stalecheck", rule: report.RuleStaleError, shows: "panic", code: `
func demo() {
	if load() == nil {
		panic("the error is lost")
	}
}

func load() error {
	_, err := os.Stat(".")
	if err != nil {
		return err
	}
	os.Remove("missing")
	if err != nil {
		return err
	}
	return nil
}
`},
}

// statusServer has a function that starts a server which always sends the status.
const statusServer = `
func serve(status int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
}
`

func TestReachedDefects(t *testing.T) {
	t.Parallel()
	checkPaths(t, reachedCases)
}

// TestWrappedNilErrors checks the return statements that add a text to an error that is always nil. The text shows that the author wants
// to report a failure, so the finding is proven if a run gets there.
func TestWrappedNilErrors(t *testing.T) {
	t.Parallel()
	dir := clitest.WriteModule(t, map[string]string{
		"go.mod":        "module example.com/demo\n\ngo 1.25\n\nrequire github.com/pkg/errors v0.9.1\n\nreplace github.com/pkg/errors => ./errors\n",
		"errors/go.mod": "module github.com/pkg/errors\n\ngo 1.25\n",
		"errors/errors.go": `package errors

import "fmt"

func Wrap(err error, text string) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", text, err)
}
`,
		"case.go": `package demo

import (
	"io"
	"os"

	"github.com/pkg/errors"
)

// Read gets a directory: Open gives no error, but Read does.
func Read(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.Wrap(err, "open")
	}
	defer f.Close()
	data, readErr := io.ReadAll(f)
	if readErr != nil {
		return nil, errors.Wrap(err, "read")
	}
	return data, nil
}

type source interface{ value() (any, error) }

type constant struct{}

func (constant) value() (any, error) { return "a", nil }

// The type is always correct, so the second Wrap never runs, and there is no finding.
func name(s source) (string, error) {
	v, err := s.value()
	if err != nil {
		return "", errors.Wrap(err, "value")
	}
	text, ok := v.(string)
	if !ok {
		return "", errors.Wrap(err, "the value is not a text")
	}
	return text, nil
}

func Name() (string, error) { return name(constant{}) }
`,
		"case_test.go": `package demo

import "testing"

func TestCases(t *testing.T) {
	if _, err := Read("."); err != nil {
		t.Errorf("the error is not lost: %v", err)
	}
	if text, err := Name(); text != "a" || err != nil {
		t.Errorf("Name() = %q, %v", text, err)
	}
}
`,
	})
	cmd := exec.CommandContext(t.Context(), "go", "test", "./...")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the program does not show the lost error: %v\n%s", err, out)
	}
	proven := make(map[string]bool)
	for _, f := range clitest.JSONReportIn(t, dir, "--enable=leaks", "./...").Findings {
		if f.Rule == report.RuleNilError {
			proven[f.Symbol] = len(f.Assumptions) == 0
		}
	}
	if want := map[string]bool{"Read": true}; !maps.Equal(proven, want) {
		t.Errorf("the findings and their proofs are %v, want %v", proven, want)
	}
}
