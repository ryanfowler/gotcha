package integration

import (
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// responses has functions that send a request. The comment of each function tells the confidence of its finding: proven, likely, or
// none.
const responses = `package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"
)

func main() {}

var functions = map[string]func(string){
	"discard": discard, "status": status, "ownClient": ownClient, "helper": helper, "readAll": readAll, "decode": decode, "anyMethod": anyMethod,
	"timeLimit": timeLimit, "background": background, "anyContext": anyContext, "canceled": canceled, "noContent": noContent, "closed": closed,
	"headed": headed, "labeled": labeled, "canceledLoop": canceledLoop, "retried": retried, "closedLoop": closedLoop,
	"closedFirst": closedFirst,
}

func discard(url string) { _, _ = http.Get(url) } // proven

func status(url string) { // proven
	resp, err := http.Get(url)
	if err != nil || resp.StatusCode == 200 {
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
}

func ownClient(url string) { // proven
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}
	req, err := http.NewRequest(http.MethodPost, url, nil)
	if err != nil {
		return
	}
	_, _ = client.Do(req)
}

func get(url string) (*http.Response, error) { return http.Get(url) }

func helper(url string) { // proven
	resp, err := get(url)
	if err == nil {
		println(resp.Status)
	}
}

func background(url string) { // proven
	req, _ := http.NewRequestWithContext(context.WithValue(context.Background(), "key", 1), "GET", url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func readAll(url string) { // likely
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	io.ReadAll(resp.Body)
}

func decode(url string) { // likely
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	var v any
	json.NewDecoder(resp.Body).Decode(&v)
}

func anyMethod(url string) { send("HEAD", url) }

func send(method, url string) { // likely
	req, _ := http.NewRequest(method, url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func timeLimit(url string) { // likely
	client := &http.Client{Timeout: 100 * time.Millisecond}
	_, _ = client.Get(url)
}

func anyContext(url string) {
	ctx, cancel := context.WithCancel(context.Background())
	sendWith(ctx, url)
	cancel()
}

func sendWith(ctx context.Context, url string) { // likely
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func canceled(url string) { // none
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func noContent(url string) { // none
	resp, err := http.Get(url + "/none")
	if err != nil || resp.StatusCode == http.StatusNoContent {
		return
	}
	resp.Body.Close()
}

func closed(url string) { // none
	resp, err := http.Get(url)
	if err == nil {
		resp.Body.Close()
	}
}

func setHead(req *http.Request) { req.Method = "HEAD" }

func headed(url string) { // likely
	req, _ := http.NewRequest("GET", url, nil)
	setHead(req)
	_, _ = http.DefaultClient.Do(req)
}

func label(req *http.Request) { req.Header.Set("X-Label", req.Method) }

func labeled(url string) { // proven
	req, _ := http.NewRequest("GET", url, nil)
	label(req)
	_, _ = http.DefaultClient.Do(req)
}

// The connections accumulate while the loop runs.
func canceledLoop(url string) { // likely
	for range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		_, _ = http.DefaultClient.Do(req)
	}
}

func retried(url string) { // none
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	for range 3 {
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			continue
		}
		println(resp.Status)
		return
	}
}

func closedLoop(url string) { // none
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	for range 3 {
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return
		}
		if resp.StatusCode == http.StatusTeapot {
			return
		}
		resp.Body.Close()
	}
}

// Only the first response of the loop is closed.
func closedFirst(url string) { // likely
	other := &http.Response{Body: http.NoBody}
	for i := range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return
		}
		r := other
		if i == 0 {
			r = resp
		}
		r.Body.Close()
	}
}
`

// responseRun prints the names of the functions that keep connections.
const responseRun = `package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"
)

func TestConnections(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/none" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		fmt.Fprintln(w, "{}")
	}))
	for name, f := range functions {
		before := runtime.NumGoroutine()
		for range 10 {
			f(server.URL)
		}
		kept := 0
		for range 20 {
			time.Sleep(20 * time.Millisecond)
			http.DefaultClient.CloseIdleConnections()
			if kept = runtime.NumGoroutine() - before; kept <= 0 {
				break
			}
		}
		if kept >= 10 {
			fmt.Println("KEEPS", name)
		}
	}
}
`

// TestResponsesKeepConnections compares the confidence of http-body-leak with what really occurs: each function with a proven finding
// keeps a connection for each call, and a function without a finding keeps none.
func TestResponsesKeepConnections(t *testing.T) {
	clitest.Module(t, map[string]string{"main.go": responses, "main_test.go": responseRun})
	out, err := exec.Command("go", "test", "-count=1", "-v", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	confidence := make(map[string]string) // by the name of the function
	for _, f := range clitest.JSONReport(t, "--enable=http-body-leak", ".").Findings {
		confidence[f.Struct] = f.Confidence
	}
	for line := range strings.Lines(responses) {
		decl, want, ok := strings.Cut(line, " // ")
		if name, isFunc := strings.CutPrefix(decl, "func "); ok && isFunc {
			name, _, _ = strings.Cut(name, "(")
			want = strings.TrimSpace(want)
			if got := confidence[name]; got != want && (got != "" || want != "none") {
				t.Errorf("%s: the confidence is %q, want %q", name, got, want)
			}
			keeps := slices.Contains(strings.Split(string(out), "\n"), "KEEPS "+name)
			if keeps != (want == report.ConfidenceProven) && want != report.ConfidenceLikely {
				t.Errorf("%s: want %s, but the function keeps connections: %v", name, want, keeps)
			}
		}
	}
}

// TestNilResults checks which uses of a nil result are proven.
func TestNilResults(t *testing.T) {
	const code = `package main

import (
	"errors"
	"log"
	"net/http"
	"os"
)

type item struct{ key string }

func (i *item) name() string { return i.key }

func (i *item) id() string { return prefix + key(i) }

func (i *item) safe() (s string) {
	defer func() { recover() }()
	return i.key
}

func key(i *item) string {
	if i == nil {
		return ""
	}
	return i.key
}

var (
	prefix   = "item-"
	errEmpty = errors.New("empty")
	list     []*item
)

func pop() (*item, error) {
	if len(list) == 0 {
		return nil, errEmpty
	}
	return list[0], nil
}

func main() {
	logged("")
	stat("")
	one("")
	two("")
	oneError("")
	three("")
	transport(nil)
}

func logged(url string) string {
	resp, err := http.Get(url)
	if err != nil {
		log.Println(err)
	}
	return resp.Status // proven
}

func stat(path string) bool {
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return false
	}
	return info.IsDir() // proven
}

func one(string) string {
	i, err := pop()
	if err != nil {
		log.Println(err)
	}
	return i.key // proven
}

func two(string) string {
	i, err := pop()
	if err != nil {
		log.Println(err)
	}
	return i.name() // proven
}

func three(string) string {
	i, err := pop()
	if err != nil {
		log.Println(err)
	}
	return i.safe()
}

func oneError(string) string {
	i, err := pop()
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	return i.key // likely
}

func transport(rt http.RoundTripper) string {
	resp, err := rt.RoundTrip(nil)
	if err != nil {
		log.Println(err)
	}
	return resp.Status // likely
}
`
	clitest.Module(t, map[string]string{"main.go": code})
	got := make(map[int]string)
	for _, f := range clitest.JSONReport(t, "--enable=use-after-error", ".").Findings {
		got[f.Line] = f.Confidence
	}
	for i, line := range strings.Split(code, "\n") {
		_, want, _ := strings.Cut(line, " // ")
		if got[i+1] != want {
			t.Errorf("line %d: the confidence is %q, want %q: %s", i+1, got[i+1], want, line)
		}
	}
}
