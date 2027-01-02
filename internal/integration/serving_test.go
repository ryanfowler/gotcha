package integration

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestServing tests that the way in which a program serves its handlers decides if two requests surely can run at the same time.
func TestServing(t *testing.T) {
	t.Parallel()
	const main = `package main

import (
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
)

var l net.Listener

var (
	_ = cgi.Serve
	_ = httptest.NewServer
)

type function struct{ n int }

func (f *function) handle(w http.ResponseWriter, r *http.Request) { f.n++ }

type object struct{ n int }

func (o *object) ServeHTTP(w http.ResponseWriter, r *http.Request) { o.n++ }

func main() {
	f, mux := &function{}, http.NewServeMux()
	http.HandleFunc("/", f.handle)
	mux.Handle("/", &object{})
	SERVE
}
`
	for _, tc := range []struct {
		name, serve string
		function    string // the level of goroutine-race for the handler of http.DefaultServeMux
		object      string // the level of request-race for the object
	}{
		{"nil", `http.ListenAndServe(":80", nil)`, report.ConfidenceProven, report.ConfidenceProven},
		{"default mux", `http.ListenAndServe(":80", http.DefaultServeMux)`, report.ConfidenceProven, report.ConfidenceProven},
		{"server", `s := &http.Server{Addr: ":80"}; s.ListenAndServe()`, report.ConfidenceProven, report.ConfidenceProven},
		{"default mux with TLS", `http.ListenAndServeTLS(":80", "cert", "key", nil)`, report.ConfidenceProven, report.ConfidenceProven},
		{"listener", `http.Serve(l, nil)`, report.ConfidenceProven, report.ConfidenceProven},
		{"listener with TLS", `http.ServeTLS(l, nil, "cert", "key")`, report.ConfidenceProven, report.ConfidenceProven},
		{"default mux for a listener with TLS", `http.ServeTLS(l, http.DefaultServeMux, "cert", "key")`, report.ConfidenceProven, report.ConfidenceProven},
		{"other mux for a listener with TLS", `http.ServeTLS(l, mux, "cert", "key")`, report.ConfidenceLikely, report.ConfidenceProven},
		{"no listener", `http.ServeTLS(nil, mux, "cert", "key")`, report.ConfidenceLikely, report.ConfidenceProven},
		{"server with TLS", `s := &http.Server{}; s.ServeTLS(l, "cert", "key")`, report.ConfidenceProven, report.ConfidenceProven},
		{"server with TLS and other mux", `s := &http.Server{}; s.Handler = mux; s.ListenAndServeTLS("cert", "key")`, report.ConfidenceLikely, report.ConfidenceProven},
		{"server value", `var s http.Server; s.Serve(l)`, report.ConfidenceProven, report.ConfidenceProven},
		{"other mux", `http.ListenAndServe(":80", mux)`, report.ConfidenceLikely, report.ConfidenceProven},
		{"server with other mux", `s := &http.Server{Addr: ":80", Handler: mux}; s.ListenAndServe()`, report.ConfidenceLikely, report.ConfidenceProven},
		{"cgi", `cgi.Serve(mux)`, report.ConfidenceLikely, report.ConfidenceLikely},
		{"test server", `s := httptest.NewServer(mux); http.Get(s.URL)`, report.ConfidenceLikely, report.ConfidenceLikely},
		{"test server and server", `httptest.NewServer(mux); http.ListenAndServe(":80", nil)`, report.ConfidenceProven, report.ConfidenceProven},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{"main.go": strings.Replace(main, "SERVE", tc.serve, 1)})
			function, object := "", ""
			for _, f := range clitest.JSONReportIn(t, dir, "--enable=request-race,goroutine-race", "./...").Findings {
				switch {
				case f.Rule == report.RuleGoroutineRace:
					function = f.Confidence
				case f.Symbol == "(*object).ServeHTTP":
					object = f.Confidence
				}
			}
			if function != tc.function || object != tc.object {
				t.Errorf("got %q for the function and %q for the object, want %q and %q", function, object, tc.function, tc.object)
			}
		})
	}
}
