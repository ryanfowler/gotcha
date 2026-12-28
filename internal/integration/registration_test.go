package integration

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestUnusedRegistration tests handlers that no run of the program gives to a server.
func TestUnusedRegistration(t *testing.T) {
	t.Parallel()
	dir := clitest.WriteModule(t, map[string]string{
		"main.go": `package main

import (
	"net/http"
	"os"
)

const debug = false

type server struct{ constant, argument, both, open, setting int }

func (s *server) byConstant(w http.ResponseWriter, r *http.Request) { s.constant++ }
func (s *server) byArgument(w http.ResponseWriter, r *http.Request) { s.argument++ }
func (s *server) inBoth(w http.ResponseWriter, r *http.Request)     { s.both++ }
func (s *server) byOpen(w http.ResponseWriter, r *http.Request)     { s.open++ }
func (s *server) bySetting(w http.ResponseWriter, r *http.Request)  { s.setting++ }

type object struct{ n int }

func (o *object) ServeHTTP(w http.ResponseWriter, r *http.Request) { o.n++ }

func (s *server) register(port int) {
	if port == 0 {
		return
	}
	http.HandleFunc("/argument", s.byArgument)
}

func main() {
	s := &server{}
	if debug {
		http.HandleFunc("/constant", s.byConstant)
		http.Handle("/object", &object{})
		http.HandleFunc("/both", s.inBoth)
	}
	s.register(0)
	http.HandleFunc("/both/", s.inBoth)
	http.HandleFunc("/open", s.byOpen)
	if os.Getenv("SETTING") != "" {
		http.HandleFunc("/setting", s.bySetting)
	}
	http.ListenAndServe(":80", nil)
}
`,
	})
	want := map[string]bool{"(*server).inBoth": true, "(*server).byOpen": true, "(*server).bySetting": true}
	for _, f := range clitest.JSONReportIn(t, dir, "--enable=request-race", "./...").Findings {
		if !want[f.Symbol] || f.Confidence != report.ConfidenceProven {
			t.Errorf("%s is %s: %s", f.Symbol, f.Confidence, f.Assumptions)
		}
		delete(want, f.Symbol)
	}
	for symbol := range want {
		t.Errorf("no finding for %s", symbol)
	}
}
