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

type server struct{ constant, argument, both, open, setting, on, off, listed, second int }

func (s *server) byConstant(w http.ResponseWriter, r *http.Request) { s.constant++ }
func (s *server) byArgument(w http.ResponseWriter, r *http.Request) { s.argument++ }
func (s *server) inBoth(w http.ResponseWriter, r *http.Request)     { s.both++ }
func (s *server) byOpen(w http.ResponseWriter, r *http.Request)     { s.open++ }
func (s *server) bySetting(w http.ResponseWriter, r *http.Request)  { s.setting++ }
func (s *server) turnOn(w http.ResponseWriter, r *http.Request)     { s.on++ }
func (s *server) turnOff(w http.ResponseWriter, r *http.Request)    { s.off++ }
func (s *server) inList(w http.ResponseWriter, r *http.Request)     { s.listed++ }
func (s *server) bySecond(w http.ResponseWriter, r *http.Request)   { s.second++ }

type object struct{ n int }

func (o *object) ServeHTTP(w http.ResponseWriter, r *http.Request) { o.n++ }

func (s *server) register(port int) {
	if port == 0 {
		return
	}
	http.HandleFunc("/argument", s.byArgument)
}

// one gets both values, in a loop.
func (s *server) one(on bool) {
	if on {
		http.HandleFunc("/on", s.turnOn)
	} else {
		http.HandleFunc("/off", s.turnOff)
	}
}

func (s *server) mode(m int) {
	switch m {
	case 1, 2:
		http.HandleFunc("/list", s.inList)
	}
}

// secondPort gets the port 0 from one call, and a different port from the other one.
func (s *server) secondPort(port int) {
	if port == 0 {
		return
	}
	http.HandleFunc("/second", s.bySecond)
}

func main() {
	s := &server{}
	if debug {
		http.HandleFunc("/constant", s.byConstant)
		http.Handle("/object", &object{})
		http.HandleFunc("/both", s.inBoth)
	}
	s.register(0)
	for _, on := range []bool{true, false} {
		s.one(on)
	}
	for _, m := range []int{1, 3} {
		s.mode(m)
	}
	s.secondPort(0)
	s.secondPort(80)
	http.HandleFunc("/both/", s.inBoth)
	http.HandleFunc("/open", s.byOpen)
	if os.Getenv("SETTING") != "" {
		http.HandleFunc("/setting", s.bySetting)
	}
	http.ListenAndServe(":80", nil)
}
`,
	})
	want := map[string]bool{"(*server).inBoth": true, "(*server).byOpen": true, "(*server).bySetting": true,
		"(*server).turnOn": true, "(*server).turnOff": true, "(*server).inList": true, "(*server).bySecond": true}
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
