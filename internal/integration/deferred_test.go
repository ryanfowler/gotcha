package integration

import (
	"fmt"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestDeferredTurn checks that a deferred call runs after the waits that come later in its function. In the first cases, a token
// lets only one request use n.
func TestDeferredTurn(t *testing.T) {
	t.Parallel()
	const program = `package main

import (
	"context"
	"net/http"
	"sync"
)

type server struct {
	n    int
	turn chan struct{}
	wg   sync.WaitGroup
}

var _ = context.WithCancel

func (s *server) handle(w http.ResponseWriter, r *http.Request) { %s }
func (s *server) enter()                                       { <-s.turn }
func (s *server) leave()                                       { s.n++; s.turn <- struct{}{} }
func (s *server) add()                                         { s.n++ }

func main() {
	s := &server{turn: make(chan struct{}, 1)}
	s.turn <- struct{}{}
	http.HandleFunc("/", s.handle)
	http.ListenAndServe(":80", nil)
}
`
	for _, tc := range []struct {
		name, handle string
		proven       bool
	}{
		{"a wait after the defer statement", "defer s.leave(); <-s.turn", false},
		{"a wait before a function literal", "defer func() { s.n++; s.turn <- struct{}{} }(); <-s.turn", false},
		{"a wait in a helper", "defer s.leave(); s.enter()", false},
		{"a wait in a later defer statement", "defer s.leave(); defer s.enter()", false},
		{"no wait", "defer s.add(); w.WriteHeader(200)", true},
		{"a cancel function", "_, cancel := context.WithCancel(r.Context()); defer func() { s.n++ }(); defer cancel()", true},
		{"an end without a wait", "defer s.add(); if r.Method == \"GET\" { return }; s.wg.Wait()", true},
		{"no wait before a function literal", "defer func() { s.n++ }(); w.WriteHeader(200)", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{"main.go": fmt.Sprintf(program, tc.handle)})
			proven := false
			for _, f := range clitest.JSONReportIn(t, dir, "./...").Findings {
				proven = proven || f.Rule == report.RuleRequestRace && f.Confidence == report.ConfidenceProven
			}
			if proven != tc.proven {
				t.Errorf("proven is %t, want %t", proven, tc.proven)
			}
		})
	}
}
