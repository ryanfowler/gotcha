package reach

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestCrossPackageRequestRaceWithGoroutine(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"shared/shared.go": `package shared

type Config struct {
	Limit int
}
`,
		"worker/worker.go": `package worker

import (
	"shared"
	"time"
)

func RefreshLoop(cfg *shared.Config) {
	for range time.Tick(time.Second) {
		cfg.Limit++
	}
}
`,
		"server/server.go": `package server

import (
	"net/http"
	"shared"
)

type Server struct {
	Cfg *shared.Config
}

func (s *Server) Handle(w http.ResponseWriter, r *http.Request) {
	if s.Cfg.Limit > 0 {
		w.WriteHeader(http.StatusOK)
	}
}
`,
		"app/app.go": `package app

import (
	"net/http"
	"server"
	"shared"
	"worker"
)

func Start(srv *server.Server) {
	if srv.Cfg == nil {
		srv.Cfg = &shared.Config{Limit: 10}
	}
	go worker.RefreshLoop(srv.Cfg)
	http.HandleFunc("/", srv.Handle)
}
`,
	})
	var summaries []*Summary
	for _, r := range analyzertest.Run(t, dir, Analyzer, "shared", "worker", "server", "app") {
		summaries = append(summaries, r.Result.(*Summary))
	}
	got := Join(summaries).Races(map[string]bool{report.RuleRequestRace: true})
	if len(got) != 1 {
		t.Fatalf("got %d cross-package request-race findings, want 1: %+v", len(got), got)
	}
	if got[0].Rule != report.RuleRequestRace {
		t.Errorf("rule = %q, want %q", got[0].Rule, report.RuleRequestRace)
	}
	if got[0].Package != "worker" {
		t.Errorf("package = %q, want %q", got[0].Package, "worker")
	}
}

func TestCrossPackageGlobalRequestRace(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"shared/shared.go": `package shared

var GlobalLimit int
`,
		"worker/worker.go": `package worker

import (
	"shared"
	"time"
)

func RefreshLoop() {
	for range time.Tick(time.Second) {
		shared.GlobalLimit++
	}
}
`,
		"server/server.go": `package server

import (
	"net/http"
	"shared"
)

func Handle(w http.ResponseWriter, r *http.Request) {
	if shared.GlobalLimit > 0 {
		w.WriteHeader(http.StatusOK)
	}
}
`,
		"app/app.go": `package app

import (
	"net/http"
	"server"
	"worker"
)

func Start() {
	go worker.RefreshLoop()
	http.HandleFunc("/", server.Handle)
}
`,
	})
	var summaries []*Summary
	for _, r := range analyzertest.Run(t, dir, Analyzer, "shared", "worker", "server", "app") {
		summaries = append(summaries, r.Result.(*Summary))
	}
	got := Join(summaries).Races(map[string]bool{report.RuleRequestRace: true})
	if len(got) != 1 {
		t.Fatalf("got %d cross-package global request-race findings, want 1: %+v", len(got), got)
	}
	if got[0].Package != "worker" {
		t.Errorf("package = %q, want %q", got[0].Package, "worker")
	}
}

func TestCrossPackageReadOnlyExportedFieldNoFinding(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"shared/shared.go": `package shared

type Config struct {
	Limit int
}
`,
		"server/server.go": `package server

import (
	"net/http"
	"shared"
)

type Server struct {
	Cfg *shared.Config
}

func (s *Server) Handle(w http.ResponseWriter, r *http.Request) {
	if s.Cfg.Limit > 0 {
		w.WriteHeader(http.StatusOK)
	}
}

func Start() {
	srv := &Server{Cfg: &shared.Config{Limit: 10}}
	http.HandleFunc("/", srv.Handle)
}
`,
	})
	var summaries []*Summary
	for _, r := range analyzertest.Run(t, dir, Analyzer, "shared", "server") {
		summaries = append(summaries, r.Result.(*Summary))
	}
	if got := Join(summaries).Races(map[string]bool{report.RuleRequestRace: true, report.RuleLazyInitRace: true}); len(got) != 0 {
		t.Fatalf("read-only exported field should produce 0 findings, got %+v", got)
	}
}

func TestCrossPackageLoopMultipleFramesAndDeterminism(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"shared/shared.go": `package shared

type Config struct {
	Limit int
}
`,
		"worker/worker.go": `package worker

import (
	"shared"
	"time"
)

func RefreshLoop(cfg *shared.Config) {
	for range time.Tick(time.Second) {
		cfg.Limit++
	}
}
`,
		"server/server.go": `package server

import (
	"net/http"
	"shared"
)

type Server struct {
	Primary   *shared.Config
	Secondary *shared.Config
}

func (s *Server) Handle(w http.ResponseWriter, r *http.Request) {
	if s.Secondary.Limit > 0 {
		w.WriteHeader(http.StatusOK)
	}
}
`,
		"app/app.go": `package app

import (
	"net/http"
	"server"
	"worker"
)

func Start(srv *server.Server) {
	// Start the same cross-package loop goroutine twice with distinct frames;
	// the second frame (srv.Secondary) must also be promoted so the race with
	// server.Handle is detected.
	go worker.RefreshLoop(srv.Primary)
	go worker.RefreshLoop(srv.Secondary)
	http.HandleFunc("/", srv.Handle)
}
`,
	})
	var summaries []*Summary
	for _, r := range analyzertest.Run(t, dir, Analyzer, "shared", "worker", "server", "app") {
		summaries = append(summaries, r.Result.(*Summary))
	}
	rules := map[string]bool{report.RuleRequestRace: true}
	fwd := Join(summaries).Races(rules)
	if len(fwd) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(fwd), fwd)
	}
	revSummaries := slices.Clone(summaries)
	slices.Reverse(revSummaries)
	rev := Join(revSummaries).Races(rules)
	if !reflect.DeepEqual(fwd, rev) {
		t.Fatalf("findings depend on summary order:\nfwd: %+v\nrev: %+v", fwd, rev)
	}
}

// TestRequestRaceInGoroutineOfLibrary checks callbacks that a goroutine of a library runs with a lock, and without one.
func TestRequestRaceInGoroutineOfLibrary(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"jobs/jobs.go": `package jobs

import "sync"

type Queue struct{ mu sync.Mutex }

func (q *Queue) Alone(f func())    { go func() { q.mu.Lock(); defer q.mu.Unlock(); f() }() }
func (q *Queue) Together(f func()) { go func() { q.mu.Lock(); q.mu.Unlock(); f() }() }
`,
		"app/app.go": `package app

import (
	"jobs"
	"net/http"
)

type Server struct {
	queue           *jobs.Queue
	alone, together int
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.queue.Alone(func() { s.alone++ })
	s.queue.Together(func() { s.together++ })
}

func Start(s *Server) { http.ListenAndServe(":0", s) }
`,
	})
	var summaries []*Summary
	for _, r := range analyzertest.Run(t, dir, Analyzer, "jobs", "app") {
		summaries = append(summaries, r.Result.(*Summary))
	}
	got := Join(summaries).Races(map[string]bool{report.RuleRequestRace: true})
	if len(got) != 1 || !strings.Contains(got[0].Message, "together") {
		t.Errorf("got %+v, want one finding for together", got)
	}
}
