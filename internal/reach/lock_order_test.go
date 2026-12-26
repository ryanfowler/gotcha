package reach

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestCrossPackageLockOrderInversions(t *testing.T) {
	rules := map[string]bool{report.RuleLockOrder: true}

	t.Run("cross-package AB/BA detected", func(t *testing.T) {
		p := Join([]*Summary{
			{
				Package: "example.com/a",
				LockOrders: []lockEdge{{
					From: "example.com/locks.A", To: "example.com/locks.B",
					FromName: "A", ToName: "B",
					FromExcl: true, ToExcl: true,
					Func: "example.com/a.AB", Symbol: "AB",
					File: "a.go", Line: 10, Column: 2,
				}},
			},
			{
				Package: "example.com/b",
				LockOrders: []lockEdge{{
					From: "example.com/locks.B", To: "example.com/locks.A",
					FromName: "B", ToName: "A",
					FromExcl: true, ToExcl: true,
					Func: "example.com/b.BA", Symbol: "BA",
					File: "b.go", Line: 20, Column: 2,
				}},
			},
		})
		got := p.LockOrderInversions(rules)
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1", len(got))
		}
		if got[0].Rule != report.RuleLockOrder || !strings.Contains(got[0].Message, "a.go:10") {
			t.Errorf("unexpected finding: %+v", got[0])
		}
		if len(got[0].Evidence) != 2 {
			t.Errorf("expected 2 evidence steps, got %d", len(got[0].Evidence))
		}
	})

	t.Run("disabled rule returns nil", func(t *testing.T) {
		p := Join([]*Summary{
			{Package: "a", LockOrders: []lockEdge{{From: "L1", To: "L2", FromExcl: true, ToExcl: true}}},
			{Package: "b", LockOrders: []lockEdge{{From: "L2", To: "L1", FromExcl: true, ToExcl: true}}},
		})
		if got := p.LockOrderInversions(map[string]bool{}); len(got) != 0 {
			t.Fatalf("expected 0 findings when rule disabled, got %d", len(got))
		}
	})

	t.Run("same-package pair skipped by reach", func(t *testing.T) {
		p := Join([]*Summary{{
			Package: "example.com/a",
			LockOrders: []lockEdge{
				{From: "L1", To: "L2", FromExcl: true, ToExcl: true, Func: "a.AB"},
				{From: "L2", To: "L1", FromExcl: true, ToExcl: true, Func: "a.BA"},
			},
		}})
		if got := p.LockOrderInversions(rules); len(got) != 0 {
			t.Fatalf("expected 0 cross-package findings for same-package pair, got %d", len(got))
		}
	})

	t.Run("shared exclusive gate suppresses inversion", func(t *testing.T) {
		p := Join([]*Summary{
			{
				Package: "a",
				LockOrders: []lockEdge{{
					From: "L1", To: "L2", FromExcl: true, ToExcl: true, Func: "a.AB",
					Gates: []lockGate{{ID: "G", Excl: true}},
				}},
			},
			{
				Package: "b",
				LockOrders: []lockEdge{{
					From: "L2", To: "L1", FromExcl: true, ToExcl: true, Func: "b.BA",
					Gates: []lockGate{{ID: "G", Excl: false}},
				}},
			},
		})
		if got := p.LockOrderInversions(rules); len(got) != 0 {
			t.Fatalf("expected 0 findings with shared gate lock, got %d", len(got))
		}
	})

	t.Run("RLock-only both sides skipped", func(t *testing.T) {
		p := Join([]*Summary{
			{Package: "a", LockOrders: []lockEdge{{From: "L1", To: "L2", FromExcl: false, ToExcl: false, Func: "a.AB"}}},
			{Package: "b", LockOrders: []lockEdge{{From: "L2", To: "L1", FromExcl: false, ToExcl: false, Func: "b.BA"}}},
		})
		if got := p.LockOrderInversions(rules); len(got) != 0 {
			t.Fatalf("expected 0 findings for shared-only locks, got %d", len(got))
		}
	})

	t.Run("startup-only both sides skipped", func(t *testing.T) {
		p := Join([]*Summary{
			{
				Package: "a",
				Calls:   []call{{Caller: "main.main", Callee: "a.AB"}, {Caller: "main.main", Callee: "b.BA"}},
				LockOrders: []lockEdge{{
					From: "L1", To: "L2", FromExcl: true, ToExcl: true, Func: "a.AB",
				}},
			},
			{
				Package: "b",
				LockOrders: []lockEdge{{
					From: "L2", To: "L1", FromExcl: true, ToExcl: true, Func: "b.BA",
				}},
			},
		})
		if got := p.LockOrderInversions(rules); len(got) != 0 {
			t.Fatalf("expected 0 findings for startup-only pair, got %d", len(got))
		}
	})

	t.Run("indirect goroutine call overrides setupOnly", func(t *testing.T) {
		p := Join([]*Summary{
			{
				Package: "a",
				Calls: []call{
					{Caller: "main.main", Callee: "a.AB"},
					{Caller: "main.main", Callee: "b.BA"},
					{Caller: "main.main", Callee: "a.worker", Async: true},
					{Caller: "a.worker", Callee: "a.AB"},
				},
				LockOrders: []lockEdge{{
					From: "L1", To: "L2", FromName: "L1", ToName: "L2",
					FromExcl: true, ToExcl: true, Func: "a.AB", Symbol: "AB",
					File: "a.go", Line: 10, Column: 2,
				}},
			},
			{
				Package: "b",
				LockOrders: []lockEdge{{
					From: "L2", To: "L1", FromName: "L2", ToName: "L1",
					FromExcl: true, ToExcl: true, Func: "b.BA", Symbol: "BA",
					File: "b.go", Line: 20, Column: 2,
				}},
			},
		})
		if got := p.LockOrderInversions(rules); len(got) != 1 {
			t.Fatalf("expected 1 finding when goroutine indirectly calls a.AB, got %d", len(got))
		}
	})

	t.Run("Summary.Ignore suppresses edge", func(t *testing.T) {
		sA := &Summary{
			Package: "a",
			LockOrders: []lockEdge{{
				From: "L1", To: "L2", FromExcl: true, ToExcl: true, Func: "a.AB",
				File: "a.go", Line: 10,
			}},
		}
		sB := &Summary{
			Package: "b",
			LockOrders: []lockEdge{{
				From: "L2", To: "L1", FromExcl: true, ToExcl: true, Func: "b.BA",
				File: "b.go", Line: 20,
			}},
		}
		sB.Ignore(func(file string, line int, rule string) bool {
			return file == "b.go" && line == 20 && rule == report.RuleLockOrder
		})
		if got := Join([]*Summary{sA, sB}).LockOrderInversions(rules); len(got) != 0 {
			t.Fatalf("expected 0 findings after Ignore, got %d", len(got))
		}
	})

	t.Run("deterministic across summary order", func(t *testing.T) {
		sA1 := &Summary{
			Package: "a1",
			LockOrders: []lockEdge{{
				From: "L1", To: "L2", FromName: "L1", ToName: "L2",
				FromExcl: true, ToExcl: true, Func: "a1.AB", Symbol: "AB",
				File: "a1.go", Line: 10, Column: 2,
			}},
		}
		sA2 := &Summary{
			Package: "a2",
			LockOrders: []lockEdge{{
				From: "L1", To: "L2", FromName: "L1", ToName: "L2",
				FromExcl: true, ToExcl: true, Func: "a2.AB", Symbol: "AB",
				File: "a2.go", Line: 30, Column: 2,
			}},
		}
		sB := &Summary{
			Package: "b",
			LockOrders: []lockEdge{{
				From: "L2", To: "L1", FromName: "L2", ToName: "L1",
				FromExcl: true, ToExcl: true, Func: "b.BA", Symbol: "BA",
				File: "b.go", Line: 20, Column: 2,
			}},
		}
		g1 := Join([]*Summary{sA1, sA2, sB}).LockOrderInversions(rules)
		g2 := Join([]*Summary{sB, sA2, sA1}).LockOrderInversions(rules)
		if len(g1) != 1 || len(g2) != 1 || g1[0].Message != g2[0].Message || g1[0].File != g2[0].File || g1[0].Line != g2[0].Line {
			t.Fatalf("non-deterministic results: %+v vs %+v", g1, g2)
		}
	})
}

func TestCrossPackageLockOrderEndToEnd(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"shared/shared.go": `package shared

import "sync"

type State struct {
	A sync.Mutex
	B sync.Mutex
}
`,
		"pkga/a.go": `package pkga

import "shared"

func LockAB(s *shared.State) {
	s.A.Lock()
	defer s.A.Unlock()
	s.B.Lock()
	defer s.B.Unlock()
}
`,
		"pkgb/b.go": `package pkgb

import "shared"

func LockBA(s *shared.State) {
	s.B.Lock()
	defer s.B.Unlock()
	s.A.Lock()
	defer s.A.Unlock()
}
`,
	})
	var summaries []*Summary
	for _, r := range analyzertest.Run(t, dir, Analyzer, "shared", "pkga", "pkgb") {
		summaries = append(summaries, r.Result.(*Summary))
	}
	p := Join(summaries)
	got := p.LockOrderInversions(map[string]bool{report.RuleLockOrder: true})
	if len(got) != 1 {
		t.Fatalf("got %d cross-package lock-order findings, want 1: %+v", len(got), got)
	}
	if got[0].Rule != report.RuleLockOrder {
		t.Errorf("rule = %q, want %q", got[0].Rule, report.RuleLockOrder)
	}
}
