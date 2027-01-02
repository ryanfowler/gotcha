package reach

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/report"
)

// orders returns an acquisition for each of the edges.
func orders(edges []lockEdge) (out []lockOrder) {
	for _, e := range edges {
		out = append(out, lockOrder{
			Acq: lockAcq{Lock: e.To, Name: e.ToName, Excl: e.ToExcl, Func: e.Func, Symbol: e.Symbol, File: e.File, Line: e.Line, Column: e.Column,
				Gates: e.Gates, At: e.Taken, After: e.After, Tests: e.Tests},
			Held: []lockGate{{ID: e.From, Name: e.FromName, Excl: e.FromExcl, At: e.Held}},
		})
	}
	return out
}

func TestCrossPackageLockOrderInversions(t *testing.T) {
	rules := map[string]bool{report.RuleLockOrder: true}

	t.Run("cross-package AB/BA detected", func(t *testing.T) {
		p := Join([]*Summary{
			{
				Package: "example.com/a",
				LockOrders: orders([]lockEdge{{
					From: "example.com/locks.A", To: "example.com/locks.B",
					FromName: "A", ToName: "B",
					FromExcl: true, ToExcl: true,
					Func: "example.com/a.AB", Symbol: "AB",
					File: "a.go", Line: 10, Column: 2,
				}}),
			},
			{
				Package: "example.com/b",
				LockOrders: orders([]lockEdge{{
					From: "example.com/locks.B", To: "example.com/locks.A",
					FromName: "B", ToName: "A",
					FromExcl: true, ToExcl: true,
					Func: "example.com/b.BA", Symbol: "BA",
					File: "b.go", Line: 20, Column: 2,
				}}),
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
			{Package: "a", LockOrders: orders([]lockEdge{{From: "L1", To: "L2", FromExcl: true, ToExcl: true}})},
			{Package: "b", LockOrders: orders([]lockEdge{{From: "L2", To: "L1", FromExcl: true, ToExcl: true}})},
		})
		if got := p.LockOrderInversions(map[string]bool{}); len(got) != 0 {
			t.Fatalf("expected 0 findings when rule disabled, got %d", len(got))
		}
	})

	t.Run("same-package pair skipped by reach", func(t *testing.T) {
		p := Join([]*Summary{{
			Package: "example.com/a",
			LockOrders: orders([]lockEdge{
				{From: "L1", To: "L2", FromExcl: true, ToExcl: true, Func: "a.AB"},
				{From: "L2", To: "L1", FromExcl: true, ToExcl: true, Func: "a.BA"},
			}),
		}})
		if got := p.LockOrderInversions(rules); len(got) != 0 {
			t.Fatalf("expected 0 cross-package findings for same-package pair, got %d", len(got))
		}
	})

	t.Run("shared exclusive gate suppresses inversion", func(t *testing.T) {
		p := Join([]*Summary{
			{
				Package: "a",
				LockOrders: orders([]lockEdge{{
					From: "L1", To: "L2", FromExcl: true, ToExcl: true, Func: "a.AB",
					Gates: []lockGate{{ID: "G", Excl: true}},
				}}),
			},
			{
				Package: "b",
				LockOrders: orders([]lockEdge{{
					From: "L2", To: "L1", FromExcl: true, ToExcl: true, Func: "b.BA",
					Gates: []lockGate{{ID: "G", Excl: false}},
				}}),
			},
		})
		if got := p.LockOrderInversions(rules); len(got) != 0 {
			t.Fatalf("expected 0 findings with shared gate lock, got %d", len(got))
		}
	})

	t.Run("RLock-only both sides skipped", func(t *testing.T) {
		p := Join([]*Summary{
			{Package: "a", LockOrders: orders([]lockEdge{{From: "L1", To: "L2", FromExcl: false, ToExcl: false, Func: "a.AB"}})},
			{Package: "b", LockOrders: orders([]lockEdge{{From: "L2", To: "L1", FromExcl: false, ToExcl: false, Func: "b.BA"}})},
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
				LockOrders: orders([]lockEdge{{
					From: "L1", To: "L2", FromExcl: true, ToExcl: true, Func: "a.AB",
				}}),
			},
			{
				Package: "b",
				LockOrders: orders([]lockEdge{{
					From: "L2", To: "L1", FromExcl: true, ToExcl: true, Func: "b.BA",
				}}),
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
				LockOrders: orders([]lockEdge{{
					From: "L1", To: "L2", FromName: "L1", ToName: "L2",
					FromExcl: true, ToExcl: true, Func: "a.AB", Symbol: "AB",
					File: "a.go", Line: 10, Column: 2,
				}}),
			},
			{
				Package: "b",
				LockOrders: orders([]lockEdge{{
					From: "L2", To: "L1", FromName: "L2", ToName: "L1",
					FromExcl: true, ToExcl: true, Func: "b.BA", Symbol: "BA",
					File: "b.go", Line: 20, Column: 2,
				}}),
			},
		})
		if got := p.LockOrderInversions(rules); len(got) != 1 {
			t.Fatalf("expected 1 finding when goroutine indirectly calls a.AB, got %d", len(got))
		}
	})

	t.Run("Summary.Ignore suppresses edge", func(t *testing.T) {
		sA := &Summary{
			Package: "a",
			LockOrders: orders([]lockEdge{{
				From: "L1", To: "L2", FromExcl: true, ToExcl: true, Func: "a.AB",
				File: "a.go", Line: 10,
			}}),
		}
		sB := &Summary{
			Package: "b",
			LockOrders: orders([]lockEdge{{
				From: "L2", To: "L1", FromExcl: true, ToExcl: true, Func: "b.BA",
				File: "b.go", Line: 20,
			}}),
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
			LockOrders: orders([]lockEdge{{
				From: "L1", To: "L2", FromName: "L1", ToName: "L2",
				FromExcl: true, ToExcl: true, Func: "a1.AB", Symbol: "AB",
				File: "a1.go", Line: 10, Column: 2,
			}}),
		}
		sA2 := &Summary{
			Package: "a2",
			LockOrders: orders([]lockEdge{{
				From: "L1", To: "L2", FromName: "L1", ToName: "L2",
				FromExcl: true, ToExcl: true, Func: "a2.AB", Symbol: "AB",
				File: "a2.go", Line: 30, Column: 2,
			}}),
		}
		sB := &Summary{
			Package: "b",
			LockOrders: orders([]lockEdge{{
				From: "L2", To: "L1", FromName: "L2", ToName: "L1",
				FromExcl: true, ToExcl: true, Func: "b.BA", Symbol: "BA",
				File: "b.go", Line: 20, Column: 2,
			}}),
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

func TestTransitiveCrossPackageLockOrder(t *testing.T) {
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

func TouchA(s *shared.State) {
	s.A.Lock()
	s.A.Unlock()
}
`,
		"pkgb/b.go": `package pkgb

import (
	"pkga"
	"shared"
)

func TouchB(s *shared.State) {
	s.B.Lock()
	s.B.Unlock()
}

func HoldBCallA(s *shared.State) {
	s.B.Lock()
	defer s.B.Unlock()
	pkga.TouchA(s)
}
`,
		"pkgc/c.go": `package pkgc

import (
	"pkgb"
	"shared"
)

func HoldACallB(s *shared.State) {
	s.A.Lock()
	defer s.A.Unlock()
	pkgb.TouchB(s)
}
`,
	})
	var summaries []*Summary
	for _, r := range analyzertest.Run(t, dir, Analyzer, "shared", "pkga", "pkgb", "pkgc") {
		summaries = append(summaries, r.Result.(*Summary))
	}
	p := Join(summaries)
	got := p.LockOrderInversions(map[string]bool{report.RuleLockOrder: true})
	if len(got) != 1 {
		t.Fatalf("got %d transitive cross-package lock-order findings, want 1: %+v", len(got), got)
	}
	if got[0].Rule != report.RuleLockOrder {
		t.Errorf("rule = %q, want %q", got[0].Rule, report.RuleLockOrder)
	}
}

func TestCrossPackageCallerGateSuppression(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"shared/shared.go": `package shared

import "sync"

type State struct {
	Gate sync.Mutex
	A    sync.Mutex
	B    sync.Mutex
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
		"app/app.go": `package app

import (
	"pkga"
	"pkgb"
	"shared"
)

func RunBoth(s *shared.State) {
	s.Gate.Lock()
	defer s.Gate.Unlock()
	pkga.LockAB(s)
	pkgb.LockBA(s)
}

func Start(s *shared.State) {
	go RunBoth(s)
}
`,
	})
	var summaries []*Summary
	for _, r := range analyzertest.Run(t, dir, Analyzer, "shared", "pkga", "pkgb", "app") {
		summaries = append(summaries, r.Result.(*Summary))
	}
	// Complete program: every caller of LockAB and LockBA holds s.Gate, so
	// the cross-package inversion is suppressed.
	if got := Join(summaries).LockOrderInversions(map[string]bool{report.RuleLockOrder: true}); len(got) != 0 {
		t.Errorf("complete program: got %d findings, want 0 (gated by caller s.Gate): %+v", len(got), got)
	}
	// Partial program: unknown callers may not hold s.Gate, so do NOT suppress.
	if got := JoinPartial(summaries).LockOrderInversions(map[string]bool{report.RuleLockOrder: true}); len(got) != 1 {
		t.Errorf("partial program: got %d findings, want 1: %+v", len(got), got)
	}
}

func TestAsyncCallerDoesNotPropagateGate(t *testing.T) {
	rules := map[string]bool{report.RuleLockOrder: true}
	sA := &Summary{
		Package: "example.com/a",
		LockOrders: orders([]lockEdge{{
			From: "L1", To: "L2", FromName: "L1", ToName: "L2",
			FromExcl: true, ToExcl: true, Func: "a.AB", Symbol: "AB", File: "a.go", Line: 10,
		}}),
	}
	sB := &Summary{
		Package: "example.com/b",
		LockOrders: orders([]lockEdge{{
			From: "L2", To: "L1", FromName: "L2", ToName: "L1",
			FromExcl: true, ToExcl: true, Func: "b.BA", Symbol: "BA", File: "b.go", Line: 20,
		}}),
	}
	sMain := &Summary{
		Package: "example.com/main",
		Calls: []call{
			{Caller: "main.Run", Callee: "a.AB", Async: true, Held: []lockGate{{ID: "Gate", Excl: true}}},
			{Caller: "main.Run", Callee: "b.BA", Async: false, Held: []lockGate{{ID: "Gate", Excl: true}}},
		},
	}
	if got := Join([]*Summary{sA, sB, sMain}).LockOrderInversions(rules); len(got) != 1 {
		t.Fatalf("async caller must not propagate gate; got %d findings, want 1", len(got))
	}
}

func TestGatedAndUngatedAcquireInSameFunc(t *testing.T) {
	// If TouchA acquires A once under Gate and once without Gate, the
	// summarized acquisition must NOT carry Gate, so a cross-package inversion
	// with another edge gated by Gate is still reported.
	dir := analyzertest.WriteFiles(t, map[string]string{
		"shared/shared.go": `package shared

import "sync"

type State struct {
	Gate sync.Mutex
	A    sync.Mutex
	B    sync.Mutex
}
`,
		"pkga/a.go": `package pkga

import "shared"

func TouchA(s *shared.State, gated bool) {
	if gated {
		s.Gate.Lock()
		s.A.Lock()
		s.A.Unlock()
		s.Gate.Unlock()
		return
	}
	s.A.Lock()
	s.A.Unlock()
}
`,
		"pkgb/b.go": `package pkgb

import (
	"pkga"
	"shared"
)

func HoldBCallA(s *shared.State) {
	s.B.Lock()
	defer s.B.Unlock()
	pkga.TouchA(s, false)
}

func HoldGateAndAB(s *shared.State) {
	s.Gate.Lock()
	defer s.Gate.Unlock()
	s.A.Lock()
	defer s.A.Unlock()
	s.B.Lock()
	defer s.B.Unlock()
}
`,
	})
	var summaries []*Summary
	for _, r := range analyzertest.Run(t, dir, Analyzer, "shared", "pkga", "pkgb") {
		summaries = append(summaries, r.Result.(*Summary))
	}
	got := Join(summaries).LockOrderInversions(map[string]bool{report.RuleLockOrder: true})
	foundAB := slices.ContainsFunc(got, func(f claim.Finding) bool {
		return strings.Contains(f.Symbol, "State.A<->State.B")
	})
	if !foundAB {
		t.Fatalf("missing State.A<->State.B finding (ungated acquire must not be masked by gated acquire); got: %+v", got)
	}
}

func TestCyclicCallsAndSharedGateIntersection(t *testing.T) {
	rules := map[string]bool{report.RuleLockOrder: true}

	// Cyclic call graph in transitiveLockEdges and computeCallerGates must terminate
	// and detect the inversion (a.StepA holds L1 -> calls b.StepB acquiring L2,
	// and b.StepB holds L2 -> calls a.StepA acquiring L1).
	sA := &Summary{
		Package: "example.com/a",
		LockAcqs: []lockAcq{{
			Lock: "L1", Name: "L1", Excl: true, Func: "a.StepA", Symbol: "StepA", File: "a.go", Line: 10,
		}},
		Calls: []call{
			{Caller: "a.StepA", Callee: "b.StepB", Held: []lockGate{{ID: "L1", Name: "L1", Excl: true}}},
		},
	}
	sB := &Summary{
		Package: "example.com/b",
		LockAcqs: []lockAcq{{
			Lock: "L2", Name: "L2", Excl: true, Func: "b.StepB", Symbol: "StepB", File: "b.go", Line: 20,
		}},
		Calls: []call{
			{Caller: "b.StepB", Callee: "a.StepA", Held: []lockGate{{ID: "L2", Name: "L2", Excl: true}}},
		},
	}
	if got := Join([]*Summary{sA, sB}).LockOrderInversions(rules); len(got) != 1 {
		t.Fatalf("cyclic transitive lock order: got %d findings, want 1", len(got))
	}

	// Two callers hold Gate with RLock and Lock respectively -> intersection is
	// shared (Excl=false). If both AB and BA only have shared Gate, they are NOT
	// serialized and the inversion MUST still be reported.
	s1 := &Summary{
		Package: "example.com/p1",
		LockOrders: orders([]lockEdge{{
			From: "L1", To: "L2", FromName: "L1", ToName: "L2",
			FromExcl: true, ToExcl: true, Func: "p1.AB", Symbol: "AB", File: "p1.go", Line: 10,
		}}),
	}
	s2 := &Summary{
		Package: "example.com/p2",
		LockOrders: orders([]lockEdge{{
			From: "L2", To: "L1", FromName: "L2", ToName: "L1",
			FromExcl: true, ToExcl: true, Func: "p2.BA", Symbol: "BA", File: "p2.go", Line: 20,
		}}),
	}
	sApp := &Summary{
		Package: "example.com/app",
		Calls: []call{
			{Caller: "app.R1", Callee: "p1.AB", Held: []lockGate{{ID: "Gate", Excl: true}}},
			{Caller: "app.R2", Callee: "p1.AB", Held: []lockGate{{ID: "Gate", Excl: false}}},
			{Caller: "app.R3", Callee: "p2.BA", Held: []lockGate{{ID: "Gate", Excl: false}}},
		},
		Entries: []entry{
			{Func: "app.R1"},
			{Func: "app.R2"},
			{Func: "app.R3"},
		},
	}
	if got := Join([]*Summary{s1, s2, sApp}).LockOrderInversions(rules); len(got) != 1 {
		t.Fatalf("shared-only caller gate intersection must not suppress; got %d findings, want 1", len(got))
	}
}

// TestCostOfLockOrders checks functions that all call each function of the next layer. The number of ways through them is very large, but the
// number of functions is not. The functions also call each other. The test measures memory, because time is not reliable.
func TestCostOfLockOrders(t *testing.T) {
	const width = 30
	a, c := &Summary{Package: "example.com/a"}, &Summary{Package: "example.com/c"} // c takes the second lock
	layer := func(name string, i int) string { return fmt.Sprintf("a.%s%d", name, i) }
	connect := func(from, to string) {
		for i := range width {
			for j := range width {
				a.Calls = append(a.Calls, call{Caller: layer(from, i), Callee: layer(to, j)})
			}
		}
	}
	gate, first := []lockGate{{ID: "Gate", Excl: true}}, []lockGate{{ID: "L1", Name: "L1", Excl: true}}
	connect("above1-", "above2-")
	connect("above2-", "above3-")
	connect("below1-", "below2-")
	connect("below2-", "below3-")
	connect("below3-", "below4-")
	connect("below4-", "below2-") // a cycle
	for i := range width {
		a.Calls = append(a.Calls, call{Caller: "a.top", Callee: layer("above1-", i), Held: gate},
			call{Caller: layer("above3-", i), Callee: "a.Hold"}, call{Caller: "a.Hold", Callee: layer("below1-", i), Held: first})
		c.LockAcqs = append(c.LockAcqs, lockAcq{Lock: "L2", Name: "L2", Excl: true, Func: layer("below4-", i), Symbol: "Take", File: "c.go", Line: 10 + i})
	}
	for _, tt := range []struct {
		name  string
		gates []lockGate // of the opposite order
		want  int
	}{{"no common lock", nil, 1}, {"a lock of a far caller", gate, 0}} {
		t.Run(tt.name, func(t *testing.T) {
			p := Join([]*Summary{a, c, {Package: "example.com/b", LockOrders: orders([]lockEdge{{
				From: "L2", To: "L1", FromName: "L2", ToName: "L1", FromExcl: true, ToExcl: true, Func: "b.BA", Symbol: "BA", File: "b.go", Line: 20, Gates: tt.gates,
			}})}})
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			got := p.LockOrderInversions(map[string]bool{report.RuleLockOrder: true})
			runtime.ReadMemStats(&after)
			if len(got) != tt.want {
				t.Errorf("got %d findings, want %d", len(got), tt.want)
			}
			memory := (after.TotalAlloc - before.TotalAlloc) >> 20
			if memory > 200 {
				t.Errorf("the lock orders need %d MB, want less than 200 MB", memory)
			}
		})
	}
}
