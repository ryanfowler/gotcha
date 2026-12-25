package reach

import (
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/report"
)

func analyzeSummary(t *testing.T, files map[string]string, pkg string) *Summary {
	t.Helper()
	dir, cleanup, err := analysistest.WriteFiles(files)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	results := analyzertest.Run(t, dir, Analyzer, pkg)
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	sum, ok := results[0].Result.(*Summary)
	if !ok || sum == nil {
		t.Fatalf("unexpected result %T", results[0].Result)
	}
	return sum
}

func TestFindPrivateForwardedToClosure(t *testing.T) {
	sum := analyzeSummary(t, map[string]string{
		"p/p.go": `package p

type S struct{ x int }

func MakePrivate() *S {
	s := &S{}
	InitPrivate(s)
	return s
}

func InitPrivate(s *S) {
	func(p *S) {
		p.x = 1
	}(s)
}

func InitShared(s *S) {
	func(p *S) {
		p.x = 2
	}(s)
}

func initNew() {
	func(p *S) {
		p.x = 3
	}(&S{})
}

var global *S

func CallShared() {
	InitShared(global)
}
`,
	}, "p")

	var foundPrivateFwd, foundSharedFwd bool
	for _, c := range sum.Calls {
		if c.Caller == "p.InitPrivate" && c.Callee == "p.InitPrivate$1" {
			foundPrivateFwd = true
			if !c.Same {
				t.Errorf("call %+v: Same = false, want true", c)
			}
			if !slices.Equal(c.Fwd, []int{0}) {
				t.Errorf("call %+v: Fwd = %v, want [0]", c, c.Fwd)
			}
			if len(c.Args) != 1 || c.Args[0] == nil || c.Args[0].Param != 0 {
				t.Errorf("call %+v: Args = %+v, want [{Param:0}]", c, c.Args)
			}
		}
		if c.Caller == "p.InitShared" && c.Callee == "p.InitShared$1" {
			foundSharedFwd = true
			if !c.Same || !slices.Equal(c.Fwd, []int{0}) || len(c.Args) != 1 || c.Args[0] == nil || c.Args[0].Param != 0 {
				t.Errorf("shared fwd call = %+v, want Same=true Fwd=[0] Args=[{Param:0}]", c)
			}
		}
		if c.Caller == "p.initNew" && c.Callee == "p.initNew$1" {
			if !c.Same || !slices.Equal(c.New, []int{0}) || len(c.Fwd) != 0 || c.Args != nil {
				t.Errorf("direct new closure call = %+v, want Same=true New=[0] Fwd=[] Args=nil", c)
			}
		}
	}
	if !foundPrivateFwd {
		t.Fatalf("missing call p.InitPrivate -> p.InitPrivate$1 in %+v", sum.Calls)
	}
	if !foundSharedFwd {
		t.Fatalf("missing call p.InitShared -> p.InitShared$1 in %+v", sum.Calls)
	}

	prog := Join([]*Summary{sum})
	if !prog.private("p.InitPrivate$1", 0) {
		t.Error("private(p.InitPrivate$1, 0) = false, want true")
	}
	if prog.private("p.InitShared$1", 0) {
		t.Error("private(p.InitShared$1, 0) = true, want false")
	}
	if !prog.private("p.initNew$1", 0) {
		t.Error("private(p.initNew$1, 0) = false, want true")
	}
}

func TestFindPrivateNilArgsDefensive(t *testing.T) {
	sum := &Summary{
		Package: "p",
		Calls: []call{
			{Caller: "p.make", Callee: "p.init", New: []int{0}},
			{Caller: "p.init", Callee: "p.init$1", Same: true, Fwd: []int{0}, Args: nil},
		},
	}
	prog := Join([]*Summary{sum})
	if prog.private("p.init$1", 0) {
		t.Error("private(p.init$1, 0) = true with nil Args, want false")
	}
}

func TestFindSharedIgnoresArgsOnSameFrame(t *testing.T) {
	// Even when a Same-frame closure call retains Args for Fwd privacy checks,
	// findShared must propagate only the caller's frame bindings, not rebind
	// closure parameter indices onto the enclosing frame.
	sum := &Summary{
		Package: "p",
		Entries: []entry{
			{
				Func:  "p.handle",
				In:    "p.main",
				Frame: []root{{}, {Type: "p.B"}},
			},
		},
		Calls: []call{
			{
				Caller: "p.handle",
				Callee: "p.handle$1",
				Same:   true,
				Args:   []*claim.Object{{Param: 1}},
				Fwd:    []int{0},
			},
		},
	}
	prog := Join([]*Summary{sum})
	for b := range prog.shared["p.handle$1"] {
		if b.param == 0 {
			t.Errorf("unexpected param 0 binding on Same-frame closure: %+v", b)
		}
	}
	foundParam1 := false
	for b := range prog.shared["p.handle$1"] {
		if b.param == 1 && b.root == "p.B" {
			foundParam1 = true
		}
	}
	if !foundParam1 {
		t.Errorf("missing enclosing frame param 1 binding in %+v", prog.shared["p.handle$1"])
	}
}

func TestRacesSwappedEvidenceDatumName(t *testing.T) {
	sum := analyzeSummary(t, map[string]string{
		"p/p.go": `package p

import "net/http"

type Server struct {
	alpha int
	beta  int
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.beta = 1
	s.alpha = 2
}

func Start(s *Server) {
	http.Handle("/", s)
}
`,
	}, "p")

	prog := Join([]*Summary{sum})
	findings := prog.Races(map[string]bool{report.RuleRequestRace: true})
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(findings), findings)
	}
	f := findings[0]
	if !strings.Contains(f.Title, "p.Server.beta") {
		t.Errorf("primary finding title = %q, want p.Server.beta (earlier line)", f.Title)
	}
	if f.Line != 11 {
		t.Errorf("primary finding line = %d, want 11", f.Line)
	}
	foundSwapped := false
	for _, ev := range f.Evidence {
		if ev.Line == 12 {
			foundSwapped = true
			if ev.Label != "the same function changes p.Server.alpha" {
				t.Errorf("swapped evidence label = %q, want %q", ev.Label, "the same function changes p.Server.alpha")
			}
		}
	}
	if !foundSwapped {
		t.Errorf("missing evidence step at line 12 in %+v", f.Evidence)
	}
}

func TestRacesThreeDataSwapOrder(t *testing.T) {
	// Exercise swapping twice in Races: alpha (line 30), beta (line 20), gamma (line 10).
	sum := &Summary{
		Package: "p",
		Entries: []entry{
			{Func: "(*p.S).ServeHTTP", Frame: []root{{Type: "p.S"}}, In: "p.main"},
		},
		Data: []datum{
			{
				Name: "p.S.alpha", Consequence: report.ConsequenceCorruption,
				Uses: []use{{Access: claim.Access{Place: claim.Place{Func: "(*p.S).ServeHTTP"}, Write: true}, Symbol: "(*S).ServeHTTP", File: "p.go", Line: 30}},
			},
			{
				Name: "p.S.beta", Consequence: report.ConsequenceCorruption,
				Uses: []use{{Access: claim.Access{Place: claim.Place{Func: "(*p.S).ServeHTTP"}, Write: true}, Symbol: "(*S).ServeHTTP", File: "p.go", Line: 20}},
			},
			{
				Name: "p.S.gamma", Consequence: report.ConsequenceCorruption,
				Uses: []use{{Access: claim.Access{Place: claim.Place{Func: "(*p.S).ServeHTTP"}, Write: true}, Symbol: "(*S).ServeHTTP", File: "p.go", Line: 10}},
			},
		},
	}
	prog := Join([]*Summary{sum})
	findings := prog.Races(map[string]bool{report.RuleRequestRace: true})
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	f := findings[0]
	if f.Line != 10 {
		t.Fatalf("primary finding line = %d, want 10", f.Line)
	}
	foundAlpha, foundBeta := false, false
	for _, ev := range f.Evidence {
		switch ev.Line {
		case 30:
			foundAlpha = true
			if ev.Label != "the same function changes p.S.alpha" {
				t.Errorf("evidence at line 30 = %q, want %q", ev.Label, "the same function changes p.S.alpha")
			}
			if ev.Kind != report.StepConflict {
				t.Errorf("evidence at line 30 kind = %v, want %v", ev.Kind, report.StepConflict)
			}
		case 20:
			foundBeta = true
			if ev.Label != "the same function changes p.S.beta" {
				t.Errorf("evidence at line 20 = %q, want %q", ev.Label, "the same function changes p.S.beta")
			}
			if ev.Kind != report.StepConflict {
				t.Errorf("evidence at line 20 kind = %v, want %v", ev.Kind, report.StepConflict)
			}
		}
	}
	if !foundAlpha {
		t.Errorf("missing evidence at line 30 (alpha) in %+v", f.Evidence)
	}
	if !foundBeta {
		t.Errorf("missing evidence at line 20 (beta) in %+v", f.Evidence)
	}
}

func TestFindEarlyHandlerAndLoopEntry(t *testing.T) {
	for _, tc := range []struct {
		name    string
		entries []entry
	}{
		{
			name: "handler then loop",
			entries: []entry{
				{Func: "p.both", Frame: []root{{Type: "p.S"}}, In: "p.main", Loop: false},
				{Func: "p.both", Frame: []root{{Type: "p.S"}}, In: "p.main", Loop: true},
				{Func: "p.loopOnly", Frame: []root{{Type: "p.S"}}, In: "p.main", Loop: true},
			},
		},
		{
			name: "loop then handler",
			entries: []entry{
				{Func: "p.both", Frame: []root{{Type: "p.S"}}, In: "p.main", Loop: true},
				{Func: "p.both", Frame: []root{{Type: "p.S"}}, In: "p.main", Loop: false},
				{Func: "p.loopOnly", Frame: []root{{Type: "p.S"}}, In: "p.main", Loop: true},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sum := &Summary{
				Package: "p",
				Entries: tc.entries,
				Calls: []call{
					{Caller: "p.main", Callee: "p.both", Async: true},
					{Caller: "p.main", Callee: "p.loopOnly", Async: true},
				},
				Data: []datum{
					{
						Name:        "p.S.x",
						Consequence: report.ConsequenceCorruption,
						Uses: []use{{
							Access: claim.Access{Place: claim.Place{Func: "p.both"}, Write: true},
							Symbol: "both",
							Lazy:   true,
							File:   "p.go",
							Line:   10,
						}},
					},
				},
			}
			prog := Join([]*Summary{sum})
			if prog.early["p.both"] {
				t.Errorf("early[p.both] = true, want false")
			}
			if !prog.early["p.loopOnly"] {
				t.Errorf("early[p.loopOnly] = false, want true")
			}
			findings := prog.Races(map[string]bool{report.RuleLazyInitRace: true})
			if len(findings) != 1 || findings[0].Rule != report.RuleLazyInitRace {
				t.Errorf("Races(lazy-init-race) = %+v, want 1 lazy-init-race finding", findings)
			}
		})
	}
}

func TestServiceIgnoresMethodWithReceiver(t *testing.T) {
	sum := analyzeSummary(t, map[string]string{
		"google.golang.org/grpc/grpc.go": `package grpc

type ServiceRegistrar interface {
	RegisterService(desc any, impl any)
}

type Server struct{}

func (*Server) RegisterService(desc any, impl any) {}
`,
		"p/p.go": `package p

import "google.golang.org/grpc"

type MyReg struct{}

func (r *MyReg) RegisterFooServer(s grpc.ServiceRegistrar) {}

type RealServer interface {
	Handle()
}

type realImpl struct{}

func (*realImpl) Handle() {}

func RegisterRealServer(s grpc.ServiceRegistrar, srv RealServer) {}

func Setup(reg *MyReg, s *grpc.Server, impl *realImpl) {
	reg.RegisterFooServer(s)
	RegisterRealServer(s, impl)
}
`,
	}, "p")

	var got []string
	for _, e := range sum.Entries {
		got = append(got, e.Func)
	}
	if slices.Contains(got, "(*google.golang.org/grpc.Server).RegisterService") {
		t.Errorf("method with receiver falsely registered grpc.Server.RegisterService: entries = %v", got)
	}
	if !slices.Contains(got, "(*p.realImpl).Handle") {
		t.Errorf("package-level RegisterRealServer did not register (*p.realImpl).Handle: entries = %v", got)
	}
}
