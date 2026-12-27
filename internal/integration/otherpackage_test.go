package integration

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestStepsOfOtherPackages tests findings that are no proof, because the code of a different package can prevent the defect.
func TestStepsOfOtherPackages(t *testing.T) {
	clitest.Module(t, map[string]string{
		"sub/sub.go": `package sub

import (
	"os"
	"sync"
)

type Logger struct{}

func (l *Logger) Log(level, code int) {
	if level <= 1 {
		os.Exit(code)
	}
}

type Store struct {
	Mu sync.Mutex
	N  int
}

func (s *Store) Count() { s.Mu.Lock(); defer s.Mu.Unlock(); s.N++ }

func (s *Store) Remove(release func(*Store)) { s.Mu.Lock(); release(s); s.Count() }

func (s *Store) RemoveIn(release func(*Store)) { s.Mu.Lock(); run(release, s); s.Count() }

func run(release func(*Store), s *Store) { release(s) }

func (s *Store) RemoveOnce(release func()) { s.Mu.Lock(); sync.OnceFunc(release)(); s.Count() }

func (s *Store) TryDefer(name string, release func(*Store)) {
	s.Mu.Lock()
	defer run(release, s)
	if os.Remove(name) != nil {
		return
	}
	s.Mu.Unlock()
}

func (s *Store) Try(name string, release func(*Store)) {
	s.Mu.Lock()
	if os.Remove(name) != nil {
		release(s)
		return
	}
	s.Mu.Unlock()
}

func (s *Store) TryBlock(name string) {
	s.Mu.Lock()
	if os.Remove(name) != nil {
		return
	}
	s.Mu.Unlock()
}

func (s *Store) Block() { s.Mu.Lock(); s.Count() }
`,
		"demo.go": `package main

import (
	"os"

	"example.com/demo/sub"
)

func main() {
	new(sub.Store).Remove(func(s *sub.Store) { s.Mu.Unlock() })
	println(direct("a", new(sub.Logger)), value("a", new(sub.Logger)), high("a", new(sub.Logger)))
}

func direct(name string, l *sub.Logger) string {
	info, err := os.Stat(name)
	if err != nil {
		l.Log(0, 99)
	}
	return info.Name()
}

func value(name string, l *sub.Logger) string {
	info, err := os.Stat(name)
	if err != nil {
		log := l.Log
		log(0, 99)
	}
	return info.Name()
}

func high(name string, l *sub.Logger) string {
	info, err := os.Stat(name)
	if err != nil {
		l.Log(2, 99)
	}
	return info.Name()
}
`,
	})
	want := map[string]string{
		"(*Store).Remove:Store.Mu":     report.ConfidenceLikely,
		"(*Store).RemoveIn:Store.Mu":   report.ConfidenceLikely,
		"(*Store).RemoveOnce:Store.Mu": report.ConfidenceLikely,
		"(*Store).TryDefer:Store.Mu":   report.ConfidenceLikely,
		"(*Store).Try:Store.Mu":        report.ConfidenceLikely,
		"(*Store).TryBlock:Store.Mu":   report.ConfidenceProven,
		"(*Store).Block:Store.Mu":      report.ConfidenceProven,
		"direct":                       report.ConfidenceLikely,
		"value":                        report.ConfidenceLikely,
		"high":                         report.ConfidenceProven,
	}
	for _, f := range clitest.JSONReport(t, "--enable=use-after-error,self-deadlock,missing-unlock", "./...").Findings {
		if want[f.Symbol] != f.Confidence {
			t.Errorf("%s in %s is %s, want %q", f.Rule, f.Symbol, f.Confidence, want[f.Symbol])
		}
		delete(want, f.Symbol)
	}
	for symbol := range want {
		t.Errorf("no finding in %s", symbol)
	}
}

// TestTurnOfOtherPackage checks that a race of two requests is no proof if the code of a different package possibly lets
// only one of them run.
func TestTurnOfOtherPackage(t *testing.T) {
	const gate = `package gate

type Gate struct{ c chan bool }

func New() *Gate { return &Gate{make(chan bool, 1)} }

func (g *Gate) Enter() { g.push() }
func (g *Gate) push()  { g.c <- true }
func (g *Gate) Leave() { <-g.c }
func (g *Gate) Size() int { return cap(g.c) }
`
	const main = `package main

import (
	"net/http"

	"example.com/demo/gate"
	"example.com/demo/sub"
)

type entry interface{ Enter() }

type server struct {
	g *gate.Gate
	e entry
	n int
}

func (s *server) count(w http.ResponseWriter, r *http.Request) {
	BEFORE
	s.add()
	s.g.Leave()
}

func (s *server) add() { s.n++ }

func main() {
	g := gate.New()
	s := &server{g: g, e: g}
	sub.Default = g
	http.HandleFunc("/", s.count)
	http.ListenAndServe("localhost:0", nil)
}
`
	const sub = `package sub

type Entry interface { Enter(); Size() int }

var Default Entry

func Enter(e Entry) { e.Enter() }
func Size(e Entry)  { println(e.Size()) }
`
	for _, tc := range []struct {
		name, before string
		proven       bool
	}{
		{name: "no wait", before: "println(s.g.Size())", proven: true},
		{name: "method", before: "s.g.Enter()"},
		{name: "method value", before: "enter := s.g.Enter; enter()"},
		{name: "interface", before: "s.e.Enter()"},
		{name: "function literal", before: "func() { s.g.Enter() }()"},
		{name: "object of a different package", before: "sub.Enter(sub.Default)"},
		{name: "no wait of a different package", before: "sub.Size(sub.Default)", proven: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clitest.Module(t, map[string]string{"gate/gate.go": gate, "sub/sub.go": sub, "main.go": strings.Replace(main, "BEFORE", tc.before, 1)})
			findings := clitest.JSONReport(t, "--enable=request-race", "./...").Findings
			if len(findings) != 1 || (findings[0].Confidence == report.ConfidenceProven) != tc.proven {
				t.Errorf("proven should be %v: %+v", tc.proven, findings)
			}
		})
	}
}
