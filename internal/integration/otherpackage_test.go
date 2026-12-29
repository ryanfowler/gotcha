package integration

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestStepsOfOtherPackages tests findings that are no proof, because the code of a different package can prevent the defect.
func TestStepsOfOtherPackages(t *testing.T) {
	t.Parallel()
	dir := clitest.WriteModule(t, map[string]string{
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
	for _, f := range clitest.JSONReportIn(t, dir, "--enable=use-after-error,self-deadlock,missing-unlock", "./...").Findings {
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
	t.Parallel()
	const gate = `package gate

import "sync"

type Gate struct{ c chan bool }

func New() *Gate { return &Gate{make(chan bool, 1)} }

func (g *Gate) Enter() { g.push() }
func (g *Gate) push()  { g.c <- true }
func (g *Gate) Leave() { <-g.c }
func (g *Gate) Size() int { return cap(g.c) }

type Ticket chan bool

var (
	mu      sync.Mutex
	tickets []Ticket
)

func (t Ticket) Register() {
	mu.Lock()
	defer mu.Unlock()
	tickets = append(tickets, t)
}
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

func far1(f func()) { far2(f) }
func far2(f func()) { far3(f) }
func far3(f func()) { f() }

func ticket() {
	c := make(chan bool)
	gate.Ticket(c).Register()
	<-c
}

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
		{name: "channel that a different package keeps", before: "far1(ticket)"},
		{name: "function literal", before: "func() { s.g.Enter() }()"},
		{name: "object of a different package", before: "sub.Enter(sub.Default)"},
		{name: "no wait of a different package", before: "sub.Size(sub.Default)", proven: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{"gate/gate.go": gate, "sub/sub.go": sub, "main.go": strings.Replace(main, "BEFORE", tc.before, 1)})
			findings := clitest.JSONReportIn(t, dir, "--enable=request-race", "./...").Findings
			if len(findings) != 1 || (findings[0].Confidence == report.ConfidenceProven) != tc.proven {
				t.Errorf("proven should be %v: %+v", tc.proven, findings)
			}
		})
	}
}

// TestHiddenTurn has more forms in which a request possibly waits for its turn, and real races that look similar.
func TestHiddenTurn(t *testing.T) {
	t.Parallel()
	const main = `package main

import (
	"context"
	"net/http"
	"sync"
)

type key struct{}

type server struct {
	mu, initMu, other sync.Mutex
	enter    func()
	ops      map[string]func()
	ctx      context.Context
	waiting  []chan bool
	busy     bool
	ready, n int
}

type gate struct{ mu sync.Mutex }

func (g *gate) Lock()   { g.mu.Lock() }
func (g *gate) Unlock() { g.mu.Unlock() }

var turn = make(chan bool, 1)

func shared() chan bool                      { return turn }
func fromContext(c context.Context) chan bool { return c.Value(key{}).(chan bool) }
func made() chan bool                        { c := make(chan bool, 1); return c }

func lock(mu *sync.Mutex)   { mu.Lock() }
func unlock(mu *sync.Mutex) { mu.Unlock() }

func run(f func())  { f() }
func far1(f func()) { far2(f) }
func far2(f func()) { far3(f) }
func far3(f func()) { f() }

func (s *server) register(c chan bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.busy {
		s.busy = true
		close(c)
	} else {
		s.waiting = append(s.waiting, c)
	}
}

CODE

func (s *server) count(w http.ResponseWriter, r *http.Request) {
	BEFORE
	s.n++
}

func main() {
	s := &server{ctx: context.WithValue(context.Background(), key{}, turn)}
	s.enter = s.mu.Lock
	s.ops = map[string]func(){"enter": s.mu.Lock}
	http.HandleFunc("/", s.count)
	http.ListenAndServe("localhost:0", nil)
}
`
	for _, tc := range []struct {
		name, code, before string
		proven             bool
		locked             bool // the lock sets show the lock, and there is no finding
	}{
		{name: "channel of a package variable", code: "func (s *server) wait() { c := shared(); c <- true }", before: "far1(s.wait)"},
		{name: "channel of a context", code: "func (s *server) wait() { c := fromContext(s.ctx); c <- true }", before: "far1(s.wait)"},
		{name: "channel in a list", code: "func (s *server) wait() { c := make(chan bool); s.register(c); <-c }", before: "far1(s.wait)"},
		{name: "channel in a list from a goroutine", code: "func (s *server) wait() { c := make(chan bool); go s.register(c); <-c }", before: "far1(s.wait)"},
		{name: "channel in a list from a function", code: "func with(l []chan bool, c chan bool) []chan bool { return append(l, c) }\nfunc (s *server) wait() { c := make(chan bool, 1); s.waiting = with(s.waiting, c); <-c }", before: "far1(s.wait)"},
		{name: "channel in a list from a deferred call", code: "func (s *server) wait() { c := make(chan bool); go func() { defer s.register(c) }(); <-c }", before: "far1(s.wait)"},
		{name: "channel in an error", code: "type queued struct{ c chan bool }\nfunc (queued) Error() string { return \"\" }\nfunc wrap(c chan bool) error { return queued{c} }\nfunc (s *server) wait() { c := make(chan bool); s.register(wrap(c).(queued).c); <-c }", before: "far1(s.wait)"},
		{name: "channel of a function in a list", code: "var later []func()\nfunc (s *server) enqueue(f func()) { s.mu.Lock(); defer s.mu.Unlock(); if !s.busy { s.busy = true; f() } else { later = append(later, f) } }\nfunc (s *server) wait() { c := make(chan bool); s.enqueue(func() { close(c) }); <-c }", before: "far1(s.wait)"},
		{name: "unlock on one path", code: "func maybe(mu *sync.Mutex, done bool) { if done { mu.Unlock() } }\nfunc (s *server) wait() { s.mu.Lock(); maybe(&s.mu, false) }", before: "far1(s.wait)"},
		{name: "deferred lock", code: "func (s *server) wait() { defer s.mu.Lock(); s.mu.Unlock() }", before: "far1(s.wait)"},
		{name: "functions that call each other", code: "func b(mu *sync.Mutex, again bool) { mu.Lock(); if again { a(mu, false) } }\nfunc a(mu *sync.Mutex, again bool) { mu.Unlock(); if again { b(mu, false) } }\nfunc (s *server) wait() { s.mu.Lock(); a(&s.mu, true) }", before: "far1(s.wait)"},
		{name: "locks in two branches", code: "func both(g *gate, first bool) { if first { g.mu.Lock() } else { g.mu.Lock() }; g.mu.Unlock() }\nvar one, two gate\nfunc (s *server) wait() { one.mu.Lock(); both(&two, false) }", before: "far1(s.wait)"},
		{name: "two locks without a name", code: "var locks = []*sync.Mutex{{}}\nfunc (s *server) wait() { tmp := []*sync.Mutex{{}}; tmp[0].Lock(); locks[0].Lock(); tmp[0].Unlock() }", before: "far1(s.wait)"},
		{name: "two locks", code: "func (s *server) wait() { s.initMu.Lock(); s.ready = 1; s.initMu.Unlock(); s.mu.Lock() }", before: "far1(s.wait)"},
		{name: "unlock on an error", code: "func (s *server) wait() { s.mu.Lock(); if s.ready > 0 { s.mu.Unlock(); return } }", before: "far1(s.wait)"},
		{name: "unlock before lock", code: "func (g *gate) enter(again bool) { if again { g.Unlock() }; g.Lock() }\n\nvar g gate", before: "g.enter(false)", locked: true},
		{name: "function in a field", before: "s.enter()"},
		{name: "function in a map", before: `s.ops["enter"]()`},
		{name: "a different lock", code: "func (s *server) work() { lock(&s.other); s.ready++; unlock(&s.other) }", before: "s.work()", proven: true},
		{name: "lock and unlock far away", code: "func (s *server) work() { s.other.Lock(); defer s.other.Unlock(); s.ready++ }", before: "far1(s.work)", proven: true},
		{name: "lock helpers far away", code: "func (s *server) work() { lock(&s.other); defer unlock(&s.other); s.ready++ }", before: "far1(s.work)", proven: true},
		{name: "pointer to a lock", code: "type part struct{ mu *sync.Mutex }\nvar one = part{mu: new(sync.Mutex)}\nfunc (s *server) work() { one.mu.Lock(); defer one.mu.Unlock(); s.other.Lock(); s.other.Unlock() }", before: "far1(s.work)", proven: true},
		{name: "own channel", code: "func work() { c := make(chan bool); go func() { c <- true }(); <-c }", before: "work()", proven: true},
		{name: "own channel of a function", code: "func work() { c := made(); go func() { c <- true }(); <-c }", before: "work()", proven: true},
		{name: "own channel of a function literal", code: "func work() { c := make(chan bool); done := func() { close(c) }; go func() { defer done() }(); select { case <-c: } }", before: "work()", proven: true},
		{name: "own wait group", code: "func work() { var g sync.WaitGroup; g.Add(1); go part(&g); g.Wait() }\nfunc part(g *sync.WaitGroup) { defer g.Done() }", before: "work()", proven: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{"main.go": strings.NewReplacer("CODE", tc.code, "BEFORE", tc.before).Replace(main)})
			findings := clitest.JSONReportIn(t, dir, "--enable=races", "./...").Findings
			if tc.locked != (len(findings) == 0) {
				t.Errorf("locked should be %v: %+v", tc.locked, findings)
			}
			proven := false
			for _, f := range findings {
				proven = proven || f.Confidence == report.ConfidenceProven && f.Rule == report.RuleRequestRace && f.Symbol == "(*server).count"
			}
			if proven != tc.proven {
				t.Errorf("proven should be %v: %+v", tc.proven, findings)
			}
		})
	}
}

// TestResultsOfOtherPackages tests a leak that needs a result which only the code of a different package shows.
func TestResultsOfOtherPackages(t *testing.T) {
	t.Parallel()
	dir := clitest.WriteModule(t, map[string]string{
		"config/config.go": `package config

import (
	"io"
	"os"
	"strings"
)

type Config struct{ LogPath string }

func (c *Config) OpenLog() (*os.File, error) {
	if c.LogPath == "" {
		return nil, nil
	}
	return os.Create(c.LogPath)
}

func (c *Config) OpenAgain() (*os.File, error) { return c.OpenLog() }

func (c *Config) Text() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(c.LogPath)), nil }
`,
		"demo.go": `package main

import (
	"io"
	"os"

	"example.com/demo/config"
)

func main() {
	c := &config.Config{}
	println(related(c), nested(c), constant(), text(c), forgotten(c), failed(c), examined(c))
}

func related(c *config.Config) error {
	f, err := c.OpenLog()
	if err != nil {
		return err
	}
	if c.LogPath != "" {
		defer f.Close()
	}
	return nil
}

func nested(c *config.Config) error {
	f, err := c.OpenAgain()
	if err != nil {
		return err
	}
	if c.LogPath != "" {
		defer f.Close()
	}
	return nil
}

func open(name string) (*os.File, error) {
	if name == "" {
		return nil, nil
	}
	return os.Open(name)
}

func constant() error {
	f, err := open("")
	if err != nil {
		return err
	}
	println(f.Name())
	return nil
}

func text(c *config.Config) error {
	r, err := c.Text()
	if err != nil {
		return err
	}
	_, err = io.ReadAll(r)
	return err
}

func forgotten(c *config.Config) error {
	f, err := c.OpenLog()
	if err != nil {
		return err
	}
	println(f.Name())
	return nil
}

func failed(c *config.Config) error {
	f, err := c.OpenLog()
	if err != nil {
		return err
	}
	if _, err := f.WriteString("start"); err != nil {
		return err
	}
	return f.Close()
}

func examined(c *config.Config) error {
	f, err := c.OpenLog()
	if err != nil {
		return err
	}
	if f == nil {
		return nil
	}
	println(f.Name())
	return nil
}
`})
	confidence := make(map[string]string)
	for _, f := range clitest.JSONReportIn(t, dir, "./...").Findings {
		if f.Rule == report.RuleResourceLeak {
			confidence[f.Symbol] = f.Confidence
		}
	}
	for name, want := range map[string]string{
		"related": report.ConfidenceLikely, "nested": report.ConfidenceLikely, "constant": report.ConfidenceLikely, "text": report.ConfidenceLikely,
		"forgotten": report.ConfidenceProven, "failed": report.ConfidenceProven, "examined": report.ConfidenceProven,
	} {
		if confidence[name] != want {
			t.Errorf("%s has the confidence %q, want %q", name, confidence[name], want)
		}
	}
}

// TestConversionInOtherPackage tests a method that is not exported. The direct call of its package gives only false to it. An interface of
// the package can also call it, although a different package converts the object to the interface.
func TestConversionInOtherPackage(t *testing.T) {
	t.Parallel()
	forms := map[string]string{
		"call":       `func Do(r Reader) int { return r.read(true) }`,
		"value":      `func Do(r Reader) int { read := r.read; return read(true) }`,
		"expression": `func Do(r Reader) int { read := Reader.read; return read(r, true) }`,
		"generic":    `func Do[R Reader](r R) int { return r.read(true) }`,
		"deferred":   `func Do(r Reader) int { defer r.read(true); return 0 }`,
		"none":       `func Do(r Reader) int { return 0 }`,
	}
	files := make(map[string]string)
	for form, code := range forms {
		files[form+"/file/file.go"] = `package file

import "os"

type Reader interface{ read(keep bool) int }

type File struct{}

func (f *File) read(keep bool) int {
	file, err := os.Open("data")
	if err != nil || keep {
		return 0
	}
	file.Close()
	return 1
}

func Read() int { return new(File).read(false) }

` + code + "\n"
		files[form+"/main.go"] = `package main

import "example.com/demo/` + form + `/file"

func main() { println(file.Read(), file.Do(new(file.File))) }
`
	}
	found := make(map[string]bool)
	for _, f := range clitest.JSONReportIn(t, clitest.WriteModule(t, files), "--enable=resource-leak", "./...").Findings {
		found[strings.Split(f.Package, "/")[2]] = true
	}
	for form := range forms {
		if want := form != "none"; found[form] != want {
			t.Errorf("%s: finding %t, want %t", form, found[form], want)
		}
	}
}
