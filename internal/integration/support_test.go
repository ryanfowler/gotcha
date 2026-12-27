package integration

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// supportTable is a table in its own package. Peek reads n without the lock, and
// that alone is no proof of a defect.
const supportTable = `package table

import (
	"sync"
	"time"
)

type Table struct {
	mu sync.Mutex
	n  int
}

func (t *Table) Add()     { t.mu.Lock(); t.n++; t.mu.Unlock() }
func (t *Table) Sub()     { t.mu.Lock(); t.n--; t.mu.Unlock() }
func (t *Table) Get() int { t.mu.Lock(); defer t.mu.Unlock(); return t.n }
func (t *Table) Dec() int { t.mu.Lock(); defer t.mu.Unlock(); t.n--; return t.n }

func (t *Table) Peek() int { return t.n }

func (t *Table) Watch() { for range time.Tick(time.Second) { println(t.Peek()) } }
`

// supportPrelude is a server with a table. Each case adds the code that uses the
// table.
const supportPrelude = `package main

import (
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"example.com/demo/table"
)

type server struct {
	mu     sync.RWMutex
	t      *table.Table
	all    []*table.Table
	users  int32
	uusers uint32
}

func main() {
	s := &server{t: &table.Table{}, all: []*table.Table{{}}}
	http.HandleFunc("/change", s.change)
	s.launch()
	http.ListenAndServe("localhost:0", nil)
}

func take(lock func()) { lock() }

func (s *server) with(f func()) { s.mu.Lock(); f(); s.mu.Unlock() }

var _, _ = atomic.AddInt32, time.Sleep
`

// TestSupport tells which programs support a finding of a rule that needs
// support. A case with want false differs in one point from a case with want
// true.
func TestSupport(t *testing.T) {
	t.Parallel()
	const (
		change = "func (s *server) change(w http.ResponseWriter, r *http.Request) { s.t.Add() }\n"
		none   = "func (s *server) change(w http.ResponseWriter, r *http.Request) {}\n"
		look   = "func (s *server) look() { println(s.t.Peek()) }\n"
		watch  = "func (s *server) watch() { for { time.Sleep(time.Second); println(s.t.Peek()) } }\n"
	)
	for _, tc := range []struct {
		name  string
		code  string
		want  bool
		short bool
	}{
		{"a goroutine", change + look + "func (s *server) launch() { go s.look() }", true, true},
		{"a goroutine of a group", change + look + "func (s *server) launch() { var wg sync.WaitGroup; wg.Go(func() { s.look() }) }", true, false},
		{"an element", change + "func (s *server) look() { println(s.all[0].Peek()) }\nfunc (s *server) launch() { go s.look() }", false, false},
		{"a function that prepares", change + "func (s *server) look() { s.initView() }\nfunc (s *server) initView() { println(s.t.Peek()) }\nfunc (s *server) launch() { go s.look() }", false, false},

		{"a lock at the start", change + look + "func (s *server) launch() { s.mu.Lock(); go s.look(); s.mu.Unlock() }", false, true},
		{"a lock at the start of a loop", change + watch + "func (s *server) launch() { s.mu.Lock(); go s.watch(); s.mu.Unlock() }", true, false},
		{"a lock at the start of a loop in another package", change + "func (s *server) launch() { s.mu.Lock(); go s.t.Watch(); s.mu.Unlock() }", true, false},
		{"a lock of the caller of the starter", change + look + "func (s *server) launch() { s.mu.Lock(); s.fork(); s.mu.Unlock() }\nfunc (s *server) fork() { go s.look() }", false, false},
		{"no lock of the caller of the starter", change + look + "func (s *server) launch() { s.fork() }\nfunc (s *server) fork() { go s.look() }", true, false},
		{"a literal that the function calls", change + look + "func (s *server) launch() { go s.run() }\nfunc (s *server) run() { func() { s.look() }() }", true, false},
		{"a literal that other code calls", change + look + "func (s *server) launch() { go s.run() }\nfunc (s *server) run() { s.with(func() { s.look() }) }", false, false},
		{"a timer", change + look + "func (s *server) launch() { time.AfterFunc(time.Second, func() { s.look() }) }", true, false},
		{"a method Go that starts no goroutine", change + look + "type group struct{}\nfunc (group) Go(f func()) { f() }\nfunc (s *server) launch() { group{}.Go(func() { s.look() }) }", false, false},
		{"a lock method as a value", change + look + "func (s *server) launch() { take(s.mu.Lock); go s.look(); s.mu.Unlock() }", false, false},

		{"two goroutines", none + look + "func (s *server) launch() { go s.look(); go s.update() }\nfunc (s *server) update() { s.t.Add() }", true, true},
		{"a change before the start", none + look + "func (s *server) launch() { go s.update() }\nfunc (s *server) update() { s.t.Add(); go s.look() }", false, false},
		{"a change before the start of a loop", none + watch + "func (s *server) launch() { go s.update() }\nfunc (s *server) update() { s.t.Add(); go s.watch() }", true, false},
		{"a use before the start", none + look + "func (s *server) launch() { go s.look(); }\nfunc (s *server) update() { s.t.Add() }\n", false, false},
		{"a wait for a loop", none + watch + "func (s *server) launch() { go s.update() }\nfunc (s *server) update() { s.t.Add(); var wg sync.WaitGroup; wg.Go(s.watch); wg.Go(func() { for { time.Sleep(1); s.look() } }); wg.Wait() }\n" + look, false, false},

		{"a change by each user", none + "func (s *server) launch() { go s.a(); go s.b() }\nfunc (s *server) a() { println(s.t.Peek()); s.t.Add() }\nfunc (s *server) b() { println(s.t.Peek()); s.t.Add() }", true, false},
		{"a change by the last user", none + "func (s *server) launch() { go s.a(); go s.b() }\nfunc (s *server) a() { println(s.t.Peek()); if atomic.AddInt32(&s.users, -1) == 0 { s.t.Add() } }\nfunc (s *server) b() { println(s.t.Peek()); if atomic.AddInt32(&s.users, -1) == 0 { s.t.Add() } }", false, true},
		{"a change by the last unsigned user", none + "func (s *server) launch() { go s.a(); go s.b() }\nfunc (s *server) a() { println(s.t.Peek()); if atomic.AddUint32(&s.uusers, ^uint32(0)) == 0 { s.t.Add() } }\nfunc (s *server) b() { println(s.t.Peek()); if atomic.AddUint32(&s.uusers, ^uint32(0)) == 0 { s.t.Add() } }", false, true},
	} {
		if testing.Short() && !tc.short {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{"table/table.go": supportTable, "main.go": supportPrelude + tc.code})
			if got := len(outliersIn(t, dir)) > 0; got != tc.want {
				t.Errorf("finding: %t, want %t", got, tc.want)
			}
			if !tc.want {
				if len(outliersIn(t, dir, "--confidence=unsupported")) == 0 {
					t.Error("no unsupported finding")
				}
				if _, out, _ := clitest.RunIn(t, dir, "--format=pretty", "./..."); !strings.Contains(out, " without support") {
					t.Errorf("the summary does not count the unsupported findings:\n%s", out)
				}
			}
			// The rule reports all its findings if the user names it.
			if len(outliersIn(t, dir, "--enable="+report.RuleUnlockedOutlier+","+report.RuleProtectedData)) == 0 {
				t.Error("no finding with the name of the rule")
			}
		})
	}
}

// outliersIn returns the messages of the findings for the lock rules that need
// support when run in dir.
func outliersIn(t *testing.T, dir string, args ...string) []string {
	t.Helper()
	rep := clitest.JSONReportIn(t, dir, append(args, "./...")...)
	var got []string
	for _, f := range rep.Findings {
		if f.Rule == report.RuleUnlockedOutlier || f.Rule == report.RuleProtectedData {
			got = append(got, f.Message)
		}
	}
	return got
}

// TestSupportImplementations checks that support does not follow a call through
// an interface with many types.
func TestSupportImplementations(t *testing.T) {
	t.Parallel()
	const code = `
type viewer interface{ view() }

type v0 struct{ s *server }
type v1 struct{ s *server }
type v2 struct{ s *server }
type v3 struct{ s *server }
type v4 struct{ s *server }

func (v v0) view() { println(v.s.t.Peek()) }
func (v v1) view() {}
func (v v2) view() {}
func (v v3) view() {}
func (v v4) view() {}

func (s *server) change(w http.ResponseWriter, r *http.Request) { s.t.Add() }

func (s *server) launch() {
	for _, v := range []viewer{v0{s}, v1{s}, v2{s}, v3{s}} {
		go s.show(v)
	}
}
func (s *server) show(v viewer) { v.view() }
`
	for _, tc := range []struct {
		name, code string
		want       bool
	}{
		{"four types", code, true},
		{"five types", strings.Replace(code, "v3{s}}", "v3{s}, v4{s}}", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{"table/table.go": supportTable, "main.go": supportPrelude + tc.code})
			if got := len(outliersIn(t, dir)) > 0; got != tc.want {
				t.Errorf("finding: %t, want %t", got, tc.want)
			}
		})
	}
}

// TestSupportPlace checks that the program must run the call that a finding is
// about, and not only the helper that the call runs.
func TestSupportPlace(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"box/box.go": `package box

import "sync"

type counts struct{ n int }

func (c *counts) size() int { return c.n }

type Box struct {
	mu sync.Mutex
	c  counts
}

func (b *Box) Set()      { b.mu.Lock(); b.c.n++; b.mu.Unlock() }
func (b *Box) Good() int { b.mu.Lock(); defer b.mu.Unlock(); return b.c.size() }
func (b *Box) Bad() int  { return b.c.size() }
`,
		"main.go": `package main

import (
	"net/http"

	"example.com/demo/box"
)

type server struct{ b *box.Box }

func (s *server) set(w http.ResponseWriter, r *http.Request)  { s.b.Set() }
func (s *server) good(w http.ResponseWriter, r *http.Request) { println(s.b.Good()) }
func (s *server) bad(w http.ResponseWriter, r *http.Request)  { println(s.b.Bad()) }

func main() {
	s := &server{&box.Box{}}
	http.HandleFunc("/set", s.set)
	http.HandleFunc("/good", s.good)
	http.HandleFunc("/bad", s.bad)
	http.ListenAndServe("localhost:0", nil)
}
`,
	}
	dir := clitest.WriteModule(t, files)
	if got := outliersIn(t, dir); len(got) != 1 || !strings.Contains(got[0], "this call reads") {
		t.Errorf("findings %q, want the call in Bad", got)
	}
	files["main.go"] = strings.Replace(files["main.go"], "\thttp.HandleFunc(\"/bad\", s.bad)\n", "", 1)
	dir = clitest.WriteModule(t, files)
	if got := outliersIn(t, dir); len(got) != 0 {
		t.Errorf("findings %q, want none: no request calls Bad", got)
	}
}

// TestSupportWaits checks a use after a wait in its own function.
func TestSupportWaits(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"no wait", "return t.n", true},
		{"a receive", "<-t.done; return t.n", false},
		{"a receive in a loop", "for range t.done { println(t.n) }; return 0", true},
		{"a receive after the use", "n := t.n; <-t.done; return n", true},
		{"a lock of another package", "t.gate.lockGate(); return t.n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			table := strings.Replace(supportTable, "{ return t.n }", "{ "+tc.body+" }", 1)
			table = strings.Replace(table, "	n  int\n}", "	n  int\n	done chan bool\n	gate gate\n}\n\ntype gate chan bool\n\nfunc (g gate) lockGate() { <-g }", 1)
			dir := clitest.WriteModule(t, map[string]string{"table/table.go": table, "main.go": supportPrelude +
				"func (s *server) change(w http.ResponseWriter, r *http.Request) { s.t.Add() }\nfunc (s *server) launch() { go s.t.Peek() }"})
			if got := len(outliersIn(t, dir)) > 0; got != tc.want {
				t.Errorf("finding: %t, want %t", got, tc.want)
			}
		})
	}
}

// TestSupportOrder checks reads after the release of a lock where the function
// under the lock shows that no write can follow.
func TestSupportOrder(t *testing.T) {
	t.Parallel()
	const pool = `package pool

import "sync"

type Pool struct {
	mu     sync.Mutex
	conns  []int
	err    error
	n      int
	closed bool
}

func (p *Pool) Add(c int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.conns = append(p.conns, c)
	}
}

func (p *Pool) Fail(err error) { p.mu.Lock(); p.err = err; p.mu.Unlock() }
func (p *Pool) Err() error     { p.mu.Lock(); defer p.mu.Unlock(); return p.err }
func (p *Pool) Len() int       { p.mu.Lock(); defer p.mu.Unlock(); return len(p.conns) }

func (p *Pool) Close() (sum int) {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	for _, c := range p.conns {
		sum += c
	}
	return sum
}

func (p *Pool) Accept() error {
	p.mu.Lock()
	if p.err != nil {
		p.mu.Unlock()
		return p.err
	}
	p.n++
	p.mu.Unlock()
	return nil
}
`
	const main = `package main

import (
	"errors"
	"net/http"

	"example.com/demo/pool"
)

type server struct{ p *pool.Pool }

func (s *server) add(w http.ResponseWriter, r *http.Request)  { s.p.Add(1) }
func (s *server) fail(w http.ResponseWriter, r *http.Request) { s.p.Fail(errors.New("closed")) }
func (s *server) use()                                        { println(s.p.Close(), s.p.Accept(), s.p.Err(), s.p.Len()) }

func main() {
	s := &server{&pool.Pool{}}
	http.HandleFunc("/add", s.add)
	http.HandleFunc("/fail", s.fail)
	go s.use()
	http.ListenAndServe("localhost:0", nil)
}
`
	for _, tc := range []struct {
		name, old, new string
		want           string // a part of the finding, or "" for no finding
	}{
		{"ordered", "", "", ""},
		{"the writer ignores the flag", "if !p.closed {", "if c > 0 {", "conns"},
		{"the function does not set the flag", "p.closed = true", "p.n = 0", "conns"},
		{"the function did not see the error", "if p.err != nil {", "if p.n > 5 {", "err"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{"pool/pool.go": strings.Replace(pool, tc.old, tc.new, 1), "main.go": main})
			got := outliersIn(t, dir)
			if tc.want == "" && len(got) > 0 || tc.want != "" && (len(got) != 1 || !strings.Contains(got[0], "ool."+tc.want)) {
				t.Errorf("findings %q, want %q", got, tc.want)
			}
		})
	}
}

// TestLocksItself checks calls without the lock on an object of another package
// that has a lock of its own.
func TestLocksItself(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"keep/keep.go": `package keep

import "sync"

type Keeper struct {
	mu    sync.Mutex
	n     int
}

func New() *Keeper { return &Keeper{} }

func (k *Keeper) Put(s string)    { k.mu.Lock(); k.n++; k.mu.Unlock() }
func (k *Keeper) Drop(s string)   { k.mu.Lock(); k.n--; k.mu.Unlock() }
func (k *Keeper) Len() int        { k.mu.Lock(); defer k.mu.Unlock(); return k.n }
`,
		"serve/serve.go": `package serve

import (
	"sync"

	"example.com/demo/keep"
)

type Server struct {
	mu sync.Mutex
	k  *keep.Keeper
}

func New() *Server { return &Server{k: keep.New()} }

func (s *Server) Put()     { s.mu.Lock(); s.k.Put("a"); s.mu.Unlock() }
func (s *Server) Drop()    { s.mu.Lock(); s.k.Drop("a"); s.mu.Unlock() }
func (s *Server) Size() int { s.mu.Lock(); defer s.mu.Unlock(); return s.k.Len() }
func (s *Server) Last() int { s.mu.Lock(); defer s.mu.Unlock(); s.k.Drop("b"); return s.k.Len() }

func (s *Server) Peek() int { return s.k.Len() }
`,
	}
	named := "--enable=" + report.RuleUnlockedOutlier
	dir := clitest.WriteModule(t, maps.Clone(files))
	if got := outliersIn(t, dir, named); len(got) != 0 {
		t.Errorf("findings %q, want none", got)
	}
	// Without its own lock, the keeper depends on the lock of the server.
	files["keep/keep.go"] = strings.NewReplacer("k.mu.Lock(); ", "", "defer k.mu.Unlock(); ", "", "; k.mu.Unlock()", "",
		"\tmu    sync.Mutex\n", "", "import \"sync\"\n", "").Replace(files["keep/keep.go"])
	dir = clitest.WriteModule(t, files)
	if got := outliersIn(t, dir, named); !slices.ContainsFunc(got, func(m string) bool { return strings.Contains(m, "Server.k") }) {
		t.Errorf("findings %q, want the call in Peek", got)
	}
}

// TestSupportStartsLater has a goroutine that prepares a table without the lock,
// and then starts the goroutine that changes it.
func TestSupportStartsLater(t *testing.T) {
	t.Parallel()
	const tables = `package table

import (
	"sync"
	"time"
)

type Table struct {
	mu sync.Mutex
	n  int
}

var single *Table

func Start() {
	single = &Table{}
	go single.prepare()
}

func (t *Table) prepare() {
	println(t.n)
	go t.update()
}

func (t *Table) update() {
	for range time.Tick(time.Second) {
		t.mu.Lock()
		t.n++
		t.mu.Unlock()
	}
}

func (t *Table) Add()     { t.mu.Lock(); t.n++; t.mu.Unlock() }
func (t *Table) Sub()     { t.mu.Lock(); t.n--; t.mu.Unlock() }
func (t *Table) Get() int { t.mu.Lock(); defer t.mu.Unlock(); return t.n }
func (t *Table) Dec() int { t.mu.Lock(); defer t.mu.Unlock(); t.n--; return t.n }
`
	const main = "package main\n\nimport \"example.com/demo/table\"\n\nfunc main() { table.Start(); select {} }\n"
	for _, tc := range []struct {
		name, old, new string
		want           bool
	}{
		{"the change starts later", "", "", false},
		{"the change starts first", "println(t.n)\n\tgo t.update()", "go t.update()\n\tprintln(t.n)", true},
		{"many goroutines prepare one table", "single = &Table{}", "println(single)", true},
		{"a second store of the table", "go single.prepare()", "single = other\n\tgo single.prepare()", true},
		{"a function that stores a different table", "go single.prepare()", "replace()\n\tgo single.prepare()", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code := strings.Replace(tables, tc.old, tc.new, 1) + "\nvar other = &Table{}\n\nfunc replace() { single = other }\n"
			dir := clitest.WriteModule(t, map[string]string{"table/table.go": code, "main.go": main})
			if got := outliersIn(t, dir); len(got) > 0 != tc.want {
				t.Errorf("findings %q, want one: %t", got, tc.want)
			}
		})
	}
}
