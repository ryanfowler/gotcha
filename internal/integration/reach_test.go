package integration

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// reachProgram is a server in three packages. The store reads n without the
// lock one time, and that alone is no proof of a defect. The server shows that
// requests share the store.
var reachProgram = map[string]string{
	"store/store.go": `package store

import "sync"

type Store struct {
	mu sync.Mutex
	n  int
}

func (s *Store) Add()     { s.mu.Lock(); s.n++; s.mu.Unlock() }
func (s *Store) Sub()     { s.mu.Lock(); s.n--; s.mu.Unlock() }
func (s *Store) Get() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Dec() int { s.mu.Lock(); defer s.mu.Unlock(); s.n--; return s.n }

func (s *Store) Peek() int { return s.n }
`,
	"service/service.go": `package service

import (
	"sync"

	"example.com/demo/store"
)

type Service struct {
	mu    sync.Mutex
	Store *store.Store
	Other *store.Store
}

func (s *Service) Change()   { s.Store.Add() }
func (s *Service) Show() int { return s.Store.Peek() }

func (s *Service) ChangeLocked() { s.mu.Lock(); defer s.mu.Unlock(); s.Store.Add() }

func (s *Service) ShowLocked() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Store.Peek()
}

func (s *Service) ShowOther() int { return s.Other.Peek() }
func (s *Service) ShowNew() int   { return new(store.Store).Peek() }
`,
	"main.go": `package main

import (
	"net/http"

	"example.com/demo/service"
	"example.com/demo/store"
)

type backend interface {
	Change()
	Show() int
	ChangeLocked()
	ShowLocked() int
	ShowOther() int
	ShowNew() int
}

type server struct{ b backend }

func main() {
	s := &server{b: &service.Service{Store: &store.Store{}, Other: &store.Store{}}}
	http.HandleFunc("/change", s.change)
	http.HandleFunc("/show", s.show)
	http.ListenAndServe("localhost:0", nil)
}

func (s *server) change(w http.ResponseWriter, r *http.Request) { s.b.Change() }

func (s *server) show(w http.ResponseWriter, r *http.Request) { _ = s.b.Show() }
`,
}

func TestReach(t *testing.T) {
	t.Parallel()
	const locked = "s.b.Show()"
	for _, tc := range []struct {
		name     string
		old, new string // a change to main.go
		more     string // the new body of the handler show, or ""
		peek     string // the new body of (*Store).Peek, or ""
		trigger  string // of the finding, or "" for no finding
		likely   bool   // the program supports the finding and does not prove it
		short    bool
	}{
		{name: "two handlers", trigger: "A request for the handler (*demo.server).show (through (*service.Service).Show) runs the marked code while a request for the handler (*demo.server).change (through (*service.Service).Change) changes the data.", short: true},
		{name: "one handler", old: `http.HandleFunc("/change", s.change)`, new: "", more: "s.b.Show(); s.b.Change()", trigger: "Two requests run the handler (*demo.server).show (through (*service.Service).Show) at the same time."},
		{name: "one caller holds a lock", old: locked, new: "s.b.ShowLocked()", short: true,
			trigger: "A request for the handler (*demo.server).show (through (*service.Service).ShowLocked) runs the marked code while a request for the handler (*demo.server).change (through (*service.Service).Change) changes the data."},
		{name: "both callers hold a lock", old: "s.b.Change()", new: "s.b.ChangeLocked()", more: "s.b.ShowLocked()", short: true},
		{name: "another object", old: locked, new: "s.b.ShowOther()"},
		{name: "a new object", old: locked, new: "s.b.ShowNew()"},
		{name: "a server for each request", old: "_ = s.b.Show()", new: "p := &server{b: s.b}; http.HandlerFunc(p.peek).ServeHTTP(w, r) }\nfunc (s *server) peek(w http.ResponseWriter, r *http.Request) { _ = s.b.Show()"},
		{name: "no handler", old: `http.HandleFunc("/show", s.show)`, new: "s.show(nil, nil)"},
		{name: "a goroutine in a loop", old: `http.HandleFunc("/show", s.show)`, new: "go s.watch() }\nfunc (s *server) watch() { for { time.Sleep(time.Second); s.b.Show() }",
			trigger: "The goroutine (*demo.server).watch (through (*service.Service).Show) runs the marked code while a request for the handler (*demo.server).change (through (*service.Service).Change) changes the data.", short: true},
		{name: "a goroutine that ends", old: `http.HandleFunc("/show", s.show)`, new: "go s.show(nil, nil)", likely: true,
			trigger: "The goroutine (*demo.server).show runs the marked code while a request for the handler (*demo.server).change changes the data.", short: true},
		{name: "a goroutine that waits in a callee", old: `http.HandleFunc("/show", s.show)`, new: "go s.show(nil, nil)",
			peek: "{ drain(); return s.n }\n\nvar done = make(chan int)\n\nfunc drain() { <-done }"},
		{name: "the end of a goroutine", old: `http.HandleFunc("/show", s.show)`, new: "go s.show(nil, nil)",
			peek: "{\n\tdone, stop := make(chan int), make(chan int)\n\tgo func() { println(); done <- 1 }()\n\tfor {\n\t\tselect {\n\t\tcase <-done:\n\t\t\tprintln(s.n)\n\t\tcase <-stop:\n\t\t\treturn 0\n\t\t}\n\t}\n}"},
		{name: "an event of a goroutine", old: `http.HandleFunc("/show", s.show)`, new: "go s.show(nil, nil)", likely: true,
			peek:    "{\n\tx := 0\n\tprintln(x)\n\tdone, stop := make(chan int), make(chan int)\n\tgo func() { done <- 1; x = 1 }()\n\tfor {\n\t\tselect {\n\t\tcase <-done:\n\t\t\tprintln(s.n)\n\t\tcase <-stop:\n\t\t\treturn 0\n\t\t}\n\t}\n}",
			trigger: "The goroutine (*demo.server).show runs the marked code while a request for the handler (*demo.server).change changes the data."},
	} {
		if testing.Short() && !tc.short {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files := maps.Clone(reachProgram)
			main := strings.Replace(files["main.go"], tc.old, tc.new, 1)
			if tc.more != "" {
				main = strings.Replace(main, locked, tc.more, 1)
			}
			if strings.Contains(main, "time.") {
				main = strings.Replace(main, "\"net/http\"\n", "\"net/http\"\n\t\"time\"\n", 1)
			}
			files["main.go"] = main
			if tc.peek != "" {
				files["store/store.go"] = strings.Replace(files["store/store.go"], "Peek() int { return s.n }", "Peek() int "+tc.peek, 1)
			}
			dir := clitest.WriteModule(t, files)
			// The second run gets the summaries from the cache. The first run
			// cannot, because the module is in a new directory.
			for range 2 {
				_, out, errOut := clitest.RunIn(t, dir, "--format=json", "./...")
				var rep report.Report
				if err := json.Unmarshal([]byte(out), &rep); err != nil {
					t.Fatalf("%v\n%s%s", err, out, errOut)
				}
				var got []string
				for _, f := range rep.Findings {
					got = append(got, fmt.Sprintf("%s %s %s %s", f.Rule, f.Confidence, f.Exposure, f.Trigger))
				}
				want := ""
				if tc.trigger != "" {
					exposure := report.ExposureRequest
					if strings.HasPrefix(tc.trigger, "The goroutine") {
						exposure = report.ExposureBackground
					}
					confidence := report.ConfidenceProven
					if tc.likely {
						confidence = report.ConfidenceLikely
					}
					want = report.RuleUnlockedOutlier + " " + confidence + " " + exposure + " " + tc.trigger
				}
				if strings.Join(got, "\n") != want {
					t.Errorf("findings %q, want %q", got, want)
				}
				if strings.Contains(out, `"claim"`) || strings.Contains(out, `"func"`) {
					t.Errorf("the output shows data of the analysis:\n%s", out)
				}
			}
		})
	}
}

// TestReachSelection tells when a rule that needs support of the whole program runs.
func TestReachSelection(t *testing.T) {
	clitest.Module(t, reachProgram)
	for _, tc := range []struct {
		flag  string
		want  bool
		short bool
	}{
		{"--enable=", true, true}, {"--enable=locks", true, false}, {"--enable=all", true, false},
		{"--enable=" + report.RuleUnlockedOutlier, true, false},
		{"--enable=unlocked-field-access", false, true},
		{"--disable=" + report.RuleUnlockedOutlier, false, true},
		{"--disable=locks", false, false},
	} {
		if testing.Short() && !tc.short {
			continue
		}
		if _, out, errOut := clitest.Run(t, tc.flag, "./..."); strings.Contains(out, report.RuleUnlockedOutlier) != tc.want {
			t.Errorf("%s: want %t, got:\n%s%s", tc.flag, tc.want, out, errOut)
		}
	}
}

// TestRequestRace runs one request handler for each case. The handler is a
// method of a server that the requests share.
func TestRequestRace(t *testing.T) {
	clitest.Module(t, map[string]string{
		"sem/sem.go": `package sem

type Mutex struct{ ch chan struct{} }

func New() *Mutex        { return &Mutex{make(chan struct{}, 1)} }
func (m *Mutex) Lock()   { m.ch <- struct{}{} }
func (m *Mutex) Unlock() { <-m.ch }
`,
		"state/state.go": `package state

type State struct {
	N     int
	Seen  map[string]int
	Cache *int
	Limit *int
	Wait  *int
	Warm  *int
	Level int
}

// SetHost runs before the first request.
func (s *State) SetHost()      { if s.Wait == nil { s.Wait = new(int) } }
// WarmUp runs in a goroutine, at the same time as requests.
func (s *State) WarmUp()       { if s.Warm == nil { s.Warm = new(int) } }
func (s *State) UseWarm()      { if s.Warm == nil { s.Warm = new(int) } }
func (s *State) WaitForHost()  { if s.Wait == nil { s.Wait = new(int) } }
func (s *State) Count()        { s.N++ }
func (s *State) See(k string)  { s.Seen[k]++ }
func (s *State) Lazy()         { if s.Cache == nil { s.Cache = new(int) } }
func (s *State) SetUp()        { s.N = 1 }
func (s *State) Prepare()      { if s.Limit == nil { s.Limit = new(int) }; s.GetLevel() }
func (s *State) GetLevel() int { if s.Level > 0 { return s.Level }; s.Level = 1; return 1 }

// New prepares the state, so that no request does.
func New() *State {
	s := &State{}
	s.Prepare()
	return s
}
func (s *State) Under()        { s.N++ }
`,
		"main.go": `package main

import (
	"io"
	"net/http"
	"os"
	"sync"
	"sync/atomic"

	"example.com/demo/sem"
	"example.com/demo/state"
)

var (
	hits      int
	underTest = os.Getenv("DEMO_TEST") != ""
	recorded  []string

	pages    = []string{"base", "head", "menu"}
	allPages = append(pages, "monitor")
	samePage = append(pages)

	serviceOnce, configOnce, resetOnce, panicOnce sync.Once
	service, config, reset, panicky               *account
)

type server struct {
	state, locked, semaphore, channel, setup, flagged *state.State

	mu    sync.Mutex
	sem   *sem.Mutex
	slots chan struct{}
	busy  atomic.Bool
	ready *int

	n, ignored int
	under, requests, traces, frees, sometime int
	quiet, idle int
	mixed      int
	debug      bool
	done       bool
	total      atomic.Int64
	once       sync.Once
	lazy       string

	salt, tag []byte
	labels    []string
	accounts  map[string]account
	users     map[string]*user
	flights   map[string]*flight
	round     round
	lap       lap

	running        bool
	runs, inquired, late int
}

type account struct {
	hash  []byte
	uses  int
}

type user struct{ visits, logins, done, missed int }

func main() {
	s := &server{sem: sem.New(), salt: []byte(os.Args[0]), tag: []byte("tag"), users: map[string]*user{}, accounts: map[string]account{}}
	s.accounts["a"] = account{hash: []byte(os.Args[0])}
	s.labels = append(s.labels, os.Args[0])
	s.n = 1
	http.HandleFunc("/count", s.count)
	http.HandleFunc("/see", s.see)
	http.HandleFunc("/lazy", s.lazyInit)
	http.HandleFunc("/global", s.global)
	http.HandleFunc("/own", s.own)
	http.HandleFunc("/locked", s.underLock)
	http.HandleFunc("/sem", s.underSem)
	http.HandleFunc("/slot", s.underSlot)
	http.HandleFunc("/setup", s.setUp)
	http.HandleFunc("/busy", s.underFlag)
	http.HandleFunc("/once", s.underOnce)
	http.HandleFunc("/atomic", s.atomic)
	http.HandleFunc("/new", s.fresh)
	http.HandleFunc("/ignored", s.ignore)
	http.HandleFunc("/hash", s.hash)
	http.HandleFunc("/copied", s.hashOfCopy)
	http.HandleFunc("/clipped", s.clipped)
	http.HandleFunc("/constant", s.constant)
	http.HandleFunc("/visit", s.visit)
	http.HandleFunc("/found", s.visitFound)
	http.HandleFunc("/taken", s.visitTaken)
	http.HandleFunc("/nottaken", s.visitNotTaken)
	http.HandleFunc("/copy", s.changeCopy)
	http.HandleFunc("/full", s.full)
	http.HandleFunc("/record", s.record)
	http.HandleFunc("/prepare", s.prepare)
	http.HandleFunc("/wait", s.wait)
	http.HandleFunc("/warm", s.warm)
	http.HandleFunc("/debug", s.unlessDebug)
	http.HandleFunc("/empty", s.ifEmpty)
	http.HandleFunc("/service", useService)
	http.HandleFunc("/config", useConfig)
	http.HandleFunc("/reset", useReset)
	http.HandleFunc("/page", page)
	http.HandleFunc("/same", same)
	http.HandleFunc("/panic", usePanic)
	http.HandleFunc("/search", s.search)
	http.HandleFunc("/round", s.nextRound)
	http.HandleFunc("/lap", s.nextLap)
	http.HandleFunc("/run", s.startRun)
	http.HandleFunc("/check", s.checkRun)
	http.HandleFunc("/late", s.lateRun)
	http.HandleFunc("/mixed", s.mixedFree)
	http.HandleFunc("/mixedlocked", s.mixedLocked)
	s.state.SetHost()
	go s.state.WarmUp()
	addReplies()
	addShared()
	s.handle("/wrapped", s.wrapped)
	http.HandleFunc("/authed", s.authed(s.authorized))
	s.trace("/traced", s.traced)
	s.lockSometimes("/sometimes", s.sometimes)
	routes := []struct {
		path         string
		locked, free http.HandlerFunc
	}{
		{"/listed", s.listed, s.free},
		{"/listed2", s.listed, nil},
	}
	for i := range routes {
		r := routes[i]
		s.handle(r.path, r.locked)
		if r.free != nil {
			http.HandleFunc(r.path+"/free", r.free)
		}
	}
	http.HandleFunc("/stream", s.stream)
	registerPlugin(&plugin{})
	http.HandleFunc("/routes", func(w http.ResponseWriter, r *http.Request) {
		replies[r.URL.Path](r).ServeHTTP(w, r)
	})
	http.ListenAndServe("localhost:0", nil)
}

// handle calls the handler with the lock held.
func (s *server) handle(path string, h http.HandlerFunc) {
	http.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		h(w, r)
	})
}

type authedHandler func(w http.ResponseWriter, r *http.Request, user string)

func (s *server) authed(h authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User") == "" {
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		h(w, r, r.Header.Get("User"))
	}
}

// trace releases the lock before it calls the handler.
func (s *server) trace(path string, h http.HandlerFunc) {
	http.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests++
		s.mu.Unlock()
		h(w, r)
	})
}

// lockSometimes does not hold the lock on every path.
func (s *server) lockSometimes(path string, h http.HandlerFunc) {
	http.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Lock") != "" {
			s.mu.Lock()
			defer s.mu.Unlock()
		}
		h(w, r)
	})
}

func (s *server) sometimes(w http.ResponseWriter, r *http.Request)            { s.sometime++ }
func (s *server) wrapped(w http.ResponseWriter, r *http.Request)              { s.under++ }
func (s *server) authorized(w http.ResponseWriter, r *http.Request, u string) { s.under++ }
func (s *server) listed(w http.ResponseWriter, r *http.Request)               { s.under++ }
func (s *server) free(w http.ResponseWriter, r *http.Request)                 { s.frees++ }
func (s *server) traced(w http.ResponseWriter, r *http.Request)               { s.traces++ }

// reply is a handler that the code makes for one request.
type reply struct{ text string }

func (p *reply) ServeHTTP(w http.ResponseWriter, r *http.Request) { p.text = r.URL.Path }

func newReply() http.Handler { return &reply{} }

var replies = map[string]func(r *http.Request) http.Handler{}

func addReplies() { replies["/reply"] = func(r *http.Request) http.Handler { return newReply() } }

// shared is a handler for all requests. The setup code makes it, but a function
// for one request can call the setup code again.
type shared struct{ hits int }

func (p *shared) ServeHTTP(w http.ResponseWriter, r *http.Request) { p.hits++ }

func addShared() { http.Handle("/shared", &shared{}) }

func addSharedAgain(r *http.Request) { addShared() }

// plugin is a handler that the code finds with a type assertion.
type plugin struct{ hits int }

type starter interface{ start() }

func (p *plugin) start()                                           {}
func (p *plugin) ServeHTTP(w http.ResponseWriter, r *http.Request) { p.hits++ }

func registerPlugin(s starter) {
	s.start()
	if h, ok := s.(http.Handler); ok {
		http.Handle("/plugin", h)
	}
}

// pageWriter is an io.Writer for one request. Its method ServeHTTP makes it no
// handler that requests share.
type pageWriter struct {
	w    io.Writer
	size int
}

func (p *pageWriter) Write(b []byte) (int, error)                      { return p.w.Write(b) }
func (p *pageWriter) ServeHTTP(w http.ResponseWriter, r *http.Request) { p.w = w; p.size++ }

func (s *server) stream(w http.ResponseWriter, r *http.Request) {
	var p pageWriter
	p.ServeHTTP(w, r)
	io.WriteString(&p, "page")
}

func (s *server) count(w http.ResponseWriter, r *http.Request)    { s.state.Count() }
func (s *server) see(w http.ResponseWriter, r *http.Request)      { s.state.See(r.URL.Path) }
func (s *server) unlessDebug(w http.ResponseWriter, r *http.Request) { if !s.debug { s.quiet++ } }
func (s *server) ifEmpty(w http.ResponseWriter, r *http.Request)     { if len(s.labels) == 0 { s.addIdle() } }
func (s *server) mixedFree(w http.ResponseWriter, r *http.Request)   { s.addMixed() }
func (s *server) mixedLocked(w http.ResponseWriter, r *http.Request) { s.mu.Lock(); s.addMixed(); s.mu.Unlock() }
func (s *server) addMixed()                                          { s.mixed++ } // one of two callers has the lock
func (s *server) addIdle()                                           { s.idle++ }
func (s *server) lazyInit(w http.ResponseWriter, r *http.Request) { s.state.Lazy() }
func (s *server) warm(w http.ResponseWriter, r *http.Request)     { s.state.UseWarm() }
func (s *server) wait(w http.ResponseWriter, r *http.Request)     { s.state.WaitForHost() }
func (s *server) prepare(w http.ResponseWriter, r *http.Request)  { s.state.Prepare() }
func (s *server) global(w http.ResponseWriter, r *http.Request)   { hits++ }
func (s *server) own(w http.ResponseWriter, r *http.Request)      { s.n++ }

func (s *server) underLock(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.locked.Under()
}

func (s *server) underSem(w http.ResponseWriter, r *http.Request) {
	s.sem.Lock()
	defer s.sem.Unlock()
	s.semaphore.Under()
}

func (s *server) underSlot(w http.ResponseWriter, r *http.Request) {
	s.slots <- struct{}{}
	defer func() { <-s.slots }()
	s.channel.Under()
}

// main can do the setup before it starts the server.
func (s *server) setUp(w http.ResponseWriter, r *http.Request) {
	if s.ready == nil {
		s.setup.SetUp()
	}
}

func (s *server) underFlag(w http.ResponseWriter, r *http.Request) {
	if !s.busy.CompareAndSwap(false, true) {
		return
	}
	defer s.busy.Store(false)
	s.flagged.Under()
}

// The function of the Once always sets the service, so the second assignment does
// not run.
func useService(w http.ResponseWriter, r *http.Request) {
	serviceOnce.Do(func() {
		if underTest {
			service = &account{uses: 1}
			return
		}
		service = &account{}
	})
	if service == nil {
		service = &account{}
	}
}

func useConfig(w http.ResponseWriter, r *http.Request) {
	configOnce.Do(func() {
		if underTest {
			return
		}
		config = &account{}
	})
	if config == nil {
		config = &account{}
	}
}

// Two requests can write their names to one element of allPages.
func page(w http.ResponseWriter, r *http.Request) { load(append(allPages, r.URL.Path)) }

// The slice has no spare capacity.
func same(w http.ResponseWriter, r *http.Request) { load(append(samePage, r.URL.Path)) }

func load(names []string) { println(len(names)) }

func useReset(w http.ResponseWriter, r *http.Request) {
	resetOnce.Do(func() {
		reset = &account{}
		if underTest {
			reset = nil
		}
	})
	if reset == nil {
		reset = &account{}
	}
}

func usePanic(w http.ResponseWriter, r *http.Request) {
	panicOnce.Do(func() {
		if underTest {
			panic("no account")
		}
		panicky = &account{}
	})
	if panicky == nil {
		panicky = &account{}
	}
}

func (s *server) underOnce(w http.ResponseWriter, r *http.Request) {
	s.once.Do(func() { s.lazy = "x" })
}

func (s *server) atomic(w http.ResponseWriter, r *http.Request) { s.total.Add(1) }

func (s *server) fresh(w http.ResponseWriter, r *http.Request) {
	t := &server{state: &state.State{}}
	t.n++
	t.state.Count()
}

// The slices can have spare capacity, and then append writes into it.
func (s *server) hash(w http.ResponseWriter, r *http.Request) {
	w.Write(append(s.salt, r.URL.Path...))
}

func (s *server) hashOfCopy(w http.ResponseWriter, r *http.Request) {
	a := s.accounts[r.URL.Path]
	a.uses++
	w.Write(a.sum(r.URL.Path))
}

func (a account) sum(text string) []byte { return append(a.hash, text...) }

func (s *server) clipped(w http.ResponseWriter, r *http.Request) {
	w.Write(append(s.salt[:len(s.salt):len(s.salt)], r.URL.Path...))
}

func (s *server) constant(w http.ResponseWriter, r *http.Request) {
	w.Write(append(s.tag, r.URL.Path...))
}

// The slice has one element, which fills its block of memory.
func (s *server) full(w http.ResponseWriter, r *http.Request) {
	_ = append(s.labels, r.URL.Path)
}

// The size of an element is not known here.
type list[T any] struct{ elems []T }

func (l *list[T]) add(v T) { l.elems = append(l.elems, v) }

// Requests do not set the flag for tests.
func (s *server) record(w http.ResponseWriter, r *http.Request) {
	if underTest {
		recorded = append(recorded, r.URL.Path)
	}
}

// Two requests can be for the same user.
func (s *server) visit(w http.ResponseWriter, r *http.Request) {
	if u, ok := s.users[r.URL.Path]; ok {
		u.visits++
	}
}

func (s *server) find(name string) *user {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.users[name]
}

func (u *user) finish() { u.done++ }
func (s *server) take(name string, u *user) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.users[name] != u {
		return false
	}
	delete(s.users, name)
	return true
}
func (s *server) visitTaken(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	u := s.users[r.URL.Path]
	s.mu.Unlock()
	if u != nil && s.take(r.URL.Path, u) {
		u.finish()
	}
}
func (u *user) miss() { u.missed++ }
func (s *server) visitNotTaken(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	u := s.users[r.URL.Path]
	s.mu.Unlock()
	if u != nil && !s.take(r.URL.Path, u) {
		u.miss()
	}
}
func (s *server) visitFound(w http.ResponseWriter, r *http.Request) { s.find(r.URL.Path).logins++ }

func (s *server) changeCopy(w http.ResponseWriter, r *http.Request) {
	u := *s.users[r.URL.Path]
	u.visits++
	a := s.accounts[r.URL.Path]
	a.hash = nil
	w.Write(append(a.hash, r.URL.Path...))
}

// flight is one search that many requests wait for. Only one request can close done.
type flight struct {
	done   chan struct{}
	result string
	err    error
}

func (s *server) search(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	f, ok := s.flights[r.URL.Path]
	if !ok {
		f = &flight{done: make(chan struct{})}
		s.flights[r.URL.Path] = f
	}
	s.mu.Unlock()
	if !ok {
		s.lead(f, r.URL.Path)
	}
	<-f.done
	io.WriteString(w, f.result)
}

func (s *server) lead(f *flight, path string) {
	defer f.finish()
	f.result, f.err = path, nil
}

func (f *flight) finish() { close(f.done) }

// round gets a new channel for each round. Two requests can change it.
type round struct {
	done  chan struct{}
	count int
}

func (s *server) nextRound(w http.ResponseWriter, r *http.Request) { s.round.next() }

func (o *round) next() {
	o.count++
	close(o.done)
	o.done = make(chan struct{})
}

// lap is a round that the code replaces.
type lap struct {
	done  chan struct{}
	count int
}

func (s *server) nextLap(w http.ResponseWriter, r *http.Request) { s.lap.next() }

func (o *lap) next() {
	o.count++
	close(o.done)
	*o = lap{done: make(chan struct{})}
}

// tryStart gives the run to only one request.
func (s *server) tryStart() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return false
	}
	s.running = true
	return true
}

func (s *server) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.running = false
}

func (s *server) isRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// tryLate releases the lock before it changes the flag, so two requests can get it.
func (s *server) tryLate() bool {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return false
	}
	s.mu.Unlock()
	s.running = true
	return true
}

func (s *server) lateRun(w http.ResponseWriter, r *http.Request) {
	if s.tryLate() {
		s.late++
	}
}

func (s *server) begin(w http.ResponseWriter) bool {
	if !s.tryStart() {
		w.WriteHeader(http.StatusConflict)
		return false
	}
	return true
}

func (s *server) startRun(w http.ResponseWriter, r *http.Request) {
	if !s.begin(w) {
		return
	}
	s.runs++
	go func() {
		defer s.stop()
		s.work()
	}()
}

func (s *server) work() { s.runs++ }

func (s *server) checkRun(w http.ResponseWriter, r *http.Request) {
	if s.isRunning() {
		return
	}
	s.inquired++
}

func (s *server) ignore(w http.ResponseWriter, r *http.Request) {
	//gotcha:ignore request-race the value is only a hint
	s.ignored++
}
`,
	})
	rep := clitest.JSONReport(t, "--enable=request-race,lazy-init-race", "./...")
	lazy := map[string]bool{"(*server).tryLate": true, "(*State).Lazy": true, "(*State).UseWarm": true, "useConfig": true, "useReset": true, "usePanic": true}
	likely := map[string]bool{"(*server).tryLate": true, "(*server).addIdle": true, "(*server).sometimes": true, "page": true, "useReset": true, "usePanic": true, "(*State).Lazy": true, "(*State).UseWarm": true, "useConfig": true, "(*server).hash": true, "(account).sum": true, "(*server).visit": true, "(*server).visitFound": true, "(*user).miss": true,
		// Code that gotcha does not follow registers these handlers.
		"(*server).free": true, "(*server).traced": true, "(*plugin).ServeHTTP": true}
	want := map[string]string{ // the function to the consequence
		"(*server).hash":        report.ConsequenceCorruption,
		"(account).sum":         report.ConsequenceCorruption,
		"(*server).visit":       report.ConsequenceWrong,
		"(*server).visitFound":  report.ConsequenceWrong,
		"(*user).miss":          report.ConsequenceWrong,
		"(*State).Count":        report.ConsequenceWrong,
		"(*State).See":          report.ConsequenceCrash,
		"(*State).Lazy":         report.ConsequenceWrong,
		"(*State).UseWarm":      report.ConsequenceWrong,
		"(*shared).ServeHTTP":   report.ConsequenceWrong,
		"useConfig":             report.ConsequenceWrong,
		"useReset":              report.ConsequenceWrong,
		"page":                  report.ConsequenceCorruption,
		"usePanic":              report.ConsequenceWrong,
		"(*server).global":      report.ConsequenceWrong,
		"(*server).unlessDebug": report.ConsequenceWrong,
		"(*server).addMixed":    report.ConsequenceWrong,
		"(*server).addIdle":     report.ConsequenceWrong,
		"(*server).own":         report.ConsequenceWrong,
		"(*server).traced":      report.ConsequenceWrong,
		"(*server).sometimes":   report.ConsequenceWrong,
		"(*server).free":        report.ConsequenceWrong,
		"(*plugin).ServeHTTP":   report.ConsequenceWrong,
		"(*round).next":         report.ConsequenceWrong,
		"(*lap).next":           report.ConsequenceWrong,
		"(*server).checkRun":    report.ConsequenceWrong,
		"(*server).lateRun":     report.ConsequenceWrong,
		"(*server).tryLate":     report.ConsequenceWrong,
	}
	for _, f := range rep.Findings {
		if want[f.Symbol] != f.Consequence || likely[f.Symbol] != (f.Confidence == report.ConfidenceLikely) || f.Exposure != report.ExposureRequest ||
			(f.Rule == report.RuleLazyInitRace) != lazy[f.Symbol] {
			t.Errorf("%s:%d: %s (%s, %s, %s)", f.File, f.Line, f.Message, f.Consequence, f.Confidence, f.Exposure)
		}
		delete(want, f.Symbol)
	}
	for symbol := range want {
		t.Errorf("no finding for %s", symbol)
	}
}

// TestGoroutineRace tests data that a goroutine changes while requests use it.
func TestGoroutineRace(t *testing.T) {
	clitest.Module(t, map[string]string{
		"cache/cache.go": `package cache

type Config struct{ Limit int }

type Cache struct {
	Config *Config
	Start  *Config
	Round  int
	Ready  chan *Config
	Answer *Config
}

func (c *Cache) Reload()        { c.Config = &Config{Limit: 1} }
func (c *Cache) Limit() int     { return c.Config.Limit }
func (c *Cache) First() int     { return c.Start.Limit }
func (c *Cache) Received() int  { <-c.Ready; return c.Answer.Limit }
`,
		"main.go": `package main

import (
	"fmt"
	"net/http"
	"sync"
	"time"

	"example.com/demo/cache"
)

type server struct {
	cache *cache.Cache
	hosts map[string]int

	mu   sync.Mutex
	name string
}

func main() {
	s := &server{cache: &cache.Cache{}, hosts: map[string]int{}}
	go s.refresh()
	go s.reply()
	http.HandleFunc("/limit", s.limit)
	http.HandleFunc("/session", s.session)
	http.ListenAndServe("localhost:0", nil)
}

func (s *server) refresh() {
	s.cache.Start = &cache.Config{} // one time only
	for {
		time.Sleep(time.Second)
		s.cache.Reload()
		s.hosts["a"]++
		s.cache.Round++ // only this goroutine uses it
		s.mu.Lock()
		s.name = "b"
		s.mu.Unlock()
	}
}

func (s *server) reply() {
	for {
		time.Sleep(time.Second)
		s.cache.Answer = &cache.Config{}
		s.cache.Ready <- nil
	}
}

func (s *server) limit(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintln(w, s.cache.Limit(), s.cache.First(), s.cache.Received(), s.hosts["a"])
	s.mu.Lock()
	defer s.mu.Unlock()
	fmt.Fprintln(w, s.name)
}

type session struct{ ticks int }

func (s *server) session(w http.ResponseWriter, r *http.Request) {
	x := &session{}
	go x.count()
	fmt.Fprintln(w, x.ticks)
}

func (x *session) count() { for { time.Sleep(time.Second); x.ticks++ } }
`,
	})
	rep := clitest.JSONReport(t, "--enable=request-race", "./...")
	want := map[string]string{"(*Cache).Reload": "cache.Cache.Config", "(*server).refresh": "main.server.hosts"}
	for _, f := range rep.Findings {
		if what := want[f.Symbol]; what == "" || !strings.Contains(f.Message, what) || !strings.Contains(f.Trigger, "refresh") {
			t.Errorf("%s:%d: %s (%s)", f.File, f.Line, f.Message, f.Trigger)
		}
		delete(want, f.Symbol)
	}
	for symbol := range want {
		t.Errorf("no finding for %s", symbol)
	}
}

// TestSingleGoroutine checks a goroutine that a request starts only if a flag shows
// that no other such goroutine runs. Its writes do not compete with themselves.
func TestSingleGoroutine(t *testing.T) {
	clitest.Module(t, map[string]string{
		"main.go": `package main

import (
	"fmt"
	"net/http"
	"sync"
)

type job struct {
	mu       sync.Mutex
	running  bool
	round    int
	progress int
}

func (j *job) start(w http.ResponseWriter, r *http.Request) {
	j.mu.Lock()
	if j.running {
		j.mu.Unlock()
		return
	}
	j.running = true
	j.mu.Unlock()
	go func() {
		defer func() {
			j.mu.Lock()
			j.running = false
			j.mu.Unlock()
		}()
		j.work()
		j.report()
	}()
}

func (j *job) work()   { j.round++ } // only the goroutine uses it
func (j *job) report() { j.progress = 1 }

func (j *job) status(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, j.progress) }

// stopped is like job, but a request can clear the flag during the run.
type stopped struct {
	mu      sync.Mutex
	running bool
	round   int
}

func (j *stopped) start(w http.ResponseWriter, r *http.Request) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.running {
		return
	}
	j.running = true
	go j.run()
}

func (j *stopped) run() { j.round++ }

func (j *stopped) stop(w http.ResponseWriter, r *http.Request) {
	j.mu.Lock()
	j.running = false
	j.mu.Unlock()
}

// split tests the flag and sets it in two critical sections.
type split struct {
	mu      sync.Mutex
	running bool
	round   int
}

func (j *split) start(w http.ResponseWriter, r *http.Request) {
	j.mu.Lock()
	running := j.running
	j.mu.Unlock()
	if running {
		return
	}
	j.mu.Lock()
	j.running = true
	j.mu.Unlock()
	go j.run()
}

func (j *split) run() { j.round++ }

// unlocked tests the flag without the lock.
type unlocked struct {
	mu      sync.Mutex
	running bool
	round   int
}

func (j *unlocked) start(w http.ResponseWriter, r *http.Request) {
	if j.running {
		return
	}
	j.mu.Lock()
	j.running = true
	j.mu.Unlock()
	go j.run()
}

func (j *unlocked) run() { j.round++ }

// helper releases the lock with a function of its own.
type helper struct {
	mu      sync.Mutex
	running bool
	round   int
}

func (j *helper) unlock() { j.mu.Unlock() }

func (j *helper) start(w http.ResponseWriter, r *http.Request) {
	j.mu.Lock()
	if j.running {
		j.unlock()
		return
	}
	j.unlock()
	j.mu.Lock()
	j.running = true
	j.unlock()
	go j.run()
}

func (j *helper) run() { j.round++ }

// shared gives the address of the flag to other code.
type shared struct {
	mu      sync.Mutex
	running bool
	round   int
}

func (j *shared) start(w http.ResponseWriter, r *http.Request) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.running {
		return
	}
	j.running = true
	go j.run()
}

func (j *shared) run() { j.round++ }

func reset(flag *bool) { *flag = false }

func (j *shared) stop(w http.ResponseWriter, r *http.Request) {
	j.mu.Lock()
	reset(&j.running)
	j.mu.Unlock()
}

func main() {
	j, s, p := &job{}, &stopped{}, &split{}
	u, h, a := &unlocked{}, &helper{}, &shared{}
	http.HandleFunc("/unlocked", u.start)
	http.HandleFunc("/helper", h.start)
	http.HandleFunc("/shared", a.start)
	http.HandleFunc("/reset", a.stop)
	http.HandleFunc("/job", j.start)
	http.HandleFunc("/status", j.status)
	http.HandleFunc("/start", s.start)
	http.HandleFunc("/stop", s.stop)
	http.HandleFunc("/split", p.start)
	http.ListenAndServe("localhost:0", nil)
}
`,
	})
	rep := clitest.JSONReport(t, "--enable=request-race", "./...")
	want := map[string]string{"(*job).report": "status runs the marked code while a goroutine of the handler", "(*stopped).run": "Two requests", "(*split).run": "Two requests",
		"(*unlocked).run": "Two requests", "(*helper).run": "Two requests", "(*shared).run": "Two requests"}
	for _, f := range rep.Findings {
		if what := want[f.Symbol]; what == "" || !strings.Contains(f.Trigger, what) {
			t.Errorf("%s:%d: %s (%s)", f.File, f.Line, f.Message, f.Trigger)
		}
		delete(want, f.Symbol)
	}
	for symbol := range want {
		t.Errorf("no finding for %s", symbol)
	}
}

// TestOneClient checks that the requests of a handler that serves a single
// connection are not evidence of a race: its client can send one at a time.
func TestOneClient(t *testing.T) {
	clitest.Module(t, map[string]string{
		"xnet/go.mod": "module golang.org/x/net\n\ngo 1.24\n",
		"xnet/http2/http2.go": `package http2

import (
	"net"
	"net/http"
)

type ServeConnOpts struct{ Handler http.Handler }

type Server struct{}

func (s *Server) ServeConn(c net.Conn, opts *ServeConnOpts) {}
`,
		"main.go": `package main

import (
	"net"
	"net/http"

	"golang.org/x/net/http2"
)

type conn struct{ n int }

func (c *conn) ServeHTTP(w http.ResponseWriter, r *http.Request) { c.n++ }

type server struct{ n int }

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.n++ }

func main() {
	l, _ := net.Listen("tcp", "localhost:0")
	go http.Serve(l, &server{})
	for {
		c, _ := l.Accept()
		(&http2.Server{}).ServeConn(c, &http2.ServeConnOpts{Handler: &conn{}})
	}
}
`,
		"go.mod": "module example.com/demo\n\ngo 1.24\n\nrequire golang.org/x/net v0.1.0\n\nreplace golang.org/x/net => ./xnet\n",
	})
	checkSymbols(t, "request-race", "(*server).ServeHTTP")
}

// TestBeego tests that requests do not share a Beego controller, because the
// server makes a new one for each request.
func TestBeego(t *testing.T) {
	const handler = `
type %[1]s struct {
	%[2]s
	n int
}

func (c *%[1]s) Proxy() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { c.n++ })
}
`
	clitest.Module(t, map[string]string{
		"beego/go.mod":     "module github.com/beego/beego\n\ngo 1.24\n",
		"beego/web/web.go": "package web\n\ntype Controller struct{ Name string }\n",
		"main.go": `package main

import (
	"net/http"

	"github.com/beego/beego/web"
)
` + fmt.Sprintf(handler, "apiController", "web.Controller") + fmt.Sprintf(handler, "server", "name string") + `
func main() {
	http.Handle("/api", new(apiController).Proxy())
	http.Handle("/", new(server).Proxy())
	http.ListenAndServe("localhost:0", nil)
}
`,
		"go.mod": "module example.com/demo\n\ngo 1.24\n\nrequire github.com/beego/beego v0.1.0\n\nreplace github.com/beego/beego => ./beego\n",
	})
	checkSymbols(t, "request-race", "(*server).Proxy")
}

// TestProtectedDataClaimAllWriters checks that protected-data includes every
// eligible writer in its claim, so an unreachable exported writer listed first
// does not prevent a reachable HTTP handler writer from proving the defect.
func TestProtectedDataClaimAllWriters(t *testing.T) {
	clitest.Module(t, map[string]string{
		"store/store.go": `package store

import "sync"

type Store struct {
	mu sync.RWMutex
	n  int
}

func (s *Store) UnusedSet(v int) { s.mu.Lock(); s.n = v; s.mu.Unlock() }
func (s *Store) Set(v int)       { s.mu.Lock(); s.n = v; s.mu.Unlock() }
func (s *Store) Get() int        { s.mu.RLock(); defer s.mu.RUnlock(); return s.n }
func (s *Store) Peek() int       { return s.n }
`,
		"main.go": `package main

import (
	"net/http"

	"example.com/demo/store"
)

type server struct{ s *store.Store }

func (sv *server) set(w http.ResponseWriter, r *http.Request)  { sv.s.Set(1) }
func (sv *server) peek(w http.ResponseWriter, r *http.Request) { _ = sv.s.Peek() }

func main() {
	sv := &server{s: &store.Store{}}
	http.HandleFunc("/set", sv.set)
	http.HandleFunc("/peek", sv.peek)
	http.ListenAndServe("localhost:0", nil)
}
`,
	})
	rep := clitest.JSONReport(t, "--enable=locks", "--disable=unlocked-access-outlier", "./...")
	if len(rep.Findings) != 1 || rep.Findings[0].Rule != report.RuleProtectedData || rep.Findings[0].Confidence != report.ConfidenceProven {
		t.Errorf("got %+v, want one proven protected-data finding", rep.Findings)
	}
}

// TestProtectedDataClaimAcrossReads checks that unlocked() collects eligible
// writers across all qualifying locked reads, so an internal goroutine read
// does not hide an externally reachable writer.
func TestProtectedDataClaimAcrossReads(t *testing.T) {
	clitest.Module(t, map[string]string{
		"store/store.go": `package store

import "sync"

type Store struct {
	mu sync.RWMutex
	n  int
}

func (s *Store) Start() { go s.loop() }
func (s *Store) loop() {
	s.tick()
	_ = s.size()
}
func (s *Store) tick()     { s.mu.Lock(); s.n++; s.mu.Unlock() }
func (s *Store) size() int { s.mu.RLock(); defer s.mu.RUnlock(); return s.n }

func (s *Store) Set(v int) { s.mu.Lock(); s.n = v; s.mu.Unlock() }
func (s *Store) Len() int  { s.mu.RLock(); defer s.mu.RUnlock(); return s.n }
func (s *Store) Peek() int { return s.n }
`,
		"main.go": `package main

import (
	"net/http"

	"example.com/demo/store"
)

type server struct{ s *store.Store }

func (sv *server) set(w http.ResponseWriter, r *http.Request)  { sv.s.Set(1) }
func (sv *server) peek(w http.ResponseWriter, r *http.Request) { _ = sv.s.Peek() }

func main() {
	sv := &server{s: &store.Store{}}
	http.HandleFunc("/set", sv.set)
	http.HandleFunc("/peek", sv.peek)
	http.ListenAndServe("localhost:0", nil)
}
`,
	})
	rep := clitest.JSONReport(t, "--enable=locks", "--disable=unlocked-access-outlier", "./...")
	if len(rep.Findings) != 1 || rep.Findings[0].Rule != report.RuleProtectedData || rep.Findings[0].Confidence != report.ConfidenceProven {
		t.Errorf("got %+v, want one proven protected-data finding", rep.Findings)
	}
}

// TestReachPrivate checks that the whole program removes an outlier finding in
// an exported method if every call of the method passes a new object.
func TestReachPrivate(t *testing.T) {
	t.Parallel()
	const call = "l.Configure(1)"
	const gets = "\n\nfunc (l *Log) Get4() int { l.mu.Lock(); defer l.mu.Unlock(); return l.n + 3 }\nfunc (l *Log) Get5() int { l.mu.Lock(); defer l.mu.Unlock(); return l.n + 4 }\nfunc (l *Log) Get6() int { l.mu.Lock(); defer l.mu.Unlock(); return l.n + 5 }"
	for _, tc := range []struct {
		name     string
		old, new string            // a change to main.go
		more     string            // code to add to main.go
		store    string            // code to add to store.go
		files    map[string]string // more files
		at       string            // the code of the finding in store.go, if not in Configure
		found    bool
	}{
		{name: "a new object"},
		{name: "through a private parameter", old: call, new: "configure(l)", more: "func configure(x *store.Log) { x.Configure(1) }"},
		{name: "a helper that gives it away later", old: call, new: "configure(l)", more: "func configure(x *store.Log) { x.Configure(1); go x.Inc() }"},
		{name: "a shared object", old: call, new: "shared.Configure(1)", found: true},
		{name: "one of two calls shares", old: call, new: call + "; shared.Configure(1)", found: true},
		{name: "no call", old: call, new: "", found: true},
		{name: "a helper without callers", more: "func configure(x *store.Log) { x.Configure(1) }"},
		{name: "a helper that other programs can call", store: "func Configure(x *Log) { x.n = 2 }" + gets, at: "x.n = 2", found: true},
		{name: "a method value", old: call, new: "f := l.Configure; f(1)", found: true},
		{name: "after a goroutine gets it", old: call, new: "go l.Inc(); " + call, found: true},
		{name: "a parameter that is shared", old: call, new: "configure(shared)", more: "func configure(x *store.Log) { x.Configure(1) }", found: true},
		{name: "a parameter that is shared again", old: call, new: "configure(l); configure(shared)", more: "func configure(x *store.Log) { x.Configure(1) }", found: true},
		{name: "a helper that gives it away first", old: call, new: "configure(l)", more: "func configure(x *store.Log) { go x.Inc(); x.Configure(1) }", found: true},
		{name: "a deferred call", old: call, new: "defer " + call, found: true},
		{name: "generic code", old: call, new: call + "; apply(shared)", more: "func apply[T interface{ Configure(int) }](t T) { t.Configure(1) }", found: true},
		{name: "a method expression of a promoted method", old: call, new: call + "; f := W.Configure; f(W{shared}, 1)", more: "type W struct{ *store.Log }", found: true},
		{name: "a shared object in a new wrapper", old: call, new: "o := &store.Outer{L: shared}; o.Set(1)", store: "type Outer struct{ L *Log }\n\nfunc (o *Outer) Set(n int) { o.L.n = n }\n\nfunc (l *Log) Get4() int { l.mu.Lock(); defer l.mu.Unlock(); return l.n + 3 }\nfunc (l *Log) Get5() int { l.mu.Lock(); defer l.mu.Unlock(); return l.n + 4 }\nfunc (l *Log) Get6() int { l.mu.Lock(); defer l.mu.Unlock(); return l.n + 5 }", at: "o.L.n = n", found: true},
		{name: "a closure reads the receiver", old: call, new: "l.Prepare(1)", store: "func (l *Log) Prepare(n int) { defer func() { _ = l }(); l.n = n + 1 }" + gets, at: "l.n = n + 1"},
		{name: "a call can replace the receiver", old: call, new: "l.Prepare(1)", store: "func (l *Log) Prepare(n int) { swap(&l); l.n = n + 1 }\n\nfunc swap(p **Log) {}" + gets, at: "l.n = n + 1", found: true},
		{name: "a call in a skipped file", files: map[string]string{"testing_hooks.go": "package main\n\nfunc hook() { shared.Configure(1) }\n"}, found: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			main := strings.Replace(`package main

import "example.com/demo/store"

var shared = &store.Log{}

func main() {
	l := &store.Log{}
	l.Configure(1)
	go shared.Inc()
	go l.Inc()
	_ = shared.Get() + l.Get()
}
`, tc.old, tc.new, 1) + "\n" + tc.more + "\n"
			files := map[string]string{
				"store/store.go": `package store

import "sync"

type Log struct {
	mu sync.Mutex
	n  int
}

func (l *Log) Configure(n int) { l.n = n }

func (l *Log) Inc()       { l.mu.Lock(); l.n++; l.mu.Unlock() }
func (l *Log) Get() int   { l.mu.Lock(); defer l.mu.Unlock(); return l.n }
func (l *Log) Get2() int  { l.mu.Lock(); defer l.mu.Unlock(); return l.n + 1 }
func (l *Log) Get3() int  { l.mu.Lock(); defer l.mu.Unlock(); return l.n + 2 }
` + "\n" + tc.store + "\n",
				"main.go": main,
			}
			maps.Copy(files, tc.files)
			dir := clitest.WriteModule(t, files)
			rep := clitest.JSONReportIn(t, dir, "--enable="+report.RuleUnlockedOutlier, "./...")
			at := cmp.Or(tc.at, "l.n = n")
			line := slices.IndexFunc(strings.Split(files["store/store.go"], "\n"), func(s string) bool { return strings.Contains(s, at) }) + 1
			found := slices.ContainsFunc(rep.Findings, func(f report.Finding) bool {
				return f.Rule == report.RuleUnlockedOutlier && strings.HasSuffix(f.File, "store.go") && f.Line == line
			})
			if found != tc.found {
				t.Errorf("found = %v, want %v:\n%+v", found, tc.found, rep.Findings)
			}
		})
	}
}

// TestObjectOfOneRequest tests an object that a function gives to one request only.
func TestObjectOfOneRequest(t *testing.T) {
	clitest.Module(t, map[string]string{
		"main.go": `package main

import (
	"net/http"
	"sync"
)

type job struct {
	claimed bool

	claims, marks, pops, turns, peeks, takes, tails, others, lines int
}

func (j *job) claimedHit() { j.claims++ }
func (j *job) markedHit()  { j.marks++ }
func (j *job) queuedHit()  { j.pops++ }
func (j *job) turnedHit()  { j.turns++ }
func (j *job) peekedHit()  { j.peeks++ }
func (j *job) takenHit()   { j.takes++ }
func (j *job) tailHit()    { j.tails++ }
func (j *job) otherHit()   { j.others++ }
func (j *job) lineHit()    { j.lines++ }

type server struct {
	mu     sync.Mutex
	job    *job
	queue  []*job
	round  []*job
	active map[string]*job
	byName map[string]*job
	tail   []*job
	lines  map[string][]*job
}

// peekTail does not change the queue.
func (s *server) peekTail() *job {
	s.mu.Lock()
	defer s.mu.Unlock()
	j := s.queue[0]
	s.tail = s.queue[1:]
	return j
}

// other deletes a different job.
func (s *server) other(name, old string) *job {
	s.mu.Lock()
	defer s.mu.Unlock()
	j := s.byName[name]
	delete(s.byName, old)
	return j
}

func (s *server) line(name string) *job {
	s.mu.Lock()
	defer s.mu.Unlock()
	line := s.lines[name]
	if len(line) == 0 {
		return nil
	}
	j := line[0]
	s.lines[name] = line[1:]
	return j
}

func (s *server) claim() *job {
	s.mu.Lock()
	defer s.mu.Unlock()
	j := s.job
	if j == nil || j.claimed {
		return nil
	}
	j.claimed = true
	return j
}

// mark does not test the flag.
func (s *server) mark() *job {
	s.mu.Lock()
	defer s.mu.Unlock()
	j := s.job
	j.claimed = true
	return j
}

func (s *server) next(id string) *job {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queue) == 0 {
		return nil
	}
	j := s.queue[0]
	s.queue = s.queue[1:]
	s.active[id] = j
	return j
}

// turn puts the job back at the end.
func (s *server) turn() *job {
	s.mu.Lock()
	defer s.mu.Unlock()
	j := s.round[0]
	s.round = append(s.round[1:], j)
	return j
}

func (s *server) peek() *job {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.queue[0]
}

func (s *server) take(name string) *job {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.byName[name]
	if !ok {
		return nil
	}
	delete(s.byName, name)
	return j
}

func (s *server) all(w http.ResponseWriter, r *http.Request) {
	s.claim().claimedHit()
	s.mark().markedHit()
	s.next(r.URL.Path).queuedHit()
	s.turn().turnedHit()
	s.peek().peekedHit()
	s.take(r.URL.Path).takenHit()
	s.peekTail().tailHit()
	s.other(r.URL.Path, r.Host).otherHit()
	s.line(r.URL.Path).lineHit()
}

func main() {
	s := &server{job: &job{}, active: map[string]*job{}, byName: map[string]*job{}}
	http.HandleFunc("/", s.all)
	http.ListenAndServe("localhost:0", nil)
}
`,
	})
	checkSymbols(t, "request-race", "(*job).markedHit", "(*job).otherHit", "(*job).peekedHit", "(*job).tailHit", "(*job).turnedHit")
}

// TestLazyInitOfFilledField tests a check for nil of a field that always has a value.
func TestLazyInitOfFilledField(t *testing.T) {
	clitest.Module(t, map[string]string{
		"store/store.go": `package store

type Store struct{ Env, Cache, Late, Never *int }

func New(late *int) *Store {
	var never *int
	return &Store{Env: new(int), Cache: newCache(), Late: late, Never: func() *int { return never }()}
}

func newCache() *int { return new(int) }

func (s *Store) UseEnv()   { if s.Env == nil { s.Env = new(int) } }
func (s *Store) UseCache() { if s.Cache == nil { s.Cache = new(int) } }
func (s *Store) UseNever() { if s.Never == nil { s.Never = new(int) } }
func (s *Store) UseLate()  { if s.Late == nil { s.Late = new(int) } }

// Open is also a type that package main makes.
type Open struct{ Env *int }

func NewOpen() *Open { return &Open{Env: new(int)} }

func (o *Open) UseEnv() { if o.Env == nil { o.Env = new(int) } }

// Reset is a type with a function that removes the value.
type Reset struct{ Env *int }

func NewReset() *Reset { return &Reset{Env: new(int)} }

func (r *Reset) UseEnv() { if r.Env == nil { r.Env = new(int) } }

// Part is a type that is a part of another object.
type Part struct{ Env *int }

func NewPart() *Part { return &Part{Env: new(int)} }

func (p *Part) UseEnv() { if p.Env == nil { p.Env = new(int) } }

type Whole struct{ Part Part }

func NewWhole() *Whole { return &Whole{} }

// Outside is a type of which only other packages make objects.
type Outside struct{ Env, Other *int }

func (o *Outside) UseEnv()   { if o.Env == nil { o.Env = new(int) } }
func (o *Outside) UseOther() { if o.Other == nil { o.Other = new(int) } }

// Loaded has a value from the start, but the lazy write can store nil.
type Loaded struct{ Env *int }

type Source interface{ Env() *int }

func load() (*int, error) { return nil, nil }

func NewLoaded(source Source) (*Loaded, error) {
	var env *int
	var err error
	if source == nil {
		env, err = load()
		if err != nil {
			return nil, err
		}
	} else {
		env = source.Env()
	}
	return &Loaded{Env: env}, nil
}

func (l *Loaded) UseEnv() { if l.Env == nil { l.Env, _ = load() } }
`,
		"main.go": `package main

import (
	"net/http"

	"example.com/demo/store"
)

func main() {
	loaded, _ := store.NewLoaded(nil)
	s := &server{store.New(nil), &store.Open{}, store.NewReset(), store.NewPart(), store.NewWhole(), &store.Outside{Env: new(int)}, loaded}
	s.r.Env = nil
	http.HandleFunc("/", s.handle)
	http.ListenAndServe("localhost:0", nil)
}

type server struct {
	s *store.Store
	o *store.Open
	r *store.Reset
	p *store.Part
	w *store.Whole
	e *store.Outside
	l *store.Loaded
}

func (s *server) handle(http.ResponseWriter, *http.Request) {
	s.s.UseEnv()
	s.s.UseCache()
	s.s.UseLate()
	s.s.UseNever()
	s.o.UseEnv()
	s.r.UseEnv()
	s.p.UseEnv()
	s.w.Part.UseEnv()
	s.e.UseEnv()
	s.e.UseOther()
	s.l.UseEnv()
}
`,
	})
	checkSymbols(t, "lazy-init-race", "(*Store).UseLate", "(*Store).UseNever", "(*Open).UseEnv", "(*Reset).UseEnv", "(*Part).UseEnv", "(*Outside).UseOther")
}

// TestLazyInitAfterSetup tests a check for nil of a field that the setup code sets.
func TestLazyInitAfterSetup(t *testing.T) {
	clitest.Module(t, map[string]string{
		"main.go": `package main

import (
	"net/http"
	"os"
)

type server struct{ log, maybe, removed, never, found *int }

func newServer() *server { return &server{} }

func find() *int {
	if len(os.Args) > 3 {
		return nil
	}
	return new(int)
}

func main() {
	if len(os.Args) > 5 {
		return
	}
	if len(os.Args) > 4 {
		os.Exit(2)
	}
	s := newServer()
	s.log = new(int)
	if len(os.Args) > 1 {
		s.maybe = new(int)
	}
	s.removed = nil
	s.found = find()
	http.HandleFunc("/", s.handle)
	http.ListenAndServe("localhost:0", nil)
}

func (s *server) handle(http.ResponseWriter, *http.Request) {
	s.useLog()
	s.useMaybe()
	s.useRemoved()
	s.useNever()
	s.useFound()
}

func (s *server) useFound()   { if s.found == nil { s.found = new(int) } }
func (s *server) useLog()     { if s.log == nil { s.log = new(int) } }
func (s *server) useMaybe()   { if s.maybe == nil { s.maybe = new(int) } }
func (s *server) useRemoved() { if s.removed == nil { s.removed = new(int) } }
func (s *server) useNever()   { if s.never == nil { s.never = new(int) } }
`,
	})
	checkSymbols(t, "lazy-init-race", "(*server).useFound", "(*server).useMaybe", "(*server).useRemoved", "(*server).useNever")
}

// TestLazyInitWithoutReset tests fields that the setup code sets, while requests also write to them. Only a write that possibly removes the
// value permits a later lazy write.
func TestLazyInitWithoutReset(t *testing.T) {
	clitest.Module(t, map[string]string{
		"main.go": `package main

import (
	"errors"
	"net/http"
	"os"
)

type server struct {
	names, loaded map[string]int
	client, old   *int
	mode, state   string
}

func read() error {
	if len(os.Args) > 3 {
		return errors.New("no file")
	}
	return nil
}

func load() *server {
	s := &server{}
	s.fill()
	return s
}

func (s *server) fill() {
	if s.loaded == nil {
		s.loaded = make(map[string]int)
	}
}

func newServer() (*server, error) {
	s := load()
	if err := read(); err != nil {
		return nil, err
	}
	return s, nil
}

type store struct{ ticket, late *int }

func newStore() (*store, error) {
	s := &store{}
	if err := read(); err != nil {
		return nil, err
	}
	s.ticket = new(int)
	if len(os.Args) > 4 {
		return s, nil
	}
	s.late = new(int)
	return s, nil
}

func main() {
	s, err := newServer()
	if err != nil {
		os.Exit(2)
	}
	s.names, s.client, s.old = make(map[string]int), new(int), new(int)
	s.mode, s.state = "a", "a"
	http.HandleFunc("/", s.handle)
	t, err := newStore()
	if err != nil {
		os.Exit(2)
	}
	http.HandleFunc("/store", t.handle)
	http.ListenAndServe("localhost:0", nil)
}

func (s *server) handle(http.ResponseWriter, *http.Request) {
	s.useNames()
	s.useClient()
	s.useOld()
	s.useLoaded()
	s.useMode()
	s.useState()
	s.names["a"] = 1
	s.loaded["a"] = 1
	s.client = new(int)
	s.old = nil
	s.mode = "b"
	s.state = ""
}

func (s *server) useNames()  { if s.names == nil { s.names = make(map[string]int) } }
func (s *server) useClient() { if s.client == nil { s.client = new(int) } }
func (s *server) useOld()    { if s.old == nil { s.old = new(int) } }
func (s *server) useLoaded() { if s.loaded == nil { s.loaded = make(map[string]int) } }
func (s *server) useMode()   { if s.mode == "" { s.mode = "a" } }
func (s *server) useState()  { if s.state == "" { s.state = "a" } }

func (s *store) handle(http.ResponseWriter, *http.Request) {
	s.useTicket()
	s.useLate()
}

func (s *store) useTicket() { if s.ticket == nil { s.ticket = new(int) } }
func (s *store) useLate()   { if s.late == nil { s.late = new(int) } }
`,
	})
	checkSymbols(t, "lazy-init-race", "(*server).useOld", "(*server).useState", "(*store).useLate")
}

// TestLazyInitBeforeRegistration tests a field that the code sets before it registers the handler.
func TestLazyInitBeforeRegistration(t *testing.T) {
	clitest.Module(t, map[string]string{
		"main.go": `package main

import "net/http"

type part interface{ setup(*http.ServeMux) }

type first struct{ client *int }

func (f *first) setup(mux *http.ServeMux) {
	if f.client == nil {
		f.client = new(int)
	}
	mux.HandleFunc("/first", f.handle)
}

func (f *first) handle(http.ResponseWriter, *http.Request) {
	if f.client == nil {
		f.client = new(int)
	}
}

type second struct{ client *int }

func (s *second) setup(mux *http.ServeMux) { mux.HandleFunc("/second", s.handle) }

func (s *second) handle(http.ResponseWriter, *http.Request) {
	if s.client == nil {
		s.client = new(int)
	}
}

func main() {
	mux := http.NewServeMux()
	for _, p := range []part{&first{}, &second{}} {
		p.setup(mux)
	}
	http.ListenAndServe("localhost:0", mux)
}
`,
	})
	checkSymbols(t, "lazy-init-race", "(*second).handle")
}

// TestLazyInitInMiddleware tests a field that only a handler sets. The setup code makes the handler, a function literal, and runs only the
// literal of the second object.
func TestLazyInitInMiddleware(t *testing.T) {
	clitest.Module(t, map[string]string{
		"main.go": `package main

import "net/http"

type names struct{ cache *int }

func (n *names) find() {
	if n.cache == nil {
		n.cache = new(int)
	}
}

type ready struct{ cache *int }

func (r *ready) find() {
	if r.cache == nil {
		r.cache = new(int)
	}
}

func wrap(n *names) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n.find()
			next.ServeHTTP(w, r)
		})
	}
}

func main() {
	http.Handle("/names", wrap(&names{})(http.NotFoundHandler()))
	r := &ready{}
	h := func(http.ResponseWriter, *http.Request) { r.find() }
	h(nil, nil)
	http.HandleFunc("/ready", h)
	http.ListenAndServe("localhost:0", nil)
}
`,
	})
	checkSymbols(t, "lazy-init-race", "(*names).find")
}

// checkSymbols runs one rule and compares the functions of the findings with want.
func checkSymbols(t *testing.T, rule string, want ...string) {
	t.Helper()
	rep := clitest.JSONReport(t, "--enable="+rule, "./...")
	var got []string
	for _, f := range rep.Findings {
		got = append(got, f.Symbol)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s: got findings for %v, want %v", rule, got, want)
	}
}

// TestTransportRepeats tests a function that makes a transport, in a different package than
// main. gotcha reports it only if the program shows that it runs the function many times.
func TestTransportRepeats(t *testing.T) {
	t.Parallel()
	const call = "client.Run()"
	for _, tc := range []struct {
		name  string
		main  string // the body of run
		more  string // code to add to main.go
		found bool
		short bool
	}{
		{name: "one call", main: call, short: true},
		{name: "one call in a goroutine", main: "go " + call},
		{name: "no call", main: ""},
		{name: "two calls", main: call + "; " + call},
		{name: "a loop", main: "for { " + call + " }", found: true, short: true},
		{name: "a function value", main: "keep(client.Run)", more: "func keep(f func()) { f(); f() }"},
		{name: "one call and a function value", main: call + "; keep(client.Run)", more: "func keep(f func()) { f() }"},
		{name: "a caller with two calls", main: "again(); again()", more: "func again() { " + call + " }"},
		{name: "a function literal", main: "f := func() { " + call + " }; keep(f)", more: "func keep(f func()) { f(); f() }"},
		{name: "a loop with two iterations", main: `for _, path := range []string{"/a", "/b"} { println(path); ` + call + " }", short: true},
		{name: "a loop with two iterations in the package", main: "client.Twice()"},
		{name: "a loop around a function with two iterations", main: "for { client.Twice() }", found: true},
		{name: "a loop around a loop with two iterations", main: "for { twice() }", more: "func twice() { for range 2 { " + call + " } }", found: true},
		{name: "a handler and a helper", main: `http.HandleFunc("/", handle)`, more: "func handle(w http.ResponseWriter, r *http.Request) { help() }\n\nfunc help() { go " + call + " }", found: true},
		{name: "a caller in a loop", main: "for { again() }", more: "func again() { " + call + " }", found: true},
		{name: "a goroutine in a loop", main: "for { go " + call + " }", found: true},
		{name: "a request handler", main: `http.HandleFunc("/", handle)`, more: "func handle(w http.ResponseWriter, r *http.Request) { " + call + " }", found: true, short: true},
		{name: "an interface", main: "var r runner = job{}; r.do(); r.do()", more: "type runner interface{ do() }\n\ntype job struct{}\n\nfunc (job) do() { " + call + " }"},
		{name: "a method with the name main", main: "var w worker; for { w.main() }", more: "type worker struct{}\n\nfunc (worker) main() { " + call + " }", found: true},
		{name: "a function main of another package", main: "for { other.Main() }", found: true},
		{name: "an init function", main: "", more: "func init() { " + call + " }"},
		{name: "a method with the name init", main: "var w worker; for { w.init() }", more: "type worker struct{}\n\nfunc (worker) init() { " + call + " }", found: true},
		{name: "a package variable with the function", main: call + "; for { hook() }", more: "var hook = client.Run"},
		{name: "a table of functions", main: call + `; for { table["run"]() }`, more: `var table = map[string]func(){"run": client.Run}`},
		{name: "a package variable of an interface", main: "job{}.do(); for { r.do() }", more: "type job struct{}\n\nfunc (job) do() { " + call + " }\n\nvar r interface{ do() } = job{}"},
		{name: "a call for a package variable", main: "client.Get()", more: "var _ = client.Get()"},
		{name: "a recursive caller", main: "", more: "func again() { " + call + "; again() }"},
	} {
		if testing.Short() && !tc.short {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			get := ""
			if strings.Contains(tc.main, "client.Get") {
				get = "func Get() int {\n\tclient := &http.Client{Transport: &http.Transport{}}\n\tclient.Get(\"http://localhost\")\n\treturn 1\n}\n"
			}
			other := "package other\n\ntype Options struct{}\n"
			if strings.Contains(tc.main, "other.Main") {
				other = "package other\n\nimport \"example.com/demo/client\"\n\ntype Options struct{}\n\nfunc Main() { main() }\n\nfunc main() { client.Run() }\n"
			}
			dir := clitest.WriteModule(t, map[string]string{
				"client/client.go": `package client

import "net/http"

type Options struct{}

func Run() { fetch() }

` + get + `

func Twice() {
	for range 2 {
		fetch()
	}
}

func fetch() {
	client := &http.Client{Transport: &http.Transport{}}
	client.Get("http://localhost")
}
`,
				"other/other.go": other,
				"main.go": `package main

import (
	"net/http"

	"example.com/demo/client"
	"example.com/demo/other"
)

var (
	_ client.Options
	_ other.Options
	_ http.Handler
)

func main() { run() }

func run() { ` + tc.main + ` }

` + tc.more + "\n",
			})
			rep := clitest.JSONReportIn(t, dir, "--enable="+report.RuleTransportPerCall, "./...")
			found := slices.ContainsFunc(rep.Findings, func(f report.Finding) bool { return get == "" || strings.HasSuffix(f.Symbol, "Get") })
			if found != tc.found {
				t.Errorf("found = %v, want %v:\n%+v", found, tc.found, rep.Findings)
			}
		})
	}
}

// TestProofOrder checks that code which possibly puts the two accesses in an order gives no proof. A channel can be the
// lock of both accesses, for example.
func TestProofOrder(t *testing.T) {
	t.Parallel()
	const store = `package store

import "sync"

type Store struct {
	mu   sync.RWMutex
	once sync.Once
	wg   sync.WaitGroup
	c    chan struct{}
	n, m int
}

func (s *Store) Get() int    { s.mu.RLock(); defer s.mu.RUnlock(); return s.n }
func (s *Store) Double() int { s.mu.RLock(); defer s.mu.RUnlock(); return 2 * s.n }
func (s *Store) Triple() int { s.mu.RLock(); defer s.mu.RUnlock(); return 3 * s.n }
func (s *Store) set()        { s.mu.Lock(); s.n = 1; s.mu.Unlock() }
`
	const main = `package main

import (
	"net/http"

	"example.com/demo/store"
)

type server struct{ s *store.Store }

func (sv *server) set(w http.ResponseWriter, r *http.Request)  { sv.s.Set() }
func (sv *server) peek(w http.ResponseWriter, r *http.Request) { _ = sv.s.Peek() }

func main() {
	sv := &server{s: store.New()}
	http.HandleFunc("/set", sv.set)
	http.HandleFunc("/peek", sv.peek)
	http.ListenAndServe("localhost:0", nil)
}
`
	const full, empty = "\nfunc New() *Store { s := &Store{c: make(chan struct{}, 1)}; s.c <- struct{}{}; return s }\n",
		"\nfunc New() *Store { return &Store{c: make(chan struct{}, 1)} }\n"
	for _, tc := range []struct {
		name, code string
		proven     bool
		outlier    bool // only the outlier rule makes a claim
		short      bool
	}{
		{name: "no order", code: empty + "func (s *Store) Set() { s.set() }\nfunc (s *Store) Peek() int { return s.n }", proven: true, short: true},
		{name: "only the function itself writes", code: "\nfunc New() *Store { return &Store{} }\nfunc (s *Store) Set() {}\nfunc (s *Store) Peek() int { s.mu.Lock(); s.n++; s.m++; s.mu.Unlock(); return s.n }", proven: true, outlier: true},
		{name: "a semaphore", code: empty + "func (s *Store) Set() { s.c <- struct{}{}; s.set(); <-s.c }\nfunc (s *Store) Peek() int { s.c <- struct{}{}; defer func() { <-s.c }(); return s.n }", short: true},
		{name: "a semaphore in a loop", code: empty + "func (s *Store) Set() { s.c <- struct{}{}; s.set(); <-s.c }\nfunc (s *Store) Peek() (n int) { for range 3 { s.c <- struct{}{}; n += s.n; <-s.c }; return n }"},
		{name: "a semaphore of the caller", code: empty + "func (s *Store) Set() { s.c <- struct{}{}; s.set(); <-s.c }\nfunc (s *Store) Peek() int { s.c <- struct{}{}; defer func() { <-s.c }(); return s.peek() }\nfunc (s *Store) peek() int { return s.n }"},
		{name: "a semaphore of both callers", code: empty + "func (s *Store) Set() { s.c <- struct{}{}; s.change(); <-s.c }\nfunc (s *Store) change() { s.set() }\nfunc (s *Store) Peek() int { s.c <- struct{}{}; defer func() { <-s.c }(); return s.peek() }\nfunc (s *Store) peek() int { return s.n }", short: true},
		{name: "a token", code: full + "func (s *Store) Set() { <-s.c; s.set(); s.c <- struct{}{} }\nfunc (s *Store) Peek() int { <-s.c; n := s.n; s.c <- struct{}{}; return n }"},
		{name: "a semaphore if it is free", code: empty + "func (s *Store) Set() { s.c <- struct{}{}; s.set(); <-s.c }\nfunc (s *Store) Peek() int { select { case s.c <- struct{}{}: default: return 0 }; defer func() { <-s.c }(); return s.n }"},
		{name: "a wait for the readers", code: empty + "func (s *Store) Set() { s.wg.Wait(); s.mu.Lock(); s.n = 1; s.mu.Unlock() }\nfunc (s *Store) Peek() int { s.wg.Add(1); defer s.wg.Done(); return s.n }"},
	} {
		if testing.Short() && !tc.short {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{"store/store.go": store + tc.code + "\n", "main.go": main})
			for _, rules := range []string{"--enable=locks,races", "--enable=protected-data"} {
				if tc.outlier && rules == "--enable=protected-data" {
					continue
				}
				proven := false
				for _, f := range clitest.JSONReportIn(t, dir, rules, "--confidence=unsupported", "./...").Findings {
					proven = proven || f.Confidence == report.ConfidenceProven
				}
				if proven != tc.proven {
					t.Errorf("%s: proven is %v, want %v", rules, proven, tc.proven)
				}
			}
		})
	}
}

// TestProofObject checks that a proof needs one object. Two runs with different values of one type can have two objects.
func TestProofObject(t *testing.T) {
	t.Parallel()
	const store = `package store

import "sync"

type Store struct {
	mu sync.RWMutex
	n  int
}

func New() *Store { return &Store{} }

func (s *Store) Get() int    { s.mu.RLock(); defer s.mu.RUnlock(); return s.n }
func (s *Store) Double() int { s.mu.RLock(); defer s.mu.RUnlock(); return 2 * s.n }
func (s *Store) Set()        { s.mu.Lock(); s.n = 1; s.mu.Unlock() }
func (s *Store) Peek() int   { return s.n }
`
	const main = `package main

import (
	"net/http"
	"time"

	"example.com/demo/store"
)

type server struct{ s *store.Store }

func newServer() *server { return &server{s: store.New()} }

func (sv *server) set(w http.ResponseWriter, r *http.Request)  { sv.s.Set() }
func (sv *server) peek(w http.ResponseWriter, r *http.Request) { _ = sv.s.Peek() }
func (sv *server) both(w http.ResponseWriter, r *http.Request) { sv.s.Set(); _ = sv.s.Peek() }
func (sv *server) loop()                                       { for { time.Sleep(time.Second); sv.s.Set() } }

func main() {
	%s
	http.ListenAndServe("localhost:0", nil)
}
`
	const wrap = `package wrap

import "net/http"

type Route struct{ name string }

func (r *Route) Name(name string) { r.name = name }

func Handle(path string, h http.HandlerFunc) *Route { http.HandleFunc(path, h); return &Route{} }

func Handler(h http.Handler) (http.Handler, error) { return h, nil }
`
	// A part is in a program only if its main function uses it.
	parts := map[string]string{
		".routes(": `
func (sv *server) routes(mux *http.ServeMux) {
	mux.HandleFunc("/set", sv.set)
	mux.HandleFunc("/peek", sv.peek)
}
`,
		".one(": `
func (sv *server) one(write bool) {
	if write {
		http.HandleFunc("/set", sv.set)
	} else {
		http.HandleFunc("/peek", sv.peek)
	}
}
`,
		".some(": `
func (sv *server) some(write bool) {
	if write {
		http.HandleFunc("/set", sv.set)
	}
	http.HandleFunc("/peek", sv.peek)
}
`,
		".and(": `
func (sv *server) and(a, b bool) {
	if a && b {
		http.HandleFunc("/set", sv.set)
	} else {
		http.HandleFunc("/peek", sv.peek)
	}
}
`,
		".mode(": `
func (sv *server) mode(m int) {
	switch m {
	case 1, 2:
		http.HandleFunc("/set", sv.set)
	default:
		http.HandleFunc("/peek", sv.peek)
	}
}
`,
		".twice(": `
func (sv *server) twice(write bool) {
	if write {
		http.HandleFunc("/set", sv.set)
	}
	if !write {
		http.HandleFunc("/peek", sv.peek)
	}
}
`,
		".literal(": `
func (sv *server) literal(write bool) {
	if write {
		http.HandleFunc("/set", sv.set)
	} else {
		func() { http.HandleFunc("/peek", sv.peek) }()
	}
}
`,
		"when(": `
func when(ok bool, f func()) {
	if ok {
		f()
	}
}
`,
		"another(": `
func another(v any) any { return reflect.New(reflect.TypeOf(v).Elem()).Interface() }
`,
		"global.": "\nvar global = newServer()\n",
	}
	// gotcha does not follow a handler through a list or a variable with two values, and does not know that one call of a function is enough for a condition.
	const inList = "Code that gotcha does not follow uses the function from main.go:20."
	const twoServers = "The two runs start with the same object, although the program can make more than one object of this type."
	for _, tc := range []struct {
		name, code string
		open       string // the assumption, or "" for a proof
		short      bool
	}{
		{name: "one value", code: `sv := newServer(); http.HandleFunc("/set", sv.set); http.HandleFunc("/peek", sv.peek)`, short: true},
		{name: "two servers", code: `a, b := newServer(), newServer(); http.HandleFunc("/set", a.set); http.HandleFunc("/peek", b.peek)`, open: twoServers, short: true},
		{name: "two complete servers", code: `for range 2 { mux := http.NewServeMux(); newServer().routes(mux); go http.ListenAndServe("localhost:0", mux) }`},
		{name: "one handler of two servers", code: `for range 2 { http.HandleFunc("/both", newServer().both) }`},
		{name: "one server in two functions", code: `sv := newServer(); go sv.loop(); mux := http.NewServeMux(); sv.routes(mux)`},
		{name: "one branch for each server", code: `for _, write := range []bool{true, false} { newServer().one(write) }`, open: twoServers + " The argument write can be false at this time. The argument write can be true at this time.", short: true},
		{name: "two conditions", code: `for _, a := range []bool{true, false} { newServer().and(a, true) }`, open: twoServers + " The argument a can be false at this time. The argument a can be true at this time."},
		{name: "a case with two values", code: `for _, m := range []int{1, 3} { newServer().mode(m) }`, open: twoServers + " The condition at main.go:26 can be false at this time. The condition at main.go:26 can be true at this time."},
		{name: "opposite conditions", code: `for _, write := range []bool{true, false} { newServer().twice(write) }`, open: twoServers + " The argument write can be false at this time. The argument write can be true at this time."},
		{name: "a function literal in a branch", code: `for _, write := range []bool{true, false} { newServer().literal(write) }`, open: twoServers + " The argument write can be true at this time."},
		{name: "a literal before a branch", code: `for i := range 2 { sv := newServer(); f := func() { http.HandleFunc("/set", sv.set) }; if i == 0 { f() } else { http.HandleFunc("/peek", sv.peek) } }`, open: twoServers},
		{name: "two literals before a branch", code: `for i := range 2 { sv := newServer(); f := func() { http.HandleFunc("/set", sv.set) }; g := func() { http.HandleFunc("/peek", sv.peek) }; if i == 0 { f() } else { g() } }`, open: twoServers},
		{name: "a literal with two calls", code: `for i := range 3 { sv := newServer(); f := func() { http.HandleFunc("/set", sv.set) }; if i == 0 { f() } else if i == 1 { defer f() } else { http.HandleFunc("/peek", sv.peek) } }`, open: twoServers},
		{name: "a literal for a helper", code: `for i := range 2 { sv := newServer(); when(i == 0, func() { http.HandleFunc("/set", sv.set) }); when(i == 1, func() { http.HandleFunc("/peek", sv.peek) }) }`, open: twoServers},
		{name: "a literal for a helper in a literal", code: `for i := range 2 { sv := newServer(); if i == 0 { func() { when(true, func() { http.HandleFunc("/set", sv.set) }) }() } else { http.HandleFunc("/peek", sv.peek) } }`, open: twoServers},
		{name: "a literal for a helper in a literal before a branch", code: `for i := range 2 { sv := newServer(); f := func() { when(true, func() { http.HandleFunc("/set", sv.set) }) }; if i == 0 { f() } else { http.HandleFunc("/peek", sv.peek) } }`, open: twoServers},
		{name: "a literal for a helper in a goroutine", code: `for i := range 2 { sv := newServer(); if i == 0 { go func() { func() { when(true, func() { http.HandleFunc("/set", sv.set) }) }() }() } else { http.HandleFunc("/peek", sv.peek) } }`, open: twoServers},
		{name: "a literal for a helper with both handlers in a literal", code: `sv := newServer(); func() { when(true, func() { http.HandleFunc("/set", sv.set); http.HandleFunc("/peek", sv.peek) }) }()`},
		{name: "one literal with both handlers", code: `sv := newServer(); when(len(os.Args) > 1, func() { http.HandleFunc("/set", sv.set); http.HandleFunc("/peek", sv.peek) })`},
		{name: "a literal that runs", code: `sv := newServer(); func() { http.HandleFunc("/set", sv.set) }(); http.HandleFunc("/peek", sv.peek)`},
		{name: "a converted handler before a branch", code: `for i := range 2 { sv := newServer(); h := http.HandlerFunc(sv.set); if i == 0 { http.Handle("/set", h) } else { http.HandleFunc("/peek", sv.peek) } }`, open: twoServers},
		{name: "a variable with two handlers", code: `for i := range 2 { sv := newServer(); h := sv.set; if i == 0 { h = sv.peek }; http.HandleFunc("/x", h) }`, open: twoServers + " " + inList},
		{name: "one handler of a list", code: `for i := range 2 { sv := newServer(); list := []http.HandlerFunc{sv.set, sv.peek}; http.HandleFunc("/x", list[i]) }`, open: twoServers + " " + inList},
		{name: "a list of one server", code: `sv := newServer(); for _, h := range []http.HandlerFunc{sv.set, sv.peek} { http.Handle("/x", h) }`, open: inList},
		{name: "converted handlers of each server", code: `for range 2 { sv := newServer(); http.Handle("/set", http.HandlerFunc(sv.set)); http.Handle("/peek", http.HandlerFunc(sv.peek)) }`},
		{name: "only one call of a literal", code: `var once sync.Once; for i := range 2 { sv := newServer(); once.Do(func() { http.HandleFunc("/set", sv.set) }); if i == 1 { http.HandleFunc("/peek", sv.peek) } }`, open: twoServers},
		{name: "only one call for one server", code: `var once sync.Once; sv := newServer(); once.Do(func() { http.HandleFunc("/set", sv.set) }); http.HandleFunc("/peek", sv.peek)`},
		{name: "a wrapped handler before a branch", code: `for i := range 2 { sv := newServer(); h := http.StripPrefix("/a", http.HandlerFunc(sv.set)); if i == 0 { http.Handle("/set", h) } else { http.HandleFunc("/peek", sv.peek) } }`, open: twoServers},
		{name: "wrapped handlers of each server", code: `for range 2 { sv := newServer(); http.Handle("/set", http.StripPrefix("/a", http.HandlerFunc(sv.set))); http.HandleFunc("/peek", sv.peek) }`},
		{name: "only one call of a literal in a literal", code: `var once sync.Once; for i := range 2 { sv := newServer(); func() { once.Do(func() { http.HandleFunc("/set", sv.set) }) }(); if i == 1 { http.HandleFunc("/peek", sv.peek) } }`, open: twoServers},
		{name: "a wrapper with an error", code: `for i := range 2 { sv := newServer(); h, err := wrap.Handler(http.HandlerFunc(sv.set)); if err == nil && i == 0 { http.Handle("/set", h) } else { http.HandleFunc("/peek", sv.peek) } }`, open: twoServers},
		{name: "a router with a result", code: `for range 2 { sv := newServer(); wrap.Handle("/set", sv.set); wrap.Handle("/peek", sv.peek).Name("peek") }`},
		{name: "a server for each step", code: `for i := range 2 { sv := newServer(); if i == 0 { http.HandleFunc("/set", sv.set); continue }; http.HandleFunc("/peek", sv.peek) }`, open: twoServers},
		{name: "one server for all steps", code: `sv := newServer(); for i := range 2 { if i == 0 { http.HandleFunc("/set", sv.set); continue }; http.HandleFunc("/peek", sv.peek) }`},
		{name: "a server of a helper", code: `a := newServer(); b := another(a).(*server); b.s = a.s; http.HandleFunc("/set", a.set); http.HandleFunc("/peek", b.peek)`, open: twoServers},
		{name: "a branch before the other handler", code: `newServer().some(len(os.Args) > 1)`},
		{name: "a server of reflection", code: `a, b := newServer(), reflect.New(reflect.TypeFor[server]()).Interface().(*server); b.s = a.s; http.HandleFunc("/set", a.set); http.HandleFunc("/peek", b.peek)`, open: twoServers},
		{name: "another start of the program", code: `sv := newServer(); if len(os.Args) > 1 { http.HandleFunc("/set", sv.set); os.Args = nil; main(); return }; http.HandleFunc("/peek", sv.peek)`, open: twoServers},
		{name: "a package variable", code: `newServer(); http.HandleFunc("/set", global.set); http.HandleFunc("/peek", global.peek)`},
		{name: "a goroutine of another server", code: `a, b := newServer(), newServer(); go a.loop(); http.HandleFunc("/peek", b.peek)`, open: twoServers},
	} {
		if testing.Short() && !tc.short {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code := fmt.Sprintf(main, tc.code)
			for use, part := range parts {
				if strings.Contains(tc.code, use) {
					code += part
				}
			}
			for _, pkg := range []string{"os", "reflect", "sync", "example.com/demo/wrap"} {
				if strings.Contains(code, path.Base(pkg)+".") {
					code = strings.Replace(code, "import (", "import (\n\t\""+pkg+"\"", 1)
				}
			}
			dir := clitest.WriteModule(t, map[string]string{"store/store.go": store, "wrap/wrap.go": wrap, "main.go": code})
			findings := clitest.JSONReportIn(t, dir, "--enable=protected-data", "./...").Findings
			if len(findings) != 1 {
				t.Fatalf("%d findings, want 1", len(findings))
			}
			f := findings[0]
			if (f.Confidence == report.ConfidenceProven) != (tc.open == "") || strings.Join(f.Assumptions, " ") != tc.open {
				t.Errorf("%s with the assumptions %q, want %q", f.Confidence, f.Assumptions, tc.open)
			}
		})
	}
}

// TestProofGate checks that there is no proof if middleware of another package can hold a lock while it calls the
// handlers.
func TestProofGate(t *testing.T) {
	t.Parallel()
	const gate = `package gate

import (
	"net/http"
	"sync"
)

type Gate struct{ mu sync.Mutex }

func (g *Gate) Wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { %s }
}

func (g *Gate) with(f func())                                                    { g.mu.Lock(); defer g.mu.Unlock(); f() }
func (g *Gate) run(next http.HandlerFunc, w http.ResponseWriter, r *http.Request) { next(w, r) }

// Table is a router.
type Table struct{ Routes map[string]http.HandlerFunc }

func (t *Table) ServeHTTP(w http.ResponseWriter, r *http.Request) { t.Routes[r.URL.Path](w, r) }
`
	const outer = `package outer

import (
	"net/http"
	"sync"

	"example.com/demo/gate"
)

type Outer struct {
	mu    sync.Mutex
	Table *gate.Table
	Next  http.Handler
	next  http.Handler
	other http.Handler
}

func New(next http.Handler) *Outer { return &Outer{next: next} }

func NewWith(next http.Handler) *Outer { o := &Outer{}; fill(&o.other, next); return o }
func fill(at *http.Handler, next http.Handler) { *at = next }

var mux = http.NewServeMux()

func Handler() http.Handler { return mux }

func (o *Outer) ServeHTTP(w http.ResponseWriter, r *http.Request) { o.mu.Lock(); defer o.mu.Unlock(); %s.ServeHTTP(w, r) }
`
	const store = `package store

import "sync"

type Store struct {
	mu sync.RWMutex
	n  int
}

func (s *Store) Get() int    { s.mu.RLock(); defer s.mu.RUnlock(); return s.n }
func (s *Store) Double() int { s.mu.RLock(); defer s.mu.RUnlock(); return 2 * s.n }
func (s *Store) Set()        { s.mu.Lock(); s.n = 1; s.mu.Unlock() }
func (s *Store) Peek() int   { return s.n }
`
	const main = `package main

import (
	"net/http"
	"time"

	"example.com/demo/gate"
	"example.com/demo/store"
)

type server struct{ s *store.Store }

type route struct {
	path string
	h    http.HandlerFunc
}

func (sv *server) set(w http.ResponseWriter, r *http.Request)  { sv.s.Set() }
func (sv *server) peek(w http.ResponseWriter, r *http.Request) { sv.s.Peek() }
func (sv *server) loop()                                       { for { time.Sleep(time.Second); sv.s.Set() } }

func forward(w http.ResponseWriter, r *http.Request) { again(w, r) }
func again(w http.ResponseWriter, r *http.Request)   { http.DefaultServeMux.ServeHTTP(w, r) }

func main() {
	g, s := &gate.Gate{}, &server{&store.Store{}}
	_ = g
	%s
	http.ListenAndServe("localhost:0", nil)
}
`
	const routes = `
func (sv *server) routes() []route { return []route{{"/set", sv.set}, {"/peek", sv.peek}} }
`
	const (
		holds    = "g.mu.Lock(); defer g.mu.Unlock(); next(w, r)"
		releases = "g.mu.Lock(); g.mu.Unlock(); next(w, r)"
	)
	for _, tc := range []struct {
		name, gate, routes string
		open               string // a part of the assumption, or "" for a proof
	}{
		{"a lock around the handlers", holds, `http.HandleFunc("/set", g.Wrap(s.set)); http.HandleFunc("/peek", g.Wrap(s.peek))`, "holds a lock that protects it"},
		{"a lock around one handler", holds, `http.HandleFunc("/set", s.set); http.HandleFunc("/peek", s.peek); http.HandleFunc("/other", g.Wrap(func(w http.ResponseWriter, r *http.Request) { println() }))`, ""},
		{"a lock around a wrapped handler", holds, `http.Handle("/set", http.StripPrefix("/a", g.Wrap(s.set))); http.HandleFunc("/peek", g.Wrap(http.StripPrefix("/a", http.HandlerFunc(s.peek)).ServeHTTP))`, "No middleware holds a lock"},
		{"a lock around a handler with a router", holds, `mux := http.NewServeMux(); mux.HandleFunc("/set", s.set); mux.HandleFunc("/peek", s.peek); http.HandleFunc("/", g.Wrap(func(w http.ResponseWriter, r *http.Request) { mux.ServeHTTP(w, r) }))`, "No middleware holds a lock"},
		{"a lock around the router", holds, `http.HandleFunc("/set", s.set); http.HandleFunc("/peek", s.peek); go http.ListenAndServe("localhost:0", g.Wrap(http.DefaultServeMux.ServeHTTP))`, "No middleware holds a lock"},
		{"a lock around a function literal", "g.with(func() { next(w, r) })", `http.HandleFunc("/set", g.Wrap(s.set)); http.HandleFunc("/peek", g.Wrap(s.peek))`, "holds a lock that protects it"},
		{"a lock around a helper", "g.mu.Lock(); defer g.mu.Unlock(); g.run(next, w, r)", `http.HandleFunc("/set", g.Wrap(s.set)); http.HandleFunc("/peek", g.Wrap(s.peek))`, "holds a lock that protects it"},
		{"a helper without a lock", "g.run(next, w, r)", `http.HandleFunc("/set", g.Wrap(s.set)); http.HandleFunc("/peek", g.Wrap(s.peek))`, ""},
		{"a lock around a router of another package", releases, `http.HandleFunc("/set", s.set); http.HandleFunc("/peek", s.peek); http.Handle("/", &outer.Outer{Table: &gate.Table{Routes: map[string]http.HandlerFunc{"/": s.peek}}})`, "No middleware holds a lock"},
		{"a lock around a handler in a field", releases, `http.HandleFunc("/set", s.set); http.HandleFunc("/peek", s.peek); http.Handle("/", &outer.Outer{Next: http.HandlerFunc(s.peek)})`, "No middleware holds a lock"},
		{"a lock in an object around the handlers", releases, `http.Handle("/set", outer.New(http.HandlerFunc(s.set))); http.Handle("/peek", outer.New(http.HandlerFunc(s.peek)))`, "holds a lock that protects it"},
		{"a lock in an object around another handler", releases, `http.HandleFunc("/set", s.set); http.HandleFunc("/peek", s.peek); http.Handle("/", outer.New(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { println() })))`, ""},
		{"a lock in an object around a router", releases, `mux := http.NewServeMux(); mux.HandleFunc("/set", s.set); mux.HandleFunc("/peek", s.peek); http.Handle("/", outer.New(mux))`, "No middleware holds a lock"},
		{"a lock around a handler of another package", "g.mu.Lock(); http.NotFoundHandler().ServeHTTP(w, r); g.mu.Unlock(); next(w, r)", `http.HandleFunc("/set", g.Wrap(s.set)); http.HandleFunc("/peek", g.Wrap(s.peek))`, ""},
		{"a lock around a helper that calls a router", releases, `http.HandleFunc("/set", s.set); http.HandleFunc("/peek", s.peek); http.Handle("/", outer.New(http.HandlerFunc(forward)))`, "No middleware holds a lock"},
		{"a field that a helper sets", releases, `http.HandleFunc("/set", s.set); http.HandleFunc("/peek", s.peek); http.Handle("/", outer.NewWith(http.DefaultServeMux))`, "No middleware holds a lock"},
		{"a router that a function returns", releases, `http.HandleFunc("/set", s.set); http.HandleFunc("/peek", s.peek); http.Handle("/", &outer.Outer{}) // Handler()`, "No middleware holds a lock"},
		{"a released lock", releases, `http.HandleFunc("/set", g.Wrap(s.set)); http.HandleFunc("/peek", g.Wrap(s.peek))`, ""},
		{"a goroutine", holds, `go s.loop(); http.HandleFunc("/peek", s.peek)`, ""},
		{"a list of routes", holds, `for _, r := range s.routes() { http.HandleFunc(r.path, g.Wrap(r.h)) }`, "No middleware holds a lock"},
		{"a local list of routes", holds, `for _, r := range []route{{"/set", s.set}, {"/peek", s.peek}} { http.HandleFunc(r.path, g.Wrap(r.h)) }`, "holds a lock that protects it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files := map[string]string{"store/store.go": store, "gate/gate.go": fmt.Sprintf(gate, tc.gate)}
			code := fmt.Sprintf(main, tc.routes)
			if strings.Contains(code, "s.routes()") {
				code += routes
			}
			if strings.Contains(code, "outer.") {
				code = strings.Replace(code, "import (", "import (\n\t\"example.com/demo/outer\"", 1)
				field := "o.Table"
				if strings.Contains(code, "Next:") {
					field = "o.Next"
				}
				if strings.Contains(code, "outer.New(") {
					field = "o.next"
				}
				if strings.Contains(code, "outer.NewWith(") {
					field = "o.other"
				}
				if strings.Contains(code, "// Handler()") {
					field = "Handler()"
				}
				files["outer/outer.go"] = fmt.Sprintf(outer, field)
			}
			files["main.go"] = code
			dir := clitest.WriteModule(t, files)
			findings := clitest.JSONReportIn(t, dir, "--enable=protected-data", "./...").Findings
			if len(findings) != 1 {
				t.Fatalf("%d findings, want 1: %+v", len(findings), findings)
			}
			f := findings[0]
			if (f.Confidence == report.ConfidenceProven) != (tc.open == "") || !strings.Contains(strings.Join(f.Assumptions, " "), tc.open) {
				t.Errorf("%s with the assumptions %q", f.Confidence, f.Assumptions)
			}
		})
	}
}

// TestProofAfterEndlessLoop checks that a write is no finding if a loop never ends for the zero value, and no code gives a different one.
// A request that sets the value makes the write possible. The server tests cannot run this program.
func TestProofAfterEndlessLoop(t *testing.T) {
	t.Parallel()
	for waits, want := range map[string]int{
		`c.left == 0`:                0, // no run gets to the access
		`r.Header.Get("Wait") != ""`: 1,
	} {
		dir := clitest.WriteModule(t, map[string]string{"main.go": fmt.Sprintf(`package main

import "net/http"

type counter struct{ left int }

func (c *counter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	for {
		if %s {
			continue
		}
		if r.Method == "GET" {
			c.left--
			return
		}
	}
}

func main() {
	c := &counter{}
	http.Handle("/", c)
	http.ListenAndServe("localhost:0", nil)
}
`, waits)})
		findings := clitest.JSONReportIn(t, dir, "--enable=request-race", "./...").Findings
		if len(findings) != want || want > 0 && findings[0].Confidence != report.ConfidenceProven {
			t.Errorf("%q: want %d proven findings, got %+v", waits, want, findings)
		}
	}
}

// TestProofDeadlock checks what the program must show for a proof that two lock orders block each other: two
// runs, the same two locks, and nothing that keeps the runs apart.
func TestProofDeadlock(t *testing.T) {
	t.Parallel()
	const store = `package store

import "sync"

type Store struct {
	mu sync.Mutex
	n  int
}

type Listener interface{ Changed(int) }

func New() *Store { return &Store{} }

func (s *Store) Add()              { s.mu.Lock(); s.n++; s.mu.Unlock() }
func (s *Store) Notify(l Listener) { s.mu.Lock(); defer s.mu.Unlock(); l.Changed(s.n) }
`
	const main = `package main

import (
	"net/http"
	"os"
	"sync"

	"example.com/demo/store"
)

type hub struct {
	a, b, gate sync.Mutex
	other      sync.Mutex
	same       *sync.Mutex // possibly &gate
	n          int
	first      bool
	ready      chan bool
	st         *store.Store
}

func newHub() *hub { h := &hub{st: store.New(), ready: make(chan bool), first: os.Getenv("FIRST") != ""}; h.same = &h.gate; return h }

func (h *hub) takeA() { h.a.Lock(); h.n++; h.a.Unlock() }
func (h *hub) takeB() { h.b.Lock(); h.n++; h.b.Unlock() }

func main() {
	h, other := newHub(), newHub()
	%s
	_ = other
	http.ListenAndServe("localhost:0", nil)
}

%s
`
	bodies := map[string]string{
		"ab":         "h.a.Lock(); defer h.a.Unlock(); h.takeB()",
		"ba":         "h.b.Lock(); defer h.b.Unlock(); h.takeA()",
		"add":        "h.a.Lock(); defer h.a.Unlock(); h.st.Add()",
		"notify":     "h.st.Notify(h)",
		"waitAB":     "<-h.ready; h.a.Lock(); defer h.a.Unlock(); h.takeB()",
		"ifFirst":    "h.a.Lock(); defer h.a.Unlock(); if h.first { h.takeB() }",
		"ifNotFirst": "h.b.Lock(); defer h.b.Unlock(); if !h.first { h.takeA() }",
		"ifMode1":    "h.a.Lock(); defer h.a.Unlock(); if h.n == 1 { h.takeB() }",
		"ifMode2":    "h.b.Lock(); defer h.b.Unlock(); switch h.n { case 1: case 2: h.takeA() }",
		"addIf":      "h.a.Lock(); defer h.a.Unlock(); if h.first { h.st.Add() }",
		"notifyIf":   "if !h.first { h.st.Notify(h) }",
		"callAdd":    "if h.first { h.add() }",
		"callAB1":    "if h.first { h.ab() }",
		"callBA1":    "if h.first { h.ba() }",
		"callBA2":    "if !h.first { h.ba() }",
		"otherBA":    "h.other.Lock(); defer h.other.Unlock(); h.ba()",
		"pointerAB":  "h.gate.Lock(); defer h.gate.Unlock(); h.ab()",
		"pointerBA":  "h.same.Lock(); defer h.same.Unlock(); h.ba()",
		"callAB":     "h.gate.Lock(); defer h.gate.Unlock(); h.ab()",
	}
	const (
		twoHubs = "start with the same object"
		order   = "in an order"
		locked  = "holds a lock"
		rule    = "for the same two locks"
	)
	for _, tc := range []struct {
		name          string
		first, second string // the methods that the two handlers call
		on            string // the object of the second handler
		open          string // a part of the assumption, or "" for a proof
		short         bool
	}{
		{"one hub", "ab", "ba", "h", "", true},
		{"a callback of another package", "add", "notify", "h", "", true},
		{"two hubs", "ab", "ba", "other", twoHubs, true},
		{"two hubs with a callback", "add", "notify", "other", twoHubs, false},
		{"a lock of one caller", "callAB", "ba", "h", "", false},
		{"a different lock of each caller", "callAB", "otherBA", "h", "", false},
		{"a lock behind a pointer", "pointerAB", "pointerBA", "h", locked, false},
		{"a wait", "waitAB", "ba", "h", order, false},
		{"two values of a flag", "ifFirst", "ifNotFirst", "h", order, false},
		{"two values of a mode", "ifMode1", "ifMode2", "h", order, false},
		{"two values of a flag with a callback", "addIf", "notifyIf", "h", order, false},
		{"two values of a flag before a call", "callAB1", "callBA2", "h", order, false},
		{"one value of a flag before a call", "callAB1", "callBA1", "h", "", false},
		{"two values of a flag before a call and a callback", "callAdd", "notifyIf", "h", order, false},
		{"no handler", "ab", "", "h", rule, false},
	} {
		if testing.Short() && !tc.short {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			methods := map[string]bool{"ab": true, "ba": true, tc.first: true, tc.second: true}
			if tc.first != "ab" && !strings.HasPrefix(tc.first, "callAB") && tc.first != "pointerAB" {
				delete(methods, "ab")
			}
			if tc.second != "ba" && tc.second != "" && !strings.HasPrefix(tc.second, "callBA") && tc.second != "otherBA" && tc.second != "pointerBA" {
				delete(methods, "ba")
			}
			if tc.first == "callAdd" {
				methods["add"] = true
			}
			delete(methods, "")
			var code string
			for name := range methods {
				code += fmt.Sprintf("func (h *hub) %s() { %s }\n", name, bodies[name])
			}
			if strings.HasPrefix(tc.second, "notify") {
				code += "func (h *hub) Changed(n int) { h.a.Lock(); h.n = n; h.a.Unlock() }\n"
			}
			code += fmt.Sprintf("func (h *hub) first1(w http.ResponseWriter, r *http.Request) { h.%s() }\n", tc.first)
			routes := `http.HandleFunc("/first", h.first1)`
			if tc.second == "" {
				routes += "\n\tprintln(h.ba == nil)"
			} else {
				code += fmt.Sprintf("func (h *hub) second(w http.ResponseWriter, r *http.Request) { h.%s() }\n", tc.second)
				routes += "\n\thttp.HandleFunc(\"/second\", " + tc.on + ".second)"
			}
			dir := clitest.WriteModule(t, map[string]string{"store/store.go": store, "main.go": fmt.Sprintf(main, routes, code)})
			findings := clitest.JSONReportIn(t, dir, "--enable=lock-order-inversion", "./...").Findings
			if len(findings) != 1 {
				t.Fatalf("%d findings, want 1: %+v", len(findings), findings)
			}
			f := findings[0]
			if (f.Confidence == report.ConfidenceProven) != (tc.open == "") || !strings.Contains(strings.Join(f.Assumptions, " "), tc.open) {
				t.Errorf("%s with the assumptions %q, want %q", f.Confidence, f.Assumptions, tc.open)
			}
		})
	}
}

// TestProofKnownCode checks that code which gotcha did not analyze is no part of a proof. Such code can have
// another type for an interface.
func TestProofKnownCode(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"store/store.go": `package store

import "sync"

type Store interface {
	Set()
	Peek() int
}

type Memory struct {
	mu sync.RWMutex
	n  int
}

func New() Store { return &Memory{} }

func (m *Memory) Get() int  { m.mu.RLock(); defer m.mu.RUnlock(); return m.n }
func (m *Memory) Next() int { m.mu.RLock(); defer m.mu.RUnlock(); return m.n + 1 }
func (m *Memory) Set()      { m.mu.Lock(); m.n = 1; m.mu.Unlock() }
func (m *Memory) Peek() int { return m.n }
`,
		"server/server.go": `package server

import (
	"net/http"

	"example.com/demo/store"
)

type Server struct{ St store.Store }

func (s *Server) set(w http.ResponseWriter, r *http.Request)  { s.St.Set() }
func (s *Server) peek(w http.ResponseWriter, r *http.Request) { _ = s.St.Peek() }

func (s *Server) Routes() {
	http.HandleFunc("/set", s.set)
	http.HandleFunc("/peek", s.peek)
}
`,
		"main.go": `package main

import (
	"net/http"

	"example.com/demo/server"
	"example.com/demo/store"
)

func main() {
	s := &server.Server{St: store.New()}
	s.Routes()
	http.ListenAndServe("localhost:0", nil)
}
`,
	}
	const otherType = "does not have all the code of the program"
	for _, tc := range []struct {
		name     string
		packages []string
		more     string // a file of another package, if any
		open     string
	}{
		{"all the code", []string{"./..."}, "", ""},
		{"no command", []string{"./store", "./server"}, "", otherType},
		{"a package that nobody named", []string{".", "./store"}, "", "Another goroutine uses the same object"},
		{"an import that nobody named", []string{".", "./store", "./server"}, "sub/sub.go", otherType},
		{"an import of a module in the directory", []string{"./..."}, "sub/go.mod", ""},
		{"a package with an error", []string{"./..."}, "sql/sql.go", otherType},
	} {
		if testing.Short() && tc.name != "no command" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code := maps.Clone(files)
			switch tc.more {
			case "sql/sql.go":
				code[tc.more] = "package sql\n\nvar x int = \"\"\n"
			case "sub/go.mod":
				code["go.mod"] = "module example.com/demo\n\ngo 1.24\n\nrequire example.com/demo/sub v0.0.0\n\nreplace example.com/demo/sub => ./sub\n"
				code[tc.more] = "module example.com/demo/sub\n\ngo 1.24\n"
				fallthrough
			case "sub/sub.go":
				code["sub/sub.go"] = "package sub\n"
				code["main.go"] = strings.Replace(code["main.go"], "import (", "import (\n\t_ \"example.com/demo/sub\"", 1)
			}
			dir := clitest.WriteModule(t, code)
			_, out, _ := clitest.RunIn(t, dir, append([]string{"--enable=protected-data", "--confidence=unsupported", "--format=json"}, tc.packages...)...)
			var rep report.Report
			if err := json.Unmarshal([]byte(out), &rep); err != nil {
				t.Fatal(err)
			}
			if len(rep.Findings) != 1 {
				t.Fatalf("%d findings, want 1", len(rep.Findings))
			}
			f := rep.Findings[0]
			if (f.Confidence == report.ConfidenceProven) != (tc.open == "") || !strings.Contains(strings.Join(f.Assumptions, " "), tc.open) {
				t.Errorf("%s with the assumptions %q, want %q", f.Confidence, f.Assumptions, tc.open)
			}
		})
	}
}
