package prooftest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// proofCase is a small server. Its function routes registers the handlers, and returns their paths.
type proofCase struct {
	name string
	code string
	// store is more code of the package store.
	store string
	// shows is what occurs if the server gets all the requests at the same time: "race", "deadlock", or "".
	shows string
	// rule has a proven finding, or a finding with an assumption if nothing occurs. It is "" if there is no finding.
	rule string
	// doubt has a finding with an assumption although the bug occurs.
	doubt string
}

// underAll has two goroutines that use x with locks["all"] held. The function grab gives this lock to its caller.
const underAll = `
var locks = map[string]*sync.Mutex{"a": {}, "b": {}, "all": {}}

var x int

func routes() []string {
	http.HandleFunc("/peek", (&server{store.New()}).peek)
	go func() {
		grab("a", "b")
		x = 1
		locks["all"].Unlock()
	}()
	go func() {
		locks["all"].Lock()
		_ = x
		locks["all"].Unlock()
	}()
	return []string{"/peek"}
}
`

// tokens has a handler that makes a token if there is none, or if the old one is not usable.
const tokens = `
type token struct{ usable bool }

type client struct{ token *token }

func (c *client) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.token == nil || !c.token.usable {
		c.token = &token{}
	}
}
`

var proofCases = []proofCase{
	{name: "unlocked", rule: report.RuleProtectedData, shows: "race", code: server + `

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", sv.set)
	http.HandleFunc("/peek", sv.peek)
	return []string{"/set", "/peek"}
}
`},
	{name: "twostores", rule: report.RuleProtectedData, code: server + `

func routes() []string {
	a, b := &server{store.New()}, &server{store.New()}
	http.HandleFunc("/set", a.set)
	http.HandleFunc("/peek", b.peek)
	return []string{"/set", "/peek"}
}
`},
	{name: "semaphore", rule: report.RuleProtectedData, code: server + `
var token = make(chan bool, 1)

func (sv *server) setAlone(w http.ResponseWriter, r *http.Request)  { token <- true; sv.set(w, r); <-token }
func (sv *server) peekAlone(w http.ResponseWriter, r *http.Request) { token <- true; sv.peek(w, r); <-token }

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", sv.setAlone)
	http.HandleFunc("/peek", sv.peekAlone)
	return []string{"/set", "/peek"}
}
`},
	{name: "callerlock", rule: report.RuleProtectedData, code: server + `
var gate sync.Mutex

func (sv *server) setAlone(w http.ResponseWriter, r *http.Request)  { gate.Lock(); sv.set(w, r); gate.Unlock() }
func (sv *server) peekAlone(w http.ResponseWriter, r *http.Request) { gate.Lock(); sv.peek(w, r); gate.Unlock() }

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", sv.setAlone)
	http.HandleFunc("/peek", sv.peekAlone)
	return []string{"/set", "/peek"}
}
`},
	{name: "lockofuse", rule: report.RuleProtectedData, store: `
// Gate is a lock of the program. PeekAlone has only this lock.
var Gate sync.Mutex

func (s *Store) PeekAlone() int { Gate.Lock(); defer Gate.Unlock(); return s.n }
`, code: server + `
func (sv *server) setAlone(w http.ResponseWriter, r *http.Request)  { store.Gate.Lock(); sv.set(w, r); store.Gate.Unlock() }
func (sv *server) peekAlone(w http.ResponseWriter, r *http.Request) { sv.s.PeekAlone() }

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", sv.setAlone)
	http.HandleFunc("/peek", sv.peekAlone)
	return []string{"/set", "/peek"}
}
`},
	{name: "twocallerlocks", rule: report.RuleProtectedData, shows: "race", code: server + `
var readers, writers sync.Mutex

func (sv *server) setAlone(w http.ResponseWriter, r *http.Request)  { writers.Lock(); sv.set(w, r); writers.Unlock() }
func (sv *server) peekAlone(w http.ResponseWriter, r *http.Request) { readers.Lock(); sv.peek(w, r); readers.Unlock() }

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", sv.setAlone)
	http.HandleFunc("/peek", sv.peekAlone)
	return []string{"/set", "/peek"}
}
`},
	{name: "onelocktwonames", rule: report.RuleProtectedData, code: server + `
type reader struct{ gate *sync.Mutex }
type writer struct{ gate *sync.Mutex }

func routes() []string {
	sv, gate := &server{store.New()}, &sync.Mutex{}
	in, out := &writer{gate}, &reader{gate}
	http.HandleFunc("/set", func(w http.ResponseWriter, r *http.Request) { in.gate.Lock(); sv.set(w, r); in.gate.Unlock() })
	http.HandleFunc("/peek", func(w http.ResponseWriter, r *http.Request) { out.gate.Lock(); sv.peek(w, r); out.gate.Unlock() })
	return []string{"/set", "/peek"}
}
`},
	{name: "onelocktwoways", rule: report.RuleProtectedData, code: server + `
type door struct{ mu sync.Mutex }

func (d *door) alone(f func()) { d.mu.Lock(); defer d.mu.Unlock(); f() }

var front struct{ door }

func (sv *server) setAlone(w http.ResponseWriter, r *http.Request)  { front.mu.Lock(); sv.set(w, r); front.mu.Unlock() }
func (sv *server) peekAlone(w http.ResponseWriter, r *http.Request) { front.alone(func() { sv.peek(w, r) }) }

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", sv.setAlone)
	http.HandleFunc("/peek", sv.peekAlone)
	return []string{"/set", "/peek"}
}
`},
	{name: "convertedlock", rule: report.RuleProtectedData, code: server + `
type gate struct{ door sync.Mutex }
type view gate

var front = &gate{}

func (v *view) peekWith(sv *server, w http.ResponseWriter, r *http.Request) { v.door.Lock(); defer v.door.Unlock(); sv.peek(w, r) }

func (sv *server) setAlone(w http.ResponseWriter, r *http.Request)  { front.door.Lock(); defer front.door.Unlock(); sv.set(w, r) }
func (sv *server) peekAlone(w http.ResponseWriter, r *http.Request) { (*view)(front).peekWith(sv, w, r) }

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", sv.setAlone)
	http.HandleFunc("/peek", sv.peekAlone)
	return []string{"/set", "/peek"}
}
`},
	{name: "countedlock", rule: report.RuleProtectedData, code: server + `
type counted struct {
	mu    sync.Mutex
	users int
}

func (c *counted) Unlock() { c.users--; if c.users == 0 { c.mu.Unlock() } }

var gate counted

func (sv *server) setTwice(w http.ResponseWriter, r *http.Request) {
	gate.mu.Lock()
	gate.users = 2
	gate.Unlock()
	sv.set(w, r)
	gate.Unlock()
}

func (sv *server) peekAlone(w http.ResponseWriter, r *http.Request) { gate.mu.Lock(); defer gate.mu.Unlock(); sv.peek(w, r) }

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", sv.setTwice)
	http.HandleFunc("/peek", sv.peekAlone)
	return []string{"/set", "/peek"}
}
`},
	{name: "optionallock", rule: report.RuleProtectedData, shows: "race", code: server + `
type optional struct {
	mu  sync.Mutex
	off bool
}

func (o *optional) Lock()   { if !o.off { o.mu.Lock() } }
func (o *optional) Unlock() { if !o.off { o.mu.Unlock() } }

type counter struct {
	optional
	n int
}

func (c *counter) add() { c.Lock(); defer c.Unlock(); c.n++ }

var requests counter

func (sv *server) countSet(w http.ResponseWriter, r *http.Request)  { requests.add(); runtime.Gosched(); sv.set(w, r) }
func (sv *server) countPeek(w http.ResponseWriter, r *http.Request) { requests.add(); runtime.Gosched(); sv.peek(w, r) }

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", sv.countSet)
	http.HandleFunc("/peek", sv.countPeek)
	return []string{"/set", "/peek"}
}
`},
	// The lock does not have a name, and the function releases it before it returns.
	{name: "releasedlock", rule: report.RuleProtectedData, shows: "race", code: server + `
var locks = map[string]*sync.Mutex{"a": new(sync.Mutex)}

var hits int

func count(r *http.Request) {
	if r.URL.Path != "" {
		mu := locks["a"]
		mu.Lock()
		defer mu.Unlock()
		hits++
	}
}

func wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		count(r)
		next(w, r)
	}
}

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", wrap(sv.set))
	http.HandleFunc("/peek", wrap(sv.peek))
	return []string{"/set", "/peek"}
}
`},
	{name: "releasedlocks", rule: report.RuleProtectedData, shows: "race", code: server + `
var locks = map[string]*sync.Mutex{"a": new(sync.Mutex)}

var hits int

func count() {
	for _, mu := range locks {
		mu.Lock()
		defer mu.Unlock()
		hits++
	}
}

func wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		count()
		next(w, r)
	}
}

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", wrap(sv.set))
	http.HandleFunc("/peek", wrap(sv.peek))
	return []string{"/set", "/peek"}
}
`},
	{name: "heldlock", rule: report.RuleProtectedData, code: server + `
var locks = map[string]*sync.Mutex{"a": new(sync.Mutex)}

func wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "" {
			mu := locks["a"]
			mu.Lock()
			defer mu.Unlock()
		}
		next(w, r)
	}
}

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", wrap(sv.set))
	http.HandleFunc("/peek", wrap(sv.peek))
	return []string{"/set", "/peek"}
}
`},
	{name: "heldlocks", rule: report.RuleProtectedData, code: server + `
var locks = map[string]*sync.Mutex{"a": new(sync.Mutex)}

func wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for _, mu := range locks {
			mu.Lock()
			defer mu.Unlock()
		}
		next(w, r)
	}
}

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", wrap(sv.set))
	http.HandleFunc("/peek", wrap(sv.peek))
	return []string{"/set", "/peek"}
}
`},
	// Only a journal that a request opens to write has a lock.
	{name: "readjournal", rule: report.RuleProtectedData, shows: "race", code: server + `
var locks = map[string]*sync.Mutex{"a": new(sync.Mutex)}

type journal struct {
	mu sync.Mutex
	n  int
}

func (j *journal) begin(write bool) {
	if write {
		j.mu.Lock()
	}
}

func (j *journal) end(write bool) {
	if write {
		j.mu.Unlock()
	}
}

func (j *journal) open(write bool) { j.begin(write) }

var log = new(journal)

func wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		log.open(false)
		defer log.end(false)
		next(w, r)
	}
}

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", wrap(sv.set))
	http.HandleFunc("/peek", wrap(sv.peek))
	return []string{"/set", "/peek"}
}
`},
	{name: "writejournal", rule: report.RuleProtectedData, code: server + `
var locks = map[string]*sync.Mutex{"a": new(sync.Mutex)}

type journal struct {
	mu sync.Mutex
	n  int
}

func (j *journal) begin(write bool) {
	if write {
		j.mu.Lock()
	}
}

func (j *journal) end(write bool) {
	if write {
		j.mu.Unlock()
	}
}

func (j *journal) open(write bool) { j.begin(write) }

var log = new(journal)

func wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		log.open(true)
		defer log.end(true)
		next(w, r)
	}
}

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", wrap(sv.set))
	http.HandleFunc("/peek", wrap(sv.peek))
	return []string{"/set", "/peek"}
}
`},
	{name: "helperunderlock", rule: report.RuleProtectedData, code: server + `
var one sync.Mutex

func run(next http.HandlerFunc, w http.ResponseWriter, r *http.Request) { next(w, r) }

func wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		one.Lock()
		defer one.Unlock()
		run(next, w, r)
	}
}

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", wrap(sv.set))
	http.HandleFunc("/peek", wrap(sv.peek))
	return []string{"/set", "/peek"}
}
`},
	// The middleware holds a lock, but the code does not show this for each request.
	{name: "gatefield", rule: report.RuleProtectedData, code: server + `
type gate struct {
	on   bool
	next http.HandlerFunc
}

var one sync.Mutex

func (g *gate) serve(w http.ResponseWriter, r *http.Request) {
	if g.on {
		one.Lock()
		defer one.Unlock()
	}
	g.next(w, r)
}

func wrap(next http.HandlerFunc) http.HandlerFunc { return (&gate{on: true, next: next}).serve }

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", wrap(sv.set))
	http.HandleFunc("/peek", wrap(sv.peek))
	return []string{"/set", "/peek"}
}
`},
	{name: "gateinterface", rule: report.RuleProtectedData, code: server + `
type wrapper interface {
	wrap(next http.HandlerFunc) http.HandlerFunc
}

type gate struct {
	mu sync.Mutex
	on bool
}

func (g *gate) wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if g.on {
			g.mu.Lock()
			defer g.mu.Unlock()
		}
		next(w, r)
	}
}

type open struct{}

func (open) wrap(next http.HandlerFunc) http.HandlerFunc { return next }

func newWrapper(on bool) wrapper {
	if on {
		return &gate{on: true}
	}
	return open{}
}

func routes() []string {
	sv := &server{store.New()}
	one := newWrapper(true)
	http.HandleFunc("/set", one.wrap(sv.set))
	http.HandleFunc("/peek", one.wrap(sv.peek))
	return []string{"/set", "/peek"}
}
`},
	{name: "routetable", rule: report.RuleProtectedData, code: server + `
type route struct {
	path  string
	serve http.HandlerFunc
}

var one sync.Mutex

func register(all []route) {
	for _, x := range all {
		http.HandleFunc(x.path, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "" {
				one.Lock()
				defer one.Unlock()
			}
			x.serve(w, r)
		})
	}
}

func routes() []string {
	sv := &server{store.New()}
	register([]route{{"/set", sv.set}, {"/peek", sv.peek}})
	return []string{"/set", "/peek"}
}
`},
	// The function returns with a different lock than those that it releases.
	{name: "locksandone", code: server + `
func grab(keys ...string) {
	for _, k := range keys {
		locks[k].Lock()
		defer locks[k].Unlock()
	}
	locks["all"].Lock()
}

` + underAll},
	// The function takes the different lock between two of those that it releases.
	{name: "lockbetween", code: server + `
func grab(keys ...string) {
	for i := 0; ; i++ {
		locks[keys[i]].Lock()
		defer locks[keys[i]].Unlock()
		if keys[i] == "b" {
			return
		}
		locks["all"].Lock()
	}
}

` + underAll},
	// One iteration takes the different lock, and defers nothing.
	{name: "lockfirst", code: server + `
func grab(keys ...string) {
	for i := range 4 {
		if i == 1 {
			locks["all"].Lock()
			continue
		}
		if i == 3 {
			return
		}
		k := keys[i/2]
		locks[k].Lock()
		defer locks[k].Unlock()
	}
}

` + underAll},
	{name: "lockorrelease", rule: report.RuleProtectedData, code: server + `
var locks = map[string]*sync.Mutex{"a": {}, "b": {}, "all": {}}

func grab(key string, hold bool) {
	if hold {
		locks[key].Lock()
	}
	if !hold {
		defer locks[key].Unlock()
	}
}

func (sv *server) setAlone(w http.ResponseWriter, r *http.Request) {
	grab("all", true)
	sv.set(w, r)
	locks["all"].Unlock()
}

func (sv *server) peekAlone(w http.ResponseWriter, r *http.Request) {
	locks["all"].Lock()
	sv.peek(w, r)
	locks["all"].Unlock()
}

func routes() []string {
	sv := &server{store.New()}
	http.HandleFunc("/set", sv.setAlone)
	http.HandleFunc("/peek", sv.peekAlone)
	return []string{"/set", "/peek"}
}
`},
	// A method gives the map itself, and the lock is free when the caller uses the map.
	{name: "sharedmap", rule: report.RuleMapAfterUnlock, shows: "race", code: shelves + `
func (s *shelf) put() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items["a"]++
}

func routes() []string {
	l := &library{main: newShelf()}
	http.HandleFunc("/list", l.list)
	http.HandleFunc("/add", l.add)
	return []string{"/list", "/add"}
}
`},
	{name: "twomaps", code: shelves + `
func (s *shelf) put() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items["a"]++
}

func routes() []string {
	l := &library{main: newShelf(), old: newShelf()}
	http.HandleFunc("/list", l.listOld)
	http.HandleFunc("/add", l.add)
	return []string{"/list", "/add"}
}
`},
	{name: "chosenmap", code: shelves + `
func (s *shelf) put() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items["a"]++
}

func routes() []string {
	l := &library{main: newShelf(), old: newShelf()}
	http.HandleFunc("/list", l.listOne)
	http.HandleFunc("/add", l.add)
	return []string{"/list", "/add"}
}
`},
	{name: "replacedmap", code: shelves + `
func (s *shelf) put() {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := map[string]int{}
	for k, n := range s.items {
		next[k] = n
	}
	s.items = next
	s.items["a"]++
}

func routes() []string {
	l := &library{main: newShelf()}
	http.HandleFunc("/list", l.list)
	http.HandleFunc("/add", l.add)
	return []string{"/list", "/add"}
}
`},
	{name: "counter", rule: report.RuleRequestRace, shows: "race", code: `
type counter struct{ hits int }

func (c *counter) ServeHTTP(w http.ResponseWriter, r *http.Request) { c.hits++ }

func routes() []string {
	http.Handle("/hits", &counter{})
	return []string{"/hits"}
}
`},
	// The lock is around the code that registers the handler, and not around the handler.
	{name: "lockaroundstart", doubt: report.RuleRequestRace, shows: "race", code: `
type counter struct{ n int }

func (c *counter) serve(w http.ResponseWriter, r *http.Request) { c.n++ }

type config struct{ handler http.HandlerFunc }

func (c *config) run() { http.HandleFunc("/count", c.handler) }

type runner interface{ run() }

var mu sync.Mutex

func routes() []string {
	var r runner = &config{handler: (&counter{}).serve}
	mu.Lock()
	r.run()
	mu.Unlock()
	return []string{"/count"}
}
`},
	// A request replaces the token only if it is not usable any more.
	{name: "usabletoken", rule: report.RuleRequestRace, code: tokens + `
func routes() []string {
	c := &client{}
	c.token = &token{usable: true}
	http.Handle("/token", c)
	return []string{"/token"}
}
`},
	{name: "giventoken", rule: report.RuleRequestRace, code: tokens + `
func newClient(t *token) *client { return &client{token: t} }

func routes() []string {
	http.Handle("/token", newClient(&token{usable: true}))
	return []string{"/token"}
}
`},
	{name: "tokenvariable", rule: report.RuleRequestRace, code: `
type token struct{ usable bool }

var current = &token{usable: true}

func routes() []string {
	http.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if current == nil || !current.usable {
			current = &token{}
		}
	})
	return []string{"/token"}
}
`},
	{name: "tokeninmain", rule: report.RuleRequestRace, code: `
type token struct{ usable bool }

var current *token

func routes() []string {
	current = &token{usable: true}
	http.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if current == nil || !current.usable {
			current = &token{}
		}
	})
	return []string{"/token"}
}
`},
	{name: "tokensetter", rule: report.RuleRequestRace, code: `
type token struct{ usable bool }

type client struct{ token *token }

func (c *client) set(t *token) { c.token = t }

func (c *client) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.token == nil || !c.token.usable {
		c.set(&token{})
	}
}

func routes() []string {
	http.Handle("/token", &client{token: &token{usable: true}})
	return []string{"/token"}
}
`},
	{name: "tokenfirst", rule: report.RuleRequestRace, code: `
type token struct{ usable bool }

type client struct{ token *token }

func (c *client) ready() bool { return c.token != nil && c.token.usable }

func (c *client) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !c.ready() || c.token == nil {
		c.token = &token{}
	}
}

func routes() []string {
	http.Handle("/token", &client{token: &token{usable: true}})
	return []string{"/token"}
}
`},
	{name: "cachedtoken", rule: report.RuleRequestRace, code: `
type token struct{ usable bool }

type client struct{ token *token }

func (c *client) get(cached bool) *token {
	if c.token != nil && cached {
		return c.token
	}
	c.token = &token{}
	return c.token
}

func (c *client) ServeHTTP(w http.ResponseWriter, r *http.Request) { c.get(true) }

func routes() []string {
	http.Handle("/token", &client{token: &token{usable: true}})
	return []string{"/token"}
}
`},
	{name: "tokenininit", rule: report.RuleRequestRace, code: `
type token struct{ usable bool }

var current *token

func init() { current = &token{usable: true} }

func routes() []string {
	http.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if current == nil || !current.usable {
			current = &token{}
		}
	})
	return []string{"/token"}
}
`},
	{name: "tokenflag", rule: report.RuleRequestRace, code: `
type token struct{ usable bool }

type client struct{ token *token }

func (c *client) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	need := false
	if c.token == nil || !c.token.usable {
		need = true
	}
	if need {
		c.token = &token{}
	}
}

func routes() []string {
	http.Handle("/token", &client{token: &token{usable: true}})
	return []string{"/token"}
}
`},
	{name: "farsetter", rule: report.RuleRequestRace, code: `
type token struct{ usable bool }

type client struct{ token *token }

func (c *client) set1() { c.set2() }
func (c *client) set2() { c.set3() }
func (c *client) set3() { c.set4() }
func (c *client) set4() { c.token = &token{} }

func (c *client) old1() bool { return c.old2() }
func (c *client) old2() bool { return c.old3() }
func (c *client) old3() bool { return c.old4() }
func (c *client) old4() bool { return c.token == nil || !c.token.usable }

func (c *client) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.old1() {
		c.set1()
	}
}

func routes() []string {
	http.Handle("/token", &client{token: &token{usable: true}})
	return []string{"/token"}
}
`},
	{name: "generictoken", rule: report.RuleRequestRace, code: `
type node[T any] struct {
	val  *T
	next *node[T]
}

func (n *node[T]) empty(depth int) bool {
	return depth > 0 && n != nil && (n.val == nil || n.next.empty(depth-1))
}

func (n *node[T]) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if n.empty(2) {
		n.val = new(T)
	}
}

func routes() []string {
	http.Handle("/node", &node[int]{val: new(int)})
	return []string{"/node"}
}
`},
	{name: "zerocounter", code: `
type counter struct{ left int }

func (c *counter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.left > 0 {
		c.left--
	}
}

func routes() []string {
	http.Handle("/hits", &counter{})
	return []string{"/hits"}
}
`},
	{name: "limitcounter", rule: report.RuleRequestRace, shows: "race", code: `
type counter struct{ left int }

func (c *counter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.left < 100 {
		c.left--
	}
}

func routes() []string {
	http.Handle("/hits", &counter{})
	return []string{"/hits"}
}
`},
	{name: "earlyreturn", rule: report.RuleRequestRace, code: `
type counter struct{ left int }

func (c *counter) dec() { c.left-- }

func (c *counter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.left == 0 {
		return
	}
	c.dec()
}

func routes() []string {
	http.Handle("/hits", &counter{})
	return []string{"/hits"}
}
`},
	{name: "twolimits", rule: report.RuleRequestRace, code: `
type counter struct{ left int }

func (c *counter) add() {
	if c.left < 10 {
		c.left++
	}
}

func (c *counter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.left > 0 {
		c.add()
	}
}

func routes() []string {
	http.Handle("/hits", &counter{})
	return []string{"/hits"}
}
`},
	{name: "tokeninfieldinit", rule: report.RuleGoroutineRace, code: `
type token struct{ usable bool }

type client struct{ token *token }

var shared = &client{}

func init() { shared.token = &token{usable: true} }

func routes() []string {
	c := shared
	http.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if c.token == nil || !c.token.usable {
			c.token = &token{}
		}
	})
	return []string{"/token"}
}
`},
	{name: "tokenbyconstructor", rule: report.RuleGoroutineRace, code: `
type token struct{ usable bool }

type client struct{ token *token }

var shared = &client{}

func newClient() *client { return &client{token: &token{usable: true}} }

func routes() []string {
	c := newClient()
	http.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if c.token == nil || !c.token.usable {
			c.token = &token{}
		}
	})
	return []string{"/token"}
}
`},
	{name: "tokennotset", rule: report.RuleGoroutineRace, shows: "race", code: `
type token struct{ usable bool }

type client struct{ token *token }

var shared = &client{}

func routes() []string {
	c := shared
	http.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if c.token == nil || !c.token.usable {
			c.token = &token{}
		}
	})
	return []string{"/token"}
}
`},
	{name: "tokenifnil", rule: report.RuleGoroutineRace, code: `
type token struct{ usable bool }

type client struct{ token *token }

func newClient() *client {
	c := &client{}
	if c.token == nil {
		c.token = &token{usable: true}
	}
	return c
}

func routes() []string {
	c := newClient()
	http.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if c.token == nil || !c.token.usable {
			c.token = &token{}
		}
	})
	return []string{"/token"}
}
`},
	{name: "tokeninvalue", rule: report.RuleRequestRace, code: `
type token struct{ usable bool }

type client struct{ token *token }

var shared = client{token: &token{usable: true}}

func routes() []string {
	c := &shared
	http.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if c.token == nil || !c.token.usable {
			c.token = &token{}
		}
	})
	return []string{"/token"}
}
`},
	{name: "tokenaddressg", rule: report.RuleGoroutineRace, code: `
type token struct{ usable bool }

type client struct{ token *token }

var shared = &client{}

func set(p **token) { *p = &token{usable: true} }

func init() { set(&shared.token) }

func routes() []string {
	c := shared
	http.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if c.token == nil || !c.token.usable {
			c.token = &token{}
		}
	})
	return []string{"/token"}
}
`},
	{name: "tokenaddressr", rule: report.RuleRequestRace, code: `
type token struct{ usable bool }

type client struct{ token *token }

var shared = &client{}

func set(p **token) { *p = &token{usable: true} }

func init() { set(&shared.token) }

func routes() []string {
	c := shared
	http.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if c.token == nil || !c.token.usable {
			c.token = &token{}
		}
	})
	return []string{"/token"}
}
`},
	{name: "methodvalue", rule: report.RuleRequestRace, code: `
type counter struct{ left int }

func routes() []string {
	http.Handle("/hits", &counter{})
	return []string{"/hits"}
}

func (c *counter) dec() { c.left-- }

func run(f func()) { f() }

func (c *counter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.left == 0 {
		return
	}
	run(c.dec)
}
`},
	{name: "functionliteral", rule: report.RuleRequestRace, code: `
type counter struct{ left int }

func routes() []string {
	http.Handle("/hits", &counter{})
	return []string{"/hits"}
}

func run(f func()) { f() }

func (c *counter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.left == 0 {
		return
	}
	run(func() { c.left-- })
}
`},
	{name: "emptytoken", rule: report.RuleRequestRace, shows: "race", code: tokens + `
func routes() []string {
	http.Handle("/token", &client{})
	return []string{"/token"}
}
`},
	{name: "orders", rule: report.RuleLockOrder, shows: "deadlock", code: orders + `
func routes() []string {
	h := &hub{}
	http.HandleFunc("/ab", h.ab)
	http.HandleFunc("/ba", h.ba)
	return []string{"/ab", "/ba"}
}
`},
	{name: "twohubs", rule: report.RuleLockOrder, code: orders + `
func routes() []string {
	first, second := &hub{}, &hub{}
	http.HandleFunc("/ab", first.ab)
	http.HandleFunc("/ba", second.ba)
	return []string{"/ab", "/ba"}
}
`},
	{name: "gatedorders", code: orders + `
var gate sync.Mutex

func (h *hub) gatedAB(w http.ResponseWriter, r *http.Request) { gate.Lock(); defer gate.Unlock(); h.ab(w, r) }
func (h *hub) gatedBA(w http.ResponseWriter, r *http.Request) { gate.Lock(); defer gate.Unlock(); h.ba(w, r) }

func routes() []string {
	h := &hub{}
	http.HandleFunc("/ab", h.gatedAB)
	http.HandleFunc("/ba", h.gatedBA)
	return []string{"/ab", "/ba"}
}
`},
	{name: "orderstwogates", rule: report.RuleLockOrder, shows: "deadlock", code: orders + `
var first, second sync.Mutex

func (h *hub) gatedAB(w http.ResponseWriter, r *http.Request) { first.Lock(); defer first.Unlock(); h.ab(w, r) }
func (h *hub) gatedBA(w http.ResponseWriter, r *http.Request) { second.Lock(); defer second.Unlock(); h.ba(w, r) }

func routes() []string {
	h := &hub{}
	http.HandleFunc("/ab", h.gatedAB)
	http.HandleFunc("/ba", h.gatedBA)
	return []string{"/ab", "/ba"}
}
`},
	{name: "readtwice", rule: report.RuleSelfDeadlock, shows: "deadlock", code: readers + `
func routes() []string {
	h := &hub{}
	http.HandleFunc("/get", h.get)
	http.HandleFunc("/put", h.put)
	return []string{"/get", "/put"}
}
`},
	{name: "readtwicetwohubs", rule: report.RuleSelfDeadlock, code: readers + `
func routes() []string {
	a, b := &hub{}, &hub{}
	http.HandleFunc("/get", a.get)
	http.HandleFunc("/put", b.put)
	return []string{"/get", "/put"}
}
`},
	{name: "readtwicegated", rule: report.RuleSelfDeadlock, code: readers + `
var gate sync.Mutex

func (h *hub) gatedGet(w http.ResponseWriter, r *http.Request) { gate.Lock(); defer gate.Unlock(); h.get(w, r) }
func (h *hub) gatedPut(w http.ResponseWriter, r *http.Request) { gate.Lock(); defer gate.Unlock(); h.put(w, r) }

func routes() []string {
	h := &hub{}
	http.HandleFunc("/get", h.gatedGet)
	http.HandleFunc("/put", h.gatedPut)
	return []string{"/get", "/put"}
}
`},
	{name: "readtwiceonegate", rule: report.RuleSelfDeadlock, code: readers + `
var gate sync.Mutex

func (h *hub) gatedPut(w http.ResponseWriter, r *http.Request) { gate.Lock(); defer gate.Unlock(); h.put(w, r) }

func (h *hub) sum(w http.ResponseWriter, r *http.Request) {
	gate.Lock()
	defer gate.Unlock()
	h.mu.RLock()
	defer h.mu.RUnlock()
	runtime.Gosched()
	h.total()
}

func routes() []string {
	h := &hub{}
	http.HandleFunc("/sum", h.sum)
	http.HandleFunc("/put", h.gatedPut)
	return []string{"/sum", "/put"}
}
`},
	{name: "readtwicewithstart", rule: report.RuleSelfDeadlock, code: readers + `
func routes() []string {
	h := &hub{}
	h.put(nil, nil)
	http.HandleFunc("/get", h.get)
	return []string{"/get"}
}
`},
	{name: "callback", rule: report.RuleLockOrder, shows: "deadlock", code: `
type hub struct {
	mu sync.Mutex
	n  int
	s  *store.Store
}

func (h *hub) Changed(n int) { h.mu.Lock(); h.n = n; h.mu.Unlock() }

func (h *hub) add(w http.ResponseWriter, r *http.Request)    { h.mu.Lock(); defer h.mu.Unlock(); runtime.Gosched(); h.s.Set() }
func (h *hub) notify(w http.ResponseWriter, r *http.Request) { h.s.Notify(h) }

func routes() []string {
	h := &hub{s: store.New()}
	http.HandleFunc("/add", h.add)
	http.HandleFunc("/notify", h.notify)
	return []string{"/add", "/notify"}
}
`},
	{name: "messages", rule: report.RuleRequestRace, shows: "race", code: counts + `
func routes() []string {
	c := &counter{}
	events.HandleFunc(c.count())
	return []string{"/send"}
}
`},
	{name: "sessions", code: `
type session struct{ hits int }

func (s *session) Data(string) { s.hits++ }

func open() events.Session { return &session{} }

func routes() []string {
	events.HandleSessions(open)
	return []string{"/send"}
}
`},
	{name: "worker", rule: report.RuleProtectedData, code: watcher + `
func routes() []string {
	w := &watch{s: store.New()}
	events.OnMessage(w.set)
	events.OnMessage(w.peek)
	return []string{"/send"}
}
`},
	{name: "listeners", rule: report.RuleProtectedData, code: watcher + `
func routes() []string {
	w := &watch{s: store.New()}
	events.Listen(w.set)
	events.Listen(w.peek)
	return []string{"/send"}
}
`},
	{name: "opensessions", code: `
type session struct{ hits int }

func (s *session) Data(string) { s.hits++ }

func open() events.Session { return &session{} }

func routes() []string {
	events.KeepSessions(open)
	return []string{"/send"}
}
`},
	{name: "token", code: counts + `
func routes() []string {
	c := &counter{}
	events.HandleAlone(c.count())
	return []string{"/send"}
}
`},
	{name: "turn", code: counts + `
func routes() []string {
	c := &counter{}
	events.HandleInTurn(c.count())
	return []string{"/send"}
}
`},
	{name: "period", rule: report.RuleProtectedData, shows: "race", code: watcher + `
func (w *watch) get(http.ResponseWriter, *http.Request) { w.peek("") }

func routes() []string {
	w := &watch{s: store.New()}
	events.Every(time.Microsecond, w.refresh)
	http.HandleFunc("/get", w.get)
	return []string{"/get"}
}
`},
	{name: "inside", rule: report.RuleProtectedData, shows: "race", code: watcher + `
func (w *watch) get(http.ResponseWriter, *http.Request) { events.Do(func() { w.peek("") }) }
func (w *watch) put(http.ResponseWriter, *http.Request) { w.refresh() }

func routes() []string {
	w := &watch{s: store.New()}
	http.HandleFunc("/get", w.get)
	http.HandleFunc("/put", w.put)
	return []string{"/get", "/put"}
}
`},
	{name: "insidelock", rule: report.RuleProtectedData, code: watcher + `
func (w *watch) get(http.ResponseWriter, *http.Request) { events.DoAlone(func() { w.peek("") }) }
func (w *watch) put(http.ResponseWriter, *http.Request) { events.DoAlone(func() { w.refresh() }) }

func routes() []string {
	w := &watch{s: store.New()}
	http.HandleFunc("/get", w.get)
	http.HandleFunc("/put", w.put)
	return []string{"/get", "/put"}
}
`},
}

const counts = `
type counter struct{ hits int }

func (c *counter) count() func(string) { return func(string) { c.hits++ } }
`

const watcher = `
type watch struct{ s *store.Store }

func (w *watch) set(string)  { w.s.Set() }
func (w *watch) peek(string) { w.s.Peek() }
func (w *watch) refresh()    { w.s.Set() }
`

const server = `
type server struct{ s *store.Store }

func (sv *server) set(w http.ResponseWriter, r *http.Request)  { sv.s.Set() }
func (sv *server) peek(w http.ResponseWriter, r *http.Request) { sv.s.Peek() }
`

// shelves is a program without the method put of a shelf.
const shelves = `
type shelf struct {
	mu    sync.Mutex
	items map[string]int
}

func newShelf() *shelf { return &shelf{items: map[string]int{"a": 1}} }

func (s *shelf) all() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.items
}

type library struct{ main, old *shelf }

func oneOf(a, b *shelf, first bool) map[string]int {
	if first {
		return a.all()
	}
	return b.all()
}

func (l *library) list(w http.ResponseWriter, r *http.Request)    { _ = l.main.all()["a"] }
func (l *library) listOld(w http.ResponseWriter, r *http.Request) { _ = l.old.all()["a"] }
func (l *library) listOne(w http.ResponseWriter, r *http.Request) { _ = oneOf(l.main, l.old, false)["a"] }
func (l *library) add(w http.ResponseWriter, r *http.Request)     { l.main.put() }
`

const orders = `
type hub struct {
	a, b sync.Mutex
	n    int
}

func (h *hub) ab(w http.ResponseWriter, r *http.Request) {
	h.a.Lock()
	defer h.a.Unlock()
	runtime.Gosched()
	h.b.Lock()
	h.n++
	h.b.Unlock()
}

func (h *hub) ba(w http.ResponseWriter, r *http.Request) {
	h.b.Lock()
	defer h.b.Unlock()
	runtime.Gosched()
	h.a.Lock()
	h.n++
	h.a.Unlock()
}
`

// readers has a request that gets one read lock two times.
const readers = `
type hub struct {
	mu sync.RWMutex
	n  int
}

func (h *hub) total() int { h.mu.RLock(); defer h.mu.RUnlock(); return h.n }

func (h *hub) get(w http.ResponseWriter, r *http.Request) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	runtime.Gosched()
	h.total()
}

func (h *hub) put(w http.ResponseWriter, r *http.Request) { h.mu.Lock(); h.n++; h.mu.Unlock() }
`

// proofStore is a package of each case. Peek reads without the lock.
const proofStore = `package store

import (
	"runtime"
	"sync"
)

type Store struct {
	mu sync.RWMutex
	n  int
}

type Listener interface{ Changed(int) }

func New() *Store { return &Store{} }

func (s *Store) Get() int          { s.mu.RLock(); defer s.mu.RUnlock(); return s.n }
func (s *Store) Next() int         { s.mu.RLock(); defer s.mu.RUnlock(); return s.n + 1 }
func (s *Store) Set()              { s.mu.Lock(); s.n = 1; s.mu.Unlock() }
func (s *Store) Notify(l Listener) { s.mu.Lock(); defer s.mu.Unlock(); runtime.Gosched(); l.Changed(s.n) }
func (s *Store) Peek() int         { return s.n }
`

// proofEvents is a library of each case. It runs the functions of the other packages in different ways.
const proofEvents = `package events

import (
	"net/http"
	"sync"
	"time"
)

type Handler interface{ Handle(message string) }

type HandlerFunc func(message string)

func (f HandlerFunc) Handle(message string) { f(message) }

type Session interface{ Data(message string) }

type queue chan string

func (q queue) Receive() (string, error) { return <-q, nil }

func newQueue() queue {
	q := make(queue)
	http.HandleFunc("/send", func(http.ResponseWriter, *http.Request) { q <- "message" })
	return q
}

type server struct {
	handler Handler
	open    func() Session
	alone   AloneFunc
	turn    TurnFunc
	token   chan bool
	q       queue
}

// HandleFunc runs f in a goroutine for each message.
func HandleFunc(f func(string)) { go (&server{handler: HandlerFunc(f), q: newQueue()}).run() }

func (s *server) run() {
	for {
		message, err := s.q.Receive()
		if err != nil {
			return
		}
		go s.handler.Handle(message)
	}
}

// HandleSessions makes a session for each message.
func HandleSessions(open func() Session) { go (&server{open: open, q: newQueue()}).runSessions() }

func (s *server) runSessions() {
	for {
		message, err := s.q.Receive()
		if err != nil {
			return
		}
		go s.serve(s.open(), message)
	}
}

func (s *server) serve(session Session, message string) {
	session.Data(message)
	session.Data(message)
}

var (
	sessionsMu sync.Mutex
	sessions   = make(map[int]Session)
)

// KeepSessions makes a session for each message, and keeps it in a package variable.
func KeepSessions(open func() Session) { go (&server{open: open, q: newQueue()}).keepSessions() }

func (s *server) keepSessions() {
	for id := 0; ; id++ {
		message, err := s.q.Receive()
		if err != nil {
			return
		}
		keep(sessions, id, s.open())
		go s.use(id, message)
	}
}

func keep(all map[int]Session, id int, session Session) {
	sessionsMu.Lock()
	all[id] = session
	sessionsMu.Unlock()
}

func (s *server) use(id int, message string) {
	sessionsMu.Lock()
	session := sessions[id]
	sessionsMu.Unlock()
	session.Data(message)
}

// AloneFunc runs in a goroutine for each message, but only one at a time.
type AloneFunc func(message string)

func HandleAlone(f AloneFunc) { handleSome(f, 1) }

func handleSome(f AloneFunc, limit int) {
	go (&server{alone: f, token: make(chan bool, limit), q: newQueue()}).runAlone()
}

func (s *server) runAlone() {
	for {
		message, err := s.q.Receive()
		if err != nil {
			return
		}
		s.token <- true
		go func() {
			s.alone(message)
			<-s.token
		}()
	}
}

// HandleInTurn runs f in a goroutine for each message. The goroutines wait for each other.
func HandleInTurn(f TurnFunc) { go (&server{turn: f, token: make(chan bool, 1), q: newQueue()}).runInTurn() }

type TurnFunc func(message string)

func (s *server) runInTurn() {
	for {
		message, err := s.q.Receive()
		if err != nil {
			return
		}
		go func() {
			s.token <- true
			s.turn(message)
			<-s.token
		}()
	}
}

type MessageFunc func(message string)

// Listen is OnMessage for a function without a type name.
func Listen(f func(string)) { OnMessage(MessageFunc(f)) }

var (
	mu        sync.Mutex
	listeners []MessageFunc
	start     sync.Once
)

// OnMessage runs all the functions in one goroutine.
func OnMessage(f MessageFunc) {
	mu.Lock()
	listeners = append(listeners, f)
	mu.Unlock()
	start.Do(func() { go work(newQueue()) })
}

func work(q queue) {
	for message := range q {
		mu.Lock()
		all := listeners
		mu.Unlock()
		for _, f := range all {
			f(message)
		}
	}
}

// Every runs f again and again in a goroutine.
func Every(d time.Duration, f func()) {
	go func() {
		for {
			f()
			time.Sleep(d)
		}
	}()
}

// Do runs f. DoAlone does this with a lock.
func Do(f func())      { f() }
func DoAlone(f func()) { mu.Lock(); defer mu.Unlock(); f() }
`

// proofMain is the start of the command of each case.
const proofMain = `package main

import (
	"context"
	"net/http"
	"runtime"
	"sync"
	"time"
%[2]s
	"example.com/demo/%[1]s/store"
)

var (
	_ context.Context
	_ sync.Mutex
	_ store.Store
%[3]s	_ time.Time
)

func main() {
	routes()
	runtime.GC()
	http.ListenAndServe("localhost:0", nil)
}
`

// proofRun sends many requests to all the handlers of a case at the same time.
const proofRun = `package main

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRequests(t *testing.T) {
	var requests sync.WaitGroup
	var finished atomic.Int64
	for _, path := range routes() {
		for range 4 {
			requests.Go(func() {
				for range 2000 {
					http.DefaultServeMux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", path, nil))
					finished.Add(1)
				}
			})
		}
	}
	done := make(chan bool)
	go func() { requests.Wait(); close(done) }()
	for last, idle := int64(-1), 0; ; {
		select {
		case <-done:
			return
		case <-time.After(time.Second):
		}
		if n := finished.Load(); n == last {
			idle++
			if idle >= 2 {
				t.Fatal("DEADLOCK")
			}
		} else {
			last, idle = n, 0
		}
	}
}
`

// TestProofsOccur compares the confidence of findings with what really occurs. It analyzes small servers, and then runs
// them with the race detector. Each proven finding must be a race or a deadlock of its server. In a server without a
// race or a deadlock, no finding can be proven.
func TestProofsOccur(t *testing.T) {
	if testing.Short() {
		t.Skip("the test builds the standard library with the race detector")
	}
	t.Parallel()
	proofCases := slices.Concat(proofCases, firstCases, startCases, objectCases)
	files := map[string]string{"go.mod": "module example.com/demo\n\ngo 1.25\n"}
	pkgArgs := make([]string, 0, len(proofCases))
	for _, tc := range proofCases {
		files[tc.name+"/store/store.go"] = proofStore + tc.store
		eventsImp, eventsRef := "", ""
		if strings.Contains(tc.code, "events.") {
			files[tc.name+"/events/events.go"] = proofEvents
			eventsImp = fmt.Sprintf("\n\t\"example.com/demo/%s/events\"", tc.name)
			eventsRef = "\t_ events.Handler\n"
		}
		files[tc.name+"/main.go"] = fmt.Sprintf(proofMain, tc.name, eventsImp, eventsRef) + tc.code
		files[tc.name+"/run_test.go"] = proofRun
		pkgArgs = append(pkgArgs, "./"+tc.name)
	}
	dir := clitest.WriteModule(t, files)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// Run all servers in one go test invocation so go shares the build graph and skips redundant vet passes, overlapping with gotcha analysis.
	var (
		runs serverRuns
		wg   sync.WaitGroup
	)
	wg.Go(func() {
		runs = runServers(ctx, dir, pkgArgs)
		// A race that does not show in one run can show in the next one.
		for range 3 {
			var again []string
			for _, tc := range proofCases {
				if tc.shows == "race" && runs.passed[tc.name] {
					again = append(again, "./"+tc.name)
				}
			}
			if len(again) == 0 {
				return
			}
			next := runServers(ctx, dir, again)
			maps.Copy(runs.out, next.out)
			for _, name := range again {
				runs.passed[filepath.Base(name)] = next.passed[filepath.Base(name)]
			}
		}
	})
	findings := make(map[string][]report.Finding) // by the directory
	for _, f := range clitest.JSONReportIn(t, dir, "--enable=locks,races,protected-data,lock-order-inversion", "./...").Findings {
		dir := strings.TrimSuffix(strings.TrimSuffix(filepath.Dir(f.File), "/store"), "/events")
		dir = filepath.Base(dir)
		findings[dir] = append(findings[dir], f)
	}
	wg.Wait()

	if len(runs.out) == 0 && len(runs.passed) == 0 && runs.err != nil {
		if strings.Contains(string(runs.all), "-race ") {
			t.Skipf("the race detector does not run here: %v\n%s", runs.err, runs.all)
		}
		t.Fatalf("the servers do not build: %v\n%s", runs.err, runs.all)
	}

	for _, tc := range proofCases {
		t.Run(tc.name, func(t *testing.T) {
			var out []byte
			if buf := runs.out[tc.name]; buf != nil {
				out = buf.Bytes()
			}
			shows := ""
			switch {
			case bytes.Contains(out, []byte("DEADLOCK")):
				shows = "deadlock"
			case bytes.Contains(out, []byte("DATA RACE")):
				shows = "race"
			case !runs.passed[tc.name]:
				t.Fatalf("the server does not run: %v\n%s%s", runs.err, out, runs.other.String())
			}
			if shows != tc.shows {
				t.Fatalf("the server shows %q, want %q:\n%s", shows, tc.shows, out)
			}
			found, doubted := false, false
			for _, f := range findings[tc.name] {
				proven := f.Confidence == report.ConfidenceProven
				doubted = doubted || f.Rule == tc.doubt && !proven
				found = found || f.Rule == tc.rule && proven == (shows != "")
				place := fmt.Sprintf("%s:%d", filepath.Base(f.File), f.Line)
				switch {
				case proven && shows == "":
					t.Errorf("a false proof: %s: %s", place, f.Message)
				case proven && shows == "race" && !strings.Contains(string(out), place+" "):
					t.Errorf("the race detector does not show the proven race at %s: %s\n%s", place, f.Message, out)
				}
			}
			if !found && tc.rule != "" {
				t.Errorf("no finding of %s with the right confidence: %+v", tc.rule, findings[tc.name])
			}
			if !doubted && tc.doubt != "" {
				t.Errorf("no finding of %s with an assumption: %+v", tc.doubt, findings[tc.name])
			}
		})
	}
}

// TestProofNilField checks a race in a branch that needs a nil field. There is no proof for a field that the program possibly always sets.
func TestProofNilField(t *testing.T) {
	t.Parallel()
	const code = `package demo

import "time"

type account struct{ name string }

type holder struct{ acc *account }

func (h *holder) get() *account { return h.acc }

type export struct {
	timer *time.Timer
	acc   *account
	held  holder
	other struct{ timer *time.Timer }
	n     int
}

func NewExport() *export {
	e := &export{}
	e.attach(&account{})
	return e
}

func (e *export) attach(a *account) { e.acc = a }

func (e *export) Start() {
	if e.timer != nil {
		return
	}
	%s
}

func (e *export) clear() { e.timer = nil; e.n++ }

func (e *export) check() { %s }
`
	const (
		timer = "e.timer = time.AfterFunc(time.Second, e.check)"
		both  = "go e.check(); e.n++"
		open  = "The field export.acc can be nil when the goroutine runs."
	)
	for _, tc := range []struct{ name, start, check, open string }{
		{"a timer", timer, "e.clear()", ""},
		{"a timer and a nil field", timer, "acc := e.acc; if acc == nil { e.clear(); return }; println(acc.name)", open},
		{"a timer and the same field", timer, "if e.timer == nil { return }; e.timer.Stop()", ""},
		{"a timer and a method of a field", timer, "if e.held.get() == nil { e.clear() }", ""},
		{"a timer and a field with the same name", timer, "if e.other.timer == nil { e.clear() }", ""},
		{"a goroutine", both, "e.clear()", ""},
		{"a goroutine and a nil field", both, "if e.acc == nil { e.clear() }", open},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{"demo.go": fmt.Sprintf(code, tc.start, tc.check)})
			findings := clitest.JSONReportIn(t, dir, "--enable=goroutine-race", "./...").Findings
			if len(findings) != 1 {
				t.Fatalf("%d findings, want 1: %+v", len(findings), findings)
			}
			if f := findings[0]; (f.Confidence == report.ConfidenceProven) != (tc.open == "") || strings.Join(f.Assumptions, " ") != tc.open {
				t.Errorf("%s with the assumptions %q, want %q", f.Confidence, f.Assumptions, tc.open)
			}
		})
	}
}

// TestReadAssumptions checks what gotcha tells about an incomplete read that has no proof.
func TestReadAssumptions(t *testing.T) {
	t.Parallel()
	const code = `package demo

import (
	"bufio"
	"database/sql"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os/exec"
)

var (
	_ bufio.Scanner
	_ sql.Rows
	_ binary.ByteOrder
	_ io.Reader
	_ net.Conn
	_ http.Response
	_ exec.Cmd
)

%s
`
	const (
		scan   = "for s.Scan() { n += len(s.Text()) }; return n }"
		decode = "buf := make([]byte, 4); if _, err := c.Read(buf); err != nil { return 0 }; "
	)
	for _, tc := range []struct{ name, code, open string }{
		{"a command", "func Demo(cmd *exec.Cmd) (n int) { out, _ := cmd.StdoutPipe(); s := bufio.NewScanner(out); " + scan,
			"The command can write a line of more than 64 KB."},
		{"a response", "func Demo(resp *http.Response, use func(string)) { s := bufio.NewScanner(resp.Body); for s.Scan() { use(s.Text()) } }",
			"The connection can fail while the loop reads the response, or the response can have a line of more than 64 KB."},
		{"a response with a limit", "func Demo(resp *http.Response, use func(string)) { s := bufio.NewScanner(resp.Body); s.Buffer(nil, 1<<20); for s.Scan() { use(s.Text()) } }",
			"The connection can fail while the loop reads the response."},
		{"the length of a response", "func Demo(resp *http.Response) (n int) { s := bufio.NewScanner(resp.Body); " + scan, ""},
		{"rows", "func Demo(query func() *sql.Rows) (n int) { rows := query(); for rows.Next() { n++ }; return n }", ""},
		{"rows for an unknown function", "func Demo(query func() *sql.Rows, use func(string)) { rows := query(); for rows.Next() { var s string; rows.Scan(&s); use(s) } }",
			"The function needs all the rows."},
		{"rows and a condition", "func Demo(query func() *sql.Rows, all bool) error { rows := query(); for rows.Next() {}; if all { return nil }; return io.EOF }",
			"The query changes data, such as INSERT with RETURNING."},
		{"an unknown stream", "func Demo(c net.Conn) uint32 { " + decode + "return binary.BigEndian.Uint32(buf) }",
			"The stream can give its data in parts."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{"demo.go": fmt.Sprintf(code, tc.code)})
			findings := clitest.JSONReportIn(t, dir, "--enable=unchecked-iteration-error,short-read", "./...").Findings
			if len(findings) != 1 {
				t.Fatalf("%d findings, want 1: %+v", len(findings), findings)
			}
			if f := findings[0]; (f.Confidence == report.ConfidenceProven) != (tc.open == "") || strings.Join(f.Assumptions, " ") != tc.open {
				t.Errorf("%s with the assumptions %q, want %q", f.Confidence, f.Assumptions, tc.open)
			}
		})
	}
}

// serverRuns has the results of the servers of the proof cases, by the name of the case.
type serverRuns struct {
	out    map[string]*bytes.Buffer
	passed map[string]bool
	all    []byte       // the complete output of go test
	other  bytes.Buffer // the part of the output that belongs to no case
	err    error
}

// runServers runs the tests of the packages with the race detector.
func runServers(ctx context.Context, dir string, packages []string) serverRuns {
	runs := serverRuns{out: make(map[string]*bytes.Buffer), passed: make(map[string]bool)}
	cmd := exec.CommandContext(ctx, "go", append([]string{"test", "-race", "-vet=off", "-count=1", "-json"}, packages...)...)
	cmd.Dir = dir
	runs.all, runs.err = cmd.CombinedOutput()
	scanner := bufio.NewScanner(bytes.NewReader(runs.all))
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	for scanner.Scan() {
		line := scanner.Bytes()
		var ev struct {
			Action  string
			Package string
			Test    string
			Output  string
		}
		if err := json.Unmarshal(line, &ev); err != nil || ev.Package == "" {
			runs.other.Write(line)
			runs.other.WriteByte('\n')
			continue
		}
		name := filepath.Base(ev.Package)
		switch ev.Action {
		case "output", "build-output":
			buf := runs.out[name]
			if buf == nil {
				buf = new(bytes.Buffer)
				runs.out[name] = buf
			}
			buf.WriteString(ev.Output)
		case "pass":
			if ev.Test == "" {
				runs.passed[name] = true
			}
		}
	}
	return runs
}
