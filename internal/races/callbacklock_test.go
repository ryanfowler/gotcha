package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestCallbackUnderLock checks callbacks that a function of a different package runs with a lock.
func TestCallbackUnderLock(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"db/db.go": `package db

import "sync"

type DB struct{ mu sync.RWMutex }

func (d *DB) Update(f func()) { d.mu.Lock(); defer d.mu.Unlock(); f() }
func (d *DB) View(f func())   { d.mu.RLock(); defer d.mu.RUnlock(); f() }
func (d *DB) After(f func())  { d.mu.Lock(); d.mu.Unlock(); f() }

func (d *DB) begin(write bool) {
	if write {
		d.mu.Lock()
	} else {
		d.mu.RLock()
	}
}

// Tx keeps the lock that begin takes.
func (d *DB) Tx(f func()) { d.begin(true); defer d.mu.Unlock(); f() }

func (d *DB) Later(f func()) {
	go func() { d.mu.Lock(); defer d.mu.Unlock(); f() }()
}

func (d *DB) LaterView(f func()) {
	go func() { d.mu.RLock(); defer d.mu.RUnlock(); f() }()
}
`,
		"far/far.go": `package far

import "db"

type Store struct{ DB *db.DB }

func (s *Store) Do(f func()) { s.DB.Update(f) }
`,
		"app/app.go": `package app

import (
	"db"
	"far"
	"net/http"
)

type S struct {
	db                                          *db.DB
	far                                         *far.Store
	update, view, after, one, tx, later, through, readers, named int
}

func (s *S) Update(http.ResponseWriter, *http.Request)  { s.db.Update(func() { s.update++ }) }
func (s *S) View(http.ResponseWriter, *http.Request)    { s.db.View(func() { s.view++ }) }
func (s *S) After(http.ResponseWriter, *http.Request)   { s.db.After(func() { s.after++ }) }
func (s *S) One(http.ResponseWriter, *http.Request)     { s.db.Update(func() { s.one++ }) }
func (s *S) Read(http.ResponseWriter, *http.Request)    { println(s.one) }
func (s *S) Tx(http.ResponseWriter, *http.Request)      { s.db.Tx(func() { s.tx++ }) }
func (s *S) Later(http.ResponseWriter, *http.Request)   { s.db.Later(func() { s.later++ }) }
func (s *S) Through(http.ResponseWriter, *http.Request) { s.far.Do(func() { s.through++ }) }

func Register(s *S) {
	http.HandleFunc("/update", s.Update)
	http.HandleFunc("/view", s.View)
	http.HandleFunc("/after", s.After)
	http.HandleFunc("/one", s.One)
	http.HandleFunc("/read", s.Read)
	http.HandleFunc("/later", s.Later)
	http.HandleFunc("/through", s.Through)
}

func RegisterTx(s *S) {
	http.HandleFunc("/tx", s.Tx)
}

// Two read locks do not order the accesses.
func RegisterReaders(s *S) {
	http.HandleFunc("/", func(http.ResponseWriter, *http.Request) {
		s.db.LaterView(func() { s.readers++ })
		s.db.LaterView(func() { println(s.readers) })
	})
}

// A write lock and a read lock do.
func RegisterNamed(s *S) {
	http.HandleFunc("/a", func(http.ResponseWriter, *http.Request) { s.db.View(func() { println(s.named) }) })
	http.HandleFunc("/b", func(http.ResponseWriter, *http.Request) { s.db.Update(func() { s.named++ }) })
}

func ReadAsync(d *db.DB) {
	n := 0
	d.LaterView(func() { n++ })
	d.LaterView(func() { println(n) })
}

func MixedAsync(d *db.DB) {
	n := 0
	d.LaterView(func() { println(n) })
	d.Update(func() { n++ })
}

// The callers of the functions below decide if the two databases are one object.
func Parameters(a, b *db.DB) {
	n := 0
	go a.View(func() { println(n) })
	b.Update(func() { n = 1 })
}

func BothUpdate(a, b *db.DB) {
	n := 0
	go a.Update(func() { println(n) })
	b.Update(func() { n = 1 })
}

type Pair struct{ a, b *db.DB }

func Fields(p *Pair) {
	n := 0
	go p.a.Update(func() { println(n) })
	p.b.Update(func() { n = 1 })
}

func Elements(list []*db.DB, i, j int) {
	n := 0
	go list[i].Update(func() { println(n) })
	list[j].Update(func() { n = 1 })
}

func MapElements(m map[string]*db.DB) {
	n := 0
	go m["a"].Update(func() { println(n) })
	m["b"].Update(func() { n = 1 })
}

// These are surely two objects.
func Locals() {
	n := 0
	var a, b db.DB
	go a.Update(func() { println(n) })
	b.Update(func() { n = 1 })
}

func New() {
	n := 0
	a, b := &db.DB{}, &db.DB{}
	go a.Update(func() { println(n) })
	b.Update(func() { n = 1 })
}

// These are surely one object.
func Same(a *db.DB, p *Pair) {
	n, m := 0, 0
	go a.Update(func() { println(n) })
	a.View(func() { n = 1 })
	go p.a.Update(func() { println(m) })
	p.a.Update(func() { m = 1 })
}

// Loop starts goroutines, and not handlers.
func Loop(d *db.DB) {
	safe, unsafe := 0, 0
	for range 3 {
		go func() {
			d.Update(func() { safe++ })
			d.View(func() { unsafe++ })
		}()
	}
}
`,
	})
	want := map[string]string{
		"Register:s.view":           report.ConfidenceProven, // two readers can hold the lock
		"Register:s.after":          report.ConfidenceProven,
		"Register:s.one":            report.ConfidenceProven, // Read has no lock
		"RegisterTx:s.tx":           report.ConfidenceLikely,
		"Parameters:n":              report.ConfidenceLikely,
		"BothUpdate:n":              report.ConfidenceLikely,
		"Fields:n":                  report.ConfidenceLikely,
		"Elements:n":                report.ConfidenceLikely,
		"MapElements:n":             report.ConfidenceLikely,
		"Locals:n":                  report.ConfidenceProven,
		"New:n":                     report.ConfidenceProven,
		"Loop:unsafe":               report.ConfidenceProven,
		"RegisterReaders:s.readers": report.ConfidenceProven,
		"ReadAsync:n":               report.ConfidenceProven,
		"MixedAsync:n":              report.ConfidenceLikely,
	}
	analyzer := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	for _, r := range analyzertest.Run(discard{t}, dir, analyzer, "app") {
		for _, f := range r.Result.(*races.Result).Findings {
			if want[f.Symbol] != f.Confidence {
				t.Errorf("%s:%d: %s is %s, want %q: %s", f.File, f.Line, f.Symbol, f.Confidence, want[f.Symbol], f.Message)
			}
			delete(want, f.Symbol)
		}
	}
	for symbol := range want {
		t.Errorf("no finding for %s", symbol)
	}
}
