package reach

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/claim"
)

// TestNearest checks that two runs have the same object if the program makes only one, although they get it in different ways.
func TestNearest(t *testing.T) {
	const store = `package main

import "net/http"

type store struct{ n int }

func (s *store) set() { s.n++ }
func (s *store) get() int { return s.n }

var stores = make(chan *store, 2)

type backend interface {
	set()
	get() int
}

type reader struct{ b backend }

func (r *reader) serve(http.ResponseWriter, *http.Request) { r.b.get() }

type writer struct{ s *store }

func (w *writer) serve(http.ResponseWriter, *http.Request) { w.s.set() }

func use(any) {}
`
	for _, tc := range []struct {
		name, code string
		want       bool // the program shows that the objects are one object
	}{
		{"two fields lead to the object", `
type owner struct{ s *store }
func (o *owner) serve(http.ResponseWriter, *http.Request) { o.s.get() }
func main() {
	s := &store{}
	http.HandleFunc("/get", (&owner{s}).serve)
	http.HandleFunc("/set", (&writer{s}).serve)
}`, true},
		{"a run takes the object, and no other run has it then", `
func main() {
	stores <- &store{}
	http.HandleFunc("/get", func(http.ResponseWriter, *http.Request) { s := <-stores; s.get(); stores <- s })
	http.HandleFunc("/set", func(http.ResponseWriter, *http.Request) { s := <-stores; s.set(); stores <- s })
}`, false},
		{"an interface and a pointer lead to the object", `
func main() {
	s := &store{}
	http.HandleFunc("/get", (&reader{s}).serve)
	http.HandleFunc("/set", (&writer{s}).serve)
}`, true},
		{"an interface and a pointer lead to two objects", `
func main() {
	http.HandleFunc("/get", (&reader{&store{}}).serve)
	http.HandleFunc("/set", (&writer{&store{}}).serve)
}`, false},
		{"a package variable and a goroutine lead to the object", `
type owner struct{ s store }
var global owner
var ticks chan bool
func (o *owner) work() { for range ticks { o.s.get() } }
func main() {
	go global.work()
	http.HandleFunc("/set", func(http.ResponseWriter, *http.Request) { global.s.set() })
}`, true},
		{"a package variable with a pointer leads to the object", `
var global *store
func main() {
	global = &store{}
	http.HandleFunc("/get", (&reader{global}).serve)
	http.HandleFunc("/set", func(http.ResponseWriter, *http.Request) { global.set() })
}`, true},
		{"two package variables lead to two objects", `
var first, second store
var ticks chan bool
func work(s *store) { for range ticks { s.get() } }
func main() {
	go work(&first)
	http.HandleFunc("/set", func(http.ResponseWriter, *http.Request) { second.set() })
}`, false},
		{"another type can be behind the interface", `
type other struct{}
func (*other) set() {}
func (*other) get() int { return 0 }
func main() {
	s := &store{}
	use(backend(&other{}))
	http.HandleFunc("/get", (&reader{s}).serve)
	http.HandleFunc("/set", (&writer{s}).serve)
}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Join([]*Summary{analyzeSummary(t, map[string]string{"main/store.go": store, "main/main.go": "package main\n\nimport \"net/http\"\n" + tc.code}, "main")})
			met := p.overlap(&claim.Claim{
				Use:     claim.Access{Place: claim.Place{Func: "(*main.store).get"}},
				Changes: []claim.Access{{Place: claim.Place{Func: "(*main.store).set"}, Write: true}},
			})
			if got := met.evidence == claim.Proof && len(met.open) == 0; got != tc.want {
				t.Errorf("one object is %v, want %v; open: %q, gap: %+v", got, tc.want, met.open, met.gap)
			}
		})
	}
}

// TestNearestLocks checks that a proof of a deadlock needs one object for each of the two locks.
func TestNearestLocks(t *testing.T) {
	const code = `package main

import (
	"net/http"
	"sync"
)

type tree struct{ mu sync.Mutex }

type node struct {
	mu   sync.Mutex
	tree *tree
}

func (n *node) up()   { n.mu.Lock(); n.tree.mu.Lock(); n.tree.mu.Unlock(); n.mu.Unlock() }
func (n *node) down() { n.tree.mu.Lock(); n.mu.Lock(); n.mu.Unlock(); n.tree.mu.Unlock() }

type reader struct{ n *node }

func (r *reader) serve(http.ResponseWriter, *http.Request) { r.n.up() }

type writer struct{ n *node }

func (w *writer) serve(http.ResponseWriter, *http.Request) { w.n.down() }

func (w *writer) up(http.ResponseWriter, *http.Request) { w.n.up() }

func main() {
	t := &tree{}
	first, second := NODES
	http.HandleFunc("/up", HANDLER)
	http.HandleFunc("/down", (&writer{second}).serve)
}
`
	const one, two = "&node{tree: t}, (*node)(nil); second = first", "&node{tree: t}, &node{tree: t}"
	for _, tc := range []struct {
		name, nodes, handler string
		want                 bool
	}{
		{"one node", one, "(&reader{first}).serve", true},
		{"two nodes", two, "(&reader{first}).serve", false},
		{"two nodes of two writers", two, "(&writer{first}).up", false},
	} {
		files := map[string]string{"main/main.go": strings.NewReplacer("NODES", tc.nodes, "HANDLER", tc.handler).Replace(code)}
		p := Join([]*Summary{analyzeSummary(t, files, "main")})
		access := func(fn string) claim.Access {
			return claim.Access{Place: claim.Place{Func: fn, Object: claim.Object{Path: "tree.mu"}}, Also: &claim.Object{Path: "mu"}}
		}
		met := p.overlap(&claim.Claim{Use: access("(*main.node).up"), Changes: []claim.Access{access("(*main.node).down")}})
		if got := met.evidence == claim.Proof && len(met.open) == 0; got != tc.want {
			t.Errorf("%s: a proof is %v, want %v; open: %q", tc.name, got, tc.want, met.open)
		}
	}
}
