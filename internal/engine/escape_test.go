package engine

import (
	"go/types"
	"testing"

	"golang.org/x/tools/go/ssa"
)

const escapeSrc = `package p

import "sync"

type Store struct {
	mu   sync.Mutex
	data map[string]int
	n    int
}

type Outer struct {
	s     *Store
	items []*Store
	byKey map[string]*Store
}

type holder struct{ s *Store }

var global *Store

func (s *Store) run() {}
func use(s *Store)    {}

func newStore() *Store {
	s := &Store{}
	s.data = map[string]int{}
	return s
}

func localOnly() int {
	s := &Store{}
	s.n = 1
	use(s)
	return s.n
}

func syncClosure() {
	s := &Store{}
	func() { s.n++ }()
}

func goMethod() *Store {
	s := &Store{}
	go s.run()
	return s
}

func goArg() {
	s := &Store{}
	go use(s)
}

func goClosure() {
	s := &Store{}
	go func() { s.n++ }()
}

func chanSend(ch chan *Store) {
	s := &Store{}
	ch <- s
}

func storeGlobal() {
	s := &Store{}
	global = s
}

func storeParamField(o *Outer) {
	s := &Store{}
	o.s = s
}

func storeParamSlice(o *Outer) {
	s := &Store{}
	o.items[0] = s
}

func storeParamMap(o *Outer) {
	s := &Store{}
	o.byKey["k"] = s
}

func viaHolder() {
	s := &Store{}
	h := &holder{s: s}
	go func() { h.s.n++ }()
}

func fieldAddrEscape(ch chan *int) {
	s := &Store{}
	ch <- &s.n
}

var (
	globalSlice []*Store
	globalMap   map[string]*Store
)

type runner interface{ run() }

func appendParam(o *Outer) {
	s := &Store{}
	o.items = append(o.items, s)
}

func appendGlobal() {
	s := &Store{}
	globalSlice = append(globalSlice, s)
}

func selectSend(ch chan *Store) {
	s := &Store{}
	select {
	case ch <- s:
	default:
	}
}

func holderLoad() {
	s := &Store{}
	h := &holder{s: s}
	go use(h.s)
}

func sliceLiteralRange() {
	s := &Store{}
	for _, x := range []*Store{s} {
		go use(x)
	}
}

func mapLiteralGlobal() {
	s := &Store{}
	globalMap = map[string]*Store{"a": s}
}

func madeSliceGlobal(n int) {
	s := &Store{}
	x := make([]*Store, n)
	x[0] = s
	globalSlice = x
}

func storeUnresolvedParam(a, b *Outer, c bool) {
	s := &Store{}
	o := a
	if c {
		o = b
	}
	o.s = s
}

func storeViaParamMap(m map[string]*Outer) {
	s := &Store{}
	m["k"].s = s
}

func nestedClosureGo() {
	s := &Store{}
	f := func() { go func() { s.n++ }() }
	f()
}

func closureStoresGlobal() {
	s := &Store{}
	func() { global = s }()
}

func typeAssertGo() {
	s := &Store{}
	if r, ok := any(s).(runner); ok {
		go r.run()
	}
}

// Traps: the object must stay fresh in the functions below.

func localHolderOnly() int {
	s := &Store{}
	h := &holder{s: s}
	return h.s.n
}

func localSliceOnly() int {
	s := &Store{}
	xs := []*Store{s}
	xs = append(xs, s)
	return len(xs)
}

func selfReference() *Outer {
	o := &Outer{}
	o.byKey = map[string]*Store{}
	o.items = make([]*Store, 0, 4)
	return o
}

func childEscapes() *Outer {
	o := &Outer{}
	o.s = &Store{}
	go o.s.run()
	return o
}
`

// objAlloc returns the first allocation in fn of the named struct type.
func objAlloc(t *testing.T, fn *ssa.Function, typeName string) *ssa.Alloc {
	t.Helper()
	alloc, ok := findInstr(fn, func(a *ssa.Alloc) bool {
		named, ok := a.Type().(*types.Pointer).Elem().(*types.Named)
		return ok && named.Obj().Name() == typeName
	})
	if !ok {
		t.Fatalf("no %s allocation found", typeName)
	}
	return alloc
}

func storeAlloc(t *testing.T, fn *ssa.Function) *ssa.Alloc {
	t.Helper()
	return objAlloc(t, fn, "Store")
}

func TestEscapes(t *testing.T) {
	res := buildSSA(t, escapeSrc)
	tests := []struct {
		fn       string
		escapes  bool
		returned bool // checked only for fresh allocations
	}{
		{"newStore", false, true},
		{"localOnly", false, false},
		{"syncClosure", false, false},
		{"goMethod", true, false},
		{"goArg", true, false},
		{"goClosure", true, false},
		{"chanSend", true, false},
		{"storeGlobal", true, false},
		{"storeParamField", true, false},
		{"storeParamSlice", true, false},
		{"storeParamMap", true, false},
		{"viaHolder", true, false},
		{"fieldAddrEscape", true, false},
		{"appendParam", true, false},
		{"appendGlobal", true, false},
		{"selectSend", true, false},
		{"holderLoad", true, false},
		{"sliceLiteralRange", true, false},
		{"mapLiteralGlobal", true, false},
		{"madeSliceGlobal", true, false},
		{"storeUnresolvedParam", true, false},
		{"storeViaParamMap", true, false},
		{"nestedClosureGo", true, false},
		{"closureStoresGlobal", true, false},
		{"typeAssertGo", true, false},
		{"localHolderOnly", false, false},
		{"localSliceOnly", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.fn, func(t *testing.T) {
			fn := srcFunc(t, res, tt.fn)
			alloc := storeAlloc(t, fn)
			if got := EscapesToConcurrency(alloc, fn); got != tt.escapes {
				t.Errorf("EscapesToConcurrency = %v, want %v", got, tt.escapes)
			}
			returned, fresh := FindFreshAllocations(fn)[alloc]
			if fresh == tt.escapes {
				t.Errorf("fresh = %v, want %v", fresh, !tt.escapes)
			}
			if fresh && returned != tt.returned {
				t.Errorf("returned = %v, want %v", returned, tt.returned)
			}
		})
	}
}

// An object stays fresh when only an object that it points to escapes, or
// when it only receives pointers to other local memory.
func TestOuterObjectStaysFresh(t *testing.T) {
	res := buildSSA(t, escapeSrc)
	for _, name := range []string{"selfReference", "childEscapes"} {
		fn := srcFunc(t, res, name)
		alloc := objAlloc(t, fn, "Outer")
		if returned, fresh := FindFreshAllocations(fn)[alloc]; !fresh || !returned {
			t.Errorf("%s: fresh = %v, returned = %v; want true, true", name, fresh, returned)
		}
	}
}

// An escape inside a closure is reported at the instruction of the traced
// function that creates the closure.
func TestClosureEscapeIsReportedInParent(t *testing.T) {
	res := buildSSA(t, escapeSrc)
	fn := srcFunc(t, res, "nestedClosureGo")
	escapes := ConcurrencyEscapes(storeAlloc(t, fn), fn)
	if len(escapes) == 0 {
		t.Fatal("no escape found")
	}
	for _, e := range escapes {
		if e.Parent() != fn {
			t.Errorf("escape %v belongs to %s, want %s", e, e.Parent(), fn)
		}
	}
}

func TestConcurrencyEscapesPosition(t *testing.T) {
	res := buildSSA(t, escapeSrc)
	fn := srcFunc(t, res, "goMethod")
	escapes := ConcurrencyEscapes(storeAlloc(t, fn), fn)
	if len(escapes) != 1 {
		t.Fatalf("got %d escape points, want 1", len(escapes))
	}
	if _, ok := escapes[0].(*ssa.Go); !ok {
		t.Errorf("escape point is %T, want *ssa.Go", escapes[0])
	}
}
