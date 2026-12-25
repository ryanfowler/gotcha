package engine

import (
	"fmt"
	"go/types"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis/passes/buildssa"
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
	globalInts  []int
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

func copyToGlobal() {
	s := &Store{}
	local := []*Store{s}
	copy(globalSlice, local)
}

func copyToParam(dst []*Store) {
	s := &Store{}
	local := []*Store{s}
	copy(dst, local)
}

func copyToLocalOnly() int {
	s := &Store{}
	local := []*Store{s}
	dst := make([]*Store, 1)
	copy(dst, local)
	return len(dst)
}

func copyToLocalThenGlobal() {
	s := &Store{}
	local := []*Store{s}
	dst := make([]*Store, 1)
	copy(dst, local)
	globalSlice = dst
}

func copyFreshSliceInts(n int) {
	localInts := make([]int, n)
	copy(globalInts, localInts)
}

func copyFreshSliceOfPointers(n int) {
	local := make([]*Store, n)
	copy(globalSlice, local)
}

func copyFreshArraySlice() {
	localInts := make([]int, 4)
	copy(globalInts, localInts)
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
		{"copyToGlobal", true, false},
		{"copyToParam", true, false},
		{"copyToLocalOnly", false, false},
		{"copyToLocalThenGlobal", true, false},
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

func TestEscapesCopyFreshSliceDoesNotEscape(t *testing.T) {
	res := buildSSA(t, escapeSrc)
	for _, name := range []string{"copyFreshSliceInts", "copyFreshSliceOfPointers"} {
		t.Run(name, func(t *testing.T) {
			fn := srcFunc(t, res, name)
			ms, ok := findInstr(fn, func(*ssa.MakeSlice) bool { return true })
			if !ok {
				t.Fatalf("no MakeSlice found in %s", name)
			}
			if EscapesToConcurrency(ms, fn) {
				t.Errorf("%s: EscapesToConcurrency(MakeSlice) = true, want false", name)
			}
		})
	}
	t.Run("copyFreshArraySlice", func(t *testing.T) {
		fn := srcFunc(t, res, "copyFreshArraySlice")
		alloc, ok := findInstr(fn, func(*ssa.Alloc) bool { return true })
		if !ok {
			t.Fatal("no Alloc found in copyFreshArraySlice")
		}
		if EscapesToConcurrency(alloc, fn) {
			t.Error("copyFreshArraySlice: EscapesToConcurrency(Alloc) = true, want false")
		}
	})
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

const freshSrc = `package p

type T struct {
	n     int
	child *T
}

var sink *T

func use(*T) {}

func newT() *T { return &T{} }

func beforeAndAfter() *T {
	t := &T{}
	t.n = 1 // before
	sink = t
	t.n = 2 // after
	return t
}

func inLoop(k int) {
	t := &T{}
	for i := 0; i < k; i++ {
		t.n = i // loop
		sink = t
	}
}

func throughChild() {
	t := &T{}
	t.child = &T{}
	t.child.n = 1 // child
}

func fromCall() {
	t := newT()
	t.n = 1 // call
}

func fromParam(t *T) {
	t.n = 1 // param
}

func syncClosure() {
	t := &T{}
	func() { t.n = 1 }() // closure
}

func goClosure() {
	t := &T{}
	go func() { t.n = 1 }() // closure
}

var shared map[string]*T

func inLocalMap(names []string) {
	byName := map[string]*T{}
	for _, name := range names {
		t := byName[name]
		if t == nil {
			t = &T{}
			byName[name] = t
		}
		t.n = 1 // local
	}
}

func inEscapingMap(name string) {
	byName := map[string]*T{name: {}}
	shared = byName
	byName[name].n = 1 // escaping
}

func sharedInLocalMap(name string) {
	byName := map[string]*T{}
	byName[name] = shared[name]
	byName[name].n = 1 // shared
}

func throughInterface(t *T) {
	byName := map[string]*T{}
	var x any = byName
	x.(map[string]*T)["a"] = t
	byName["a"].n = 1 // asserted
}

func oneOfTwo(t *T, isNew bool) {
	if isNew {
		t = &T{}
	}
	t.n = 1 // param
}

func getPool() any { return &T{} }
func useAny(any)   {}

func poolGetEscape() {
	v := getPool()
	obj := v.(*T)
	obj.n = 1 // before
	go useAny(v)
	obj.n = 2 // after
}

func poolGetEscapeBeforeAssert() {
	v := getPool()
	go useAny(v)
	obj := v.(*T)
	obj.n = 1 // afterAssert
}

func poolGetNoEscape() {
	v := getPool()
	obj := v.(*T)
	obj.n = 1 // private
}
`

// storeAt returns the Store instruction of fn (or of a closure in fn)
// whose source line ends with the given comment.
func storeAt(t *testing.T, res *buildssa.SSA, fn *ssa.Function, comment string) *ssa.Store {
	t.Helper()
	fset := fn.Prog.Fset
	store, ok := findInstr(fn, func(s *ssa.Store) bool {
		if !s.Pos().IsValid() {
			return false
		}
		_, isField := s.Addr.(*ssa.FieldAddr)
		pos := fset.Position(s.Pos())
		line := strings.Split(freshSrc, "\n")[pos.Line-1]
		return isField && strings.HasSuffix(line, "// "+comment)
	})
	if !ok {
		t.Fatalf("no field store with comment %q in %s", comment, fn.Name())
	}
	return store
}

func TestFreshnessPrivate(t *testing.T) {
	res := buildSSA(t, freshSrc)
	isFreshCall := func(c *ssa.Call) bool {
		callee := c.Call.StaticCallee()
		return callee != nil && (callee.Name() == "newT" || callee.Name() == "getPool")
	}
	tests := []struct {
		fn, comment string
		want        bool
	}{
		{"beforeAndAfter", "before", true},
		{"beforeAndAfter", "after", false},
		{"inLoop", "loop", false}, // a later iteration runs after the escape
		{"throughChild", "child", true},
		{"fromCall", "call", true},
		{"fromParam", "param", false},
		{"syncClosure", "closure", true},
		{"goClosure", "closure", false},
		{"inLocalMap", "local", true},
		{"inEscapingMap", "escaping", false},
		{"sharedInLocalMap", "shared", false},
		{"throughInterface", "asserted", false},
		{"oneOfTwo", "param", false},
		{"poolGetEscape", "before", true},
		{"poolGetEscape", "after", false},
		{"poolGetEscapeBeforeAssert", "afterAssert", false},
		{"poolGetNoEscape", "private", true},
	}
	for _, tt := range tests {
		t.Run(tt.fn+"/"+tt.comment, func(t *testing.T) {
			store := storeAt(t, res, srcFunc(t, res, tt.fn), tt.comment)
			fresh := &Freshness{IsFreshCall: isFreshCall}
			if got := fresh.Private(store.Addr, store); got != tt.want {
				t.Errorf("Private = %v, want %v", got, tt.want)
			}
		})
	}

	t.Run("NeverEscapes/TypeAssert", func(t *testing.T) {
		fresh := &Freshness{IsFreshCall: isFreshCall}
		for _, tc := range []struct {
			fn   string
			want bool
		}{
			{"poolGetEscape", false},
			{"poolGetEscapeBeforeAssert", false},
			{"poolGetNoEscape", true},
		} {
			ta, ok := findInstr(srcFunc(t, res, tc.fn), func(*ssa.TypeAssert) bool { return true })
			if !ok {
				t.Fatalf("no TypeAssert in %s", tc.fn)
			}
			if got := fresh.NeverEscapes(ta); got != tc.want {
				t.Errorf("%s: NeverEscapes = %v, want %v", tc.fn, got, tc.want)
			}
		}
	})
}

func TestMayPrecede(t *testing.T) {
	res := buildSSA(t, `package p

type T struct{ n int }

func sink(*T) {}

func loop(k int) {
	for i := 0; i < k; i++ {
		t := &T{}
		t.n = i
		sink(t)
	}
}

func straight() {
	t := &T{}
	t.n = 1
	sink(t)
	t.n = 2
}
`)
	find := func(fn *ssa.Function) (alloc *ssa.Alloc, stores []*ssa.Store, call *ssa.Call) {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Alloc:
					alloc = x
				case *ssa.Store:
					stores = append(stores, x)
				case *ssa.Call:
					call = x
				}
			}
		}
		return alloc, stores, call
	}

	alloc, stores, call := find(srcFunc(t, res, "loop"))
	if alloc == nil || len(stores) != 1 || call == nil {
		t.Fatal("unexpected SSA form of loop")
	}
	if !MayPrecede(call, stores[0], nil) {
		t.Error("in a loop, the call can run before the store of the next iteration")
	}
	if MayPrecede(call, stores[0], alloc) {
		t.Error("the store works on a new object: the call of an earlier iteration does not count")
	}
	if !MayPrecede(stores[0], call, alloc) {
		t.Error("the store runs before the call in one iteration")
	}

	alloc, stores, call = find(srcFunc(t, res, "straight"))
	if len(stores) != 2 {
		t.Fatal("unexpected SSA form of straight")
	}
	if MayPrecede(call, stores[0], alloc) || !MayPrecede(call, stores[1], alloc) {
		t.Error("the call runs after the first store and before the second")
	}
	if MayPrecede(call, call, nil) {
		t.Error("an instruction does not precede itself")
	}
}

func TestCallSiteEscapes(t *testing.T) {
	res := buildSSA(t, `package p
type T struct{ n int }
func (t *T) M() {}
type I interface{ M() }
var sink *T
func publish(t *T) { sink = t }
func deferred(c bool) {
	t := &T{}
	if c {
		return
	}
	defer publish(t)
	t.n = 1
}
func deferredForever() {
	t := &T{}
	defer publish(t)
	for {
	}
}
func deferredInClosure() {
	t := &T{}
	func() { defer publish(t) }()
}
func invoked() {
	t := &T{}
	I(t).M()
}
func deferredInvoke() {
	t := &T{}
	defer I(t).M()
}
`)
	for _, tt := range []struct {
		fn    string
		site  string // the escape that CallSiteEscapes reports
		calls int    // the number of escapes that CallEscapes reports
		arg   int
	}{
		{"deferred", "*ssa.RunDefers", 0, 0},
		{"deferredForever", "*ssa.Defer", 0, 0},
		{"deferredInClosure", "*ssa.MakeClosure", 0, 0},
		{"invoked", "*ssa.Call", 1, ReceiverArg},
		{"deferredInvoke", "*ssa.RunDefers", 0, ReceiverArg},
	} {
		t.Run(tt.fn, func(t *testing.T) {
			fn := srcFunc(t, res, tt.fn)
			alloc := objAlloc(t, fn, "T")
			sites := CallSiteEscapes(alloc, func(_ ssa.CallInstruction, arg int) bool { return arg == tt.arg })
			if len(sites) != 1 || fmt.Sprintf("%T", sites[0]) != tt.site {
				t.Fatalf("CallSiteEscapes = %v, want one %s", sites, tt.site)
			}
			if got := CallEscapes(alloc, func(_ *ssa.Call, arg int) bool { return arg == tt.arg }); len(got) != tt.calls {
				t.Errorf("CallEscapes = %v, want %d escapes", got, tt.calls)
			}
			if EscapesToConcurrency(alloc, fn) {
				t.Error("a call is an escape without argEscapes")
			}
			if tt.fn == "deferred" {
				write, ok := findInstr(fn, func(s *ssa.Store) bool { _, ok := s.Addr.(*ssa.FieldAddr); return ok })
				if !ok || MayPrecede(sites[0], write, alloc) {
					t.Error("the deferred call can run before the write that follows the defer statement")
				}
			}
		})
	}
}

// BenchmarkFreshnessPrivate measures the usual case: a plain object that does not escape.
func BenchmarkFreshnessPrivate(b *testing.B) {
	alloc := new(ssa.Alloc)
	f := Freshness{escapes: map[ssa.Value][]ssa.Instruction{alloc: nil}}
	b.ReportAllocs()
	for b.Loop() {
		f.Private(alloc, alloc)
	}
}
