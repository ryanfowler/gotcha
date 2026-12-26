package engine

import (
	"maps"
	"slices"
	"testing"

	"golang.org/x/tools/go/ssa"
)

const keysSrc = `package p

import "sync"

type Inner struct {
	mu sync.Mutex
	n  int
}

type Store struct {
	mu    sync.Mutex
	rw    sync.RWMutex
	inner Inner
	ptr   *Inner
	data  map[string]int
	anon  struct{ x int }
}

type view struct {
	mu sync.Mutex
	n  int
}

type Emb struct {
	sync.Mutex
	n int
}

type EmbRW struct {
	*sync.RWMutex
}

type Box[T any] struct{ v T }

var (
	globalMu    sync.Mutex
	globalMuPtr *sync.Mutex
	globalStore Store
	globalPtr   *Store
	locks       map[string]*sync.Mutex
	shards      []Store
)

func getLock() *sync.Mutex { return &globalMu }

func (s *Store) direct()        { s.mu.Lock() }
func (s *Store) readLock()      { s.rw.RLock() }
func (e *Emb) embedded()        { e.Lock() }
func (e *EmbRW) embeddedRW()    { e.RLock() }
func (s *Store) nested()        { s.inner.mu.Lock() }
func (s *Store) nestedPtr()     { s.ptr.mu.Lock() }
func global()                   { globalMu.Lock() }
func globalPointer()            { globalMuPtr.Lock() }
func globalField()              { globalStore.mu.Lock() }
func globalPtrField()           { globalPtr.inner.mu.Lock() }
func second(a int, s *Store)    { s.mu.Lock() }
func paramIsLock(m *sync.Mutex) { m.Lock() }
func converted(v *view)         { v.mu.Lock() } // code can convert an *Inner to a *view
func mapLock(k string)          { locks[k].Lock() }
func sliceLock(i int)           { shards[i].mu.Lock() }
func callLock()                 { getLock().Lock() }
func local()                    { s := &Store{}; s.mu.Lock() }

func phiSame(s *Store, c bool) {
	m := &s.mu
	if c {
		m = &s.mu
	}
	m.Lock()
}

func phiDiff(a, b *Store, c bool) {
	m := &a.mu
	if c {
		m = &b.mu
	}
	m.Lock()
}

func (s *Store) closure()       { func() { s.mu.Lock() }() }
func (s *Store) closureNested() { func() { func() { s.inner.mu.Lock() }() }() }
func (s *Store) closureParam()  { func(t *Store) { t.mu.Lock() }(s) }

func (s *Store) reassigned(o *Store) {
	s = o
	func() { s.mu.Lock() }()
}

func (s *Store) reassignedInClosure(o *Store) {
	func() { s = o }()
	s.mu.Lock()
}

func phiLoop(s *Store, n int) {
	m := &s.mu
	for i := 0; i < n; i++ {
		if i%2 == 0 {
			m = &s.mu
		}
	}
	m.Lock()
}

type node struct {
	mu   sync.Mutex
	next *node
}

func phiWalk(n *node) {
	for n.next != nil {
		n = n.next
	}
	n.mu.Lock()
}

func (g *Box[T]) lockGeneric(s *Store) { s.mu.Lock() }

func (s *Store) fData() int    { return s.data["k"] }
func (s *Store) fPtr() int     { return s.ptr.n }
func (s *Store) fInner() int   { return s.inner.n }
func (s *Store) fAnon() int    { return s.anon.x }
func (b *Box[T]) fGeneric() T  { return b.v }
func fLocalAnon() int {
	v := &struct{ x int }{}
	return v.x
}
func fLocalNamed() int {
	type Store struct{ data int }
	v := &Store{}
	return v.data
}
`

func TestResolveLockKey(t *testing.T) {
	res := buildSSA(t, keysSrc)
	const pkg = "example.com/p"
	param := func(idx int, path string) LockKey {
		return LockKey{Origin: LockOriginParamField, ParamIdx: idx, FieldPath: path}
	}
	tests := []struct {
		fn   string
		want LockKey
		ok   bool
	}{
		{"direct", param(0, "mu"), true},
		{"readLock", param(0, "rw"), true},
		{"embedded", param(0, "Mutex"), true},
		{"embeddedRW", param(0, "RWMutex"), true},
		{"nested", param(0, "inner.mu"), true},
		{"nestedPtr", param(0, "ptr.mu"), true},
		{"global", LockKey{Origin: LockOriginGlobal, PkgPath: pkg, Symbol: "globalMu"}, true},
		{"globalPointer", LockKey{Origin: LockOriginGlobal, PkgPath: pkg, Symbol: "globalMuPtr"}, true},
		{"globalField", LockKey{Origin: LockOriginGlobalField, PkgPath: pkg, Symbol: "globalStore", FieldPath: "mu"}, true},
		{"globalPtrField", LockKey{Origin: LockOriginGlobalField, PkgPath: pkg, Symbol: "globalPtr", FieldPath: "inner.mu"}, true},
		{"second", param(1, "mu"), true},
		{"paramIsLock", param(0, ""), true},
		{"phiSame", param(0, "mu"), true},
		{"closure", param(0, "mu"), true},
		{"closureNested", param(0, "inner.mu"), true},
		{"phiLoop", param(0, "mu"), true},
		{"lockGeneric", param(1, "mu"), true},

		// Opaque roots.
		{"mapLock", LockKey{}, false},
		{"sliceLock", LockKey{}, false},
		{"callLock", LockKey{}, false},
		{"local", LockKey{}, false},
		{"phiDiff", LockKey{}, false},
		{"phiWalk", LockKey{}, false},
		{"closureParam", LockKey{}, false},
		{"reassigned", LockKey{}, false},
		{"reassignedInClosure", LockKey{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.fn, func(t *testing.T) {
			call, ok := findInstr(srcFunc(t, res, tt.fn), func(c *ssa.Call) bool {
				callee := c.Call.StaticCallee()
				return callee != nil && (callee.Name() == "Lock" || callee.Name() == "RLock")
			})
			if !ok {
				t.Fatal("no lock call found")
			}
			got, gotOK := ResolveLockKey(call.Call.Args[0], call.Parent())
			if gotOK != tt.ok || got != tt.want {
				t.Errorf("ResolveLockKey = %+v, %v; want %+v, %v", got, gotOK, tt.want, tt.ok)
			}
		})
	}
}

// TestStoredLockID checks that a mutex has one name in all the functions, and that a mutex behind a pointer has none.
func TestStoredLockID(t *testing.T) {
	res := buildSSA(t, keysSrc)
	names := make(map[string]string) // the name of the lock, by the word for it in want
	for fn, want := range map[string]string{
		"direct": "store", "second": "store", "globalField": "store", "closure": "store",
		"nested": "inner", "nestedPtr": "inner", "globalPtrField": "inner", "converted": "inner",
		"embedded": "embedded", "global": "global",
		"embeddedRW": "", "globalPointer": "", "paramIsLock": "",
	} {
		call, ok := findInstr(srcFunc(t, res, fn), func(c *ssa.Call) bool {
			callee := c.Call.StaticCallee()
			return callee != nil && (callee.Name() == "Lock" || callee.Name() == "RLock")
		})
		if !ok {
			t.Fatalf("%s: no lock call found", fn)
		}
		key, ok := ResolveLockKey(call.Call.Args[0], call.Parent())
		if !ok {
			t.Fatalf("%s: the lock has no key", fn)
		}
		got, ok := StoredLockID(call.Parent(), key)
		if ok != (want != "") {
			t.Errorf("%s: the name is %q, %v; want %q", fn, got, ok, want)
		} else if ok {
			if names[want] == "" {
				names[want] = got
			}
			if names[want] != got {
				t.Errorf("%s: the name is %q, but %s has the name %q", fn, got, want, names[want])
			}
		}
	}
	if different := slices.Compact(slices.Sorted(maps.Values(names))); len(different) != len(names) {
		t.Errorf("different locks have the same name: %v", names)
	}
}

func TestResolveFieldKey(t *testing.T) {
	res := buildSSA(t, keysSrc)
	const pkg = "example.com/p"
	tests := []struct {
		fn   string
		want FieldKey
		ok   bool
	}{
		{"fData", FieldKey{pkg, "Store", "data"}, true},
		{"fInner", FieldKey{pkg, "Inner", "n"}, true},
		{"fAnon", FieldKey{pkg, "Store", "anon.x"}, true},
		{"fGeneric", FieldKey{pkg, "Box", "v"}, true},
		{"fLocalAnon", FieldKey{}, false},
		{"fLocalNamed", FieldKey{}, false}, // shadows the package-level Store
	}
	for _, tt := range tests {
		t.Run(tt.fn, func(t *testing.T) {
			last := lastFieldAddr(t, srcFunc(t, res, tt.fn))
			got, gotOK := ResolveFieldKey(last)
			if gotOK != tt.ok || got != tt.want {
				t.Errorf("ResolveFieldKey = %+v, %v; want %+v, %v", got, gotOK, tt.want, tt.ok)
			}
		})
	}
}

func lastFieldAddr(t *testing.T, fn *ssa.Function) *ssa.FieldAddr {
	t.Helper()
	var last *ssa.FieldAddr
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if fa, ok := instr.(*ssa.FieldAddr); ok {
				last = fa
			}
		}
	}
	if last == nil {
		t.Fatalf("%s has no field address", fn.Name())
	}
	return last
}

func TestInlineFieldKey(t *testing.T) {
	res := buildSSA(t, keysSrc)
	for _, tc := range []struct {
		fn   string
		up   int
		want FieldKey
	}{
		{"fInner", 0, FieldKey{"example.com/p", "Inner", "n"}},
		{"fInner", 1, FieldKey{"example.com/p", "Store", "inner.n"}},
		{"fAnon", 1, FieldKey{"example.com/p", "Store", "anon.x"}},
		{"fInner", 2, FieldKey{}},
		{"fPtr", 1, FieldKey{}},
	} {
		fn := srcFunc(t, res, tc.fn)
		last := lastFieldAddr(t, fn)
		got, ok := InlineFieldKey(last, tc.up)
		if got != tc.want || ok != (tc.want != (FieldKey{})) {
			t.Errorf("%s up %d = %+v, %v, want %+v", tc.fn, tc.up, got, ok, tc.want)
		}
	}
}

func TestLockKeyPaths(t *testing.T) {
	base := LockKey{Origin: LockOriginParamField, ParamIdx: 0, FieldPath: "inner"}
	lock := base.Append("mu")
	if lock.FieldPath != "inner.mu" {
		t.Errorf("Append: got path %q", lock.FieldPath)
	}
	if rel, ok := lock.Under(base); !ok || rel != "mu" {
		t.Errorf("Under(base) = %q, %v; want mu, true", rel, ok)
	}
	if rel, ok := base.Under(base); !ok || rel != "" {
		t.Errorf("Under(self) = %q, %v; want empty, true", rel, ok)
	}
	// "innermost" has the textual prefix "inner" but is a different field.
	other := LockKey{Origin: LockOriginParamField, ParamIdx: 0, FieldPath: "innermost"}
	if _, ok := other.Under(base); ok {
		t.Error("Under accepted a non-component prefix")
	}
	if _, ok := lock.Under(LockKey{Origin: LockOriginParamField, ParamIdx: 1}); ok {
		t.Error("Under accepted a different parameter")
	}

	g := LockKey{Origin: LockOriginGlobal, PkgPath: "p", Symbol: "store"}
	gf := g.Append("mu")
	if gf.Origin != LockOriginGlobalField || gf.String() != "store.mu" {
		t.Errorf("Append on global = %+v (%s)", gf, gf)
	}
	if rel, ok := gf.Under(g); !ok || rel != "mu" {
		t.Errorf("global Under = %q, %v", rel, ok)
	}
	if got := lock.String(); got != "p0.inner.mu" {
		t.Errorf("String = %q", got)
	}
}

func TestCanonicalAndOwnerLockID(t *testing.T) {
	res := buildSSA(t, `package p

import "sync"

type EmbeddedMu struct {
	sync.Mutex
}

type Inner struct {
	mu sync.Mutex
}

type Outer struct {
	inner *Inner
	wrap  EmbeddedMu
}

type Generic[T any] struct {
	mu sync.Mutex
	v  T
}

type OuterAlias = Outer

func onOuter(o *Outer)            {}
func onAlias(o *OuterAlias)       {}
func onGeneric(g *Generic[int])   {}
func onSync(m *sync.Mutex)        {}
func onEmbedded(e *EmbeddedMu)    {}
func withClosure(o *Outer) func() { return func() { _ = o } }
`)

	// Global and global-field keys.
	if id, disp, ok := CanonicalLockID(nil, LockKey{Origin: LockOriginGlobal, PkgPath: "example.com/p", Symbol: "globalMu"}); !ok || id != "example.com/p.globalMu" || disp != "globalMu" {
		t.Errorf("global: got (%q, %q, %v)", id, disp, ok)
	}
	if id, disp, ok := CanonicalLockID(nil, LockKey{Origin: LockOriginGlobalField, PkgPath: "example.com/p", Symbol: "store", FieldPath: "mu"}); !ok || id != "example.com/p.store.mu" || disp != "store.mu" {
		t.Errorf("global field: got (%q, %q, %v)", id, disp, ok)
	}

	// Param field: CanonicalLockID keeps outer path, OwnerLockID resolves innermost owner.
	onOuter := srcFunc(t, res, "onOuter")
	nestedKey := LockKey{Origin: LockOriginParamField, ParamIdx: 0, FieldPath: "inner.mu"}
	if id, disp, ok := CanonicalLockID(onOuter, nestedKey); !ok || id != "example.com/p.Outer.inner.mu" || disp != "Outer.inner.mu" {
		t.Errorf("CanonicalLockID(nested) = (%q, %q, %v)", id, disp, ok)
	}
	if id, disp, ok := OwnerLockID(onOuter, nestedKey); !ok || id != "example.com/p.Inner.mu" || disp != "Inner.mu" {
		t.Errorf("OwnerLockID(nested) = (%q, %q, %v)", id, disp, ok)
	}

	// Embedded-only mutex wrapper inside Outer: OwnerLockID stays on Outer.wrap.Mutex.
	wrapKey := LockKey{Origin: LockOriginParamField, ParamIdx: 0, FieldPath: "wrap.Mutex"}
	if id, disp, ok := OwnerLockID(onOuter, wrapKey); !ok || id != "example.com/p.Outer.wrap.Mutex" || disp != "Outer.wrap.Mutex" {
		t.Errorf("OwnerLockID(embedded wrapper) = (%q, %q, %v)", id, disp, ok)
	}

	// Outermost embedded-only mutex wrapper keeps its own type as owner.
	onEmb := srcFunc(t, res, "onEmbedded")
	if id, disp, ok := OwnerLockID(onEmb, LockKey{Origin: LockOriginParamField, ParamIdx: 0, FieldPath: "Mutex"}); !ok || id != "example.com/p.EmbeddedMu.Mutex" || disp != "EmbeddedMu.Mutex" {
		t.Errorf("OwnerLockID(outermost embedded) = (%q, %q, %v)", id, disp, ok)
	}

	// Alias and generic type normalization.
	onAlias := srcFunc(t, res, "onAlias")
	if id, disp, ok := CanonicalLockID(onAlias, LockKey{Origin: LockOriginParamField, ParamIdx: 0, FieldPath: "inner.mu"}); !ok || id != "example.com/p.Outer.inner.mu" || disp != "Outer.inner.mu" {
		t.Errorf("CanonicalLockID(alias) = (%q, %q, %v)", id, disp, ok)
	}
	onGen := srcFunc(t, res, "onGeneric")
	if id, disp, ok := CanonicalLockID(onGen, LockKey{Origin: LockOriginParamField, ParamIdx: 0, FieldPath: "mu"}); !ok || id != "example.com/p.Generic.mu" || disp != "Generic.mu" {
		t.Errorf("CanonicalLockID(generic) = (%q, %q, %v)", id, disp, ok)
	}

	// Closure resolves against its enclosing frame.
	withClosure := srcFunc(t, res, "withClosure")
	if len(withClosure.AnonFuncs) == 0 {
		t.Fatal("expected anonymous closure in withClosure")
	}
	if id, disp, ok := OwnerLockID(withClosure.AnonFuncs[0], nestedKey); !ok || id != "example.com/p.Inner.mu" || disp != "Inner.mu" {
		t.Errorf("OwnerLockID(closure) = (%q, %q, %v)", id, disp, ok)
	}

	// Rejected cases: sync package, empty FieldPath, out-of-range ParamIdx, nil fn, local origin.
	onSync := srcFunc(t, res, "onSync")
	if _, _, ok := CanonicalLockID(onSync, LockKey{Origin: LockOriginParamField, ParamIdx: 0, FieldPath: "state"}); ok {
		t.Error("expected sync package param to be rejected")
	}
	if _, _, ok := CanonicalLockID(onOuter, LockKey{Origin: LockOriginParamField, ParamIdx: 0, FieldPath: ""}); ok {
		t.Error("expected empty FieldPath to be rejected")
	}
	if _, _, ok := CanonicalLockID(onOuter, LockKey{Origin: LockOriginParamField, ParamIdx: 5, FieldPath: "inner.mu"}); ok {
		t.Error("expected out-of-range ParamIdx to be rejected")
	}
	if _, _, ok := CanonicalLockID(nil, nestedKey); ok {
		t.Error("expected nil fn for param field to be rejected")
	}
	if _, _, ok := CanonicalLockID(onOuter, LockKey{Origin: LockOriginUnknown, Symbol: "mu"}); ok {
		t.Error("expected unknown lock origin to be rejected")
	}
}
