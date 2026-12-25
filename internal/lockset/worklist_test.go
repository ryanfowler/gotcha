package lockset

import (
	"slices"
	"sync"
	"testing"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

func resultOf(t *testing.T, pkgPath, src string) *Result {
	t.Helper()
	res, _, _ := runPassOnSource(t, pkgPath, src, Analyzer)
	return res.(*Result)
}

func infoOf(t *testing.T, res *Result, name string) *FuncInfo {
	t.Helper()
	i := slices.IndexFunc(res.Funcs, func(fi *FuncInfo) bool { return fi.Fn.Name() == name })
	if i < 0 {
		t.Fatalf("no function %s", name)
	}
	return res.Funcs[i]
}

// TestFixpointConverges checks nested loops that can take one more unnamed lock in
// each iteration. The state changes until the count of these locks has its limit. A
// worklist without an order visits the loops around the changed one too early, and
// gives up.
func TestFixpointConverges(t *testing.T) {
	fi := infoOf(t, resultOf(t, "example.com/p", `package p

import "sync"

func F(locks []sync.Mutex, x []int) {
	for i := range x {
		for j := range x {
			found := 0
			for k := range x {
				if k >= j && k < found {
					found = k
				}
			}
			if found != x[i] {
				locks[found].Lock()
			}
		}
	}
}
`), "F")
	if fi.Opaque {
		t.Error("the dataflow did not converge")
	}
}

// TestReversePostorder checks that each block comes before its successors, except
// for the edges back to a loop header, and that unreachable blocks are left out.
func TestReversePostorder(t *testing.T) {
	fn := infoOf(t, resultOf(t, "example.com/p", `package p

func F(n int) (sum int) {
	defer func() { recover() }() // makes a block that no block leads to
	for i := 0; i < n; i++ {
		if i%2 == 0 {
			continue
		}
		for j := range i {
			sum += j
		}
	}
	return sum
}
`), "F").Fn
	order, position := reversePostorder(fn.Blocks)
	if order[0] != fn.Blocks[0] || slices.Contains(order, fn.Recover) || len(order) != len(fn.Blocks)-1 {
		t.Errorf("order = %v", order)
	}
	for i, b := range order {
		if position[b.Index] != i {
			t.Errorf("position of block %d = %d, want %d", b.Index, position[b.Index], i)
		}
		for _, succ := range b.Succs {
			if position[succ.Index] <= i && !succ.Dominates(b) {
				t.Errorf("block %d comes after its successor %d", b.Index, succ.Index)
			}
		}
	}
}

// TestEntryChain checks that an entry context goes through a long chain of helpers
// for which the callers come after the callees in the source.
func TestEntryChain(t *testing.T) {
	res := resultOf(t, "example.com/p", `package p

import "sync"

type S struct{ mu sync.Mutex; n int }

func (s *S) e() { func() { s.n++ }() }
func (s *S) d() { s.e() }
func (s *S) c() { s.d() }
func (s *S) b() { s.c(); if s.n > 0 { s.b() } }
func (s *S) A() { s.mu.Lock(); defer s.mu.Unlock(); s.b() }
`)
	for _, name := range []string{"b", "c", "d", "e", "e$1"} {
		if got := infoOf(t, res, name).Entry.Locks.String(); got != "p0.mu:X" {
			t.Errorf("%s starts with locks %q, want p0.mu:X", name, got)
		}
	}
}

// TestBeforeGoroutines checks which accesses of func main run before the first
// call that can start a goroutine.
func TestBeforeGoroutines(t *testing.T) {
	res := resultOf(t, "example.com/p", `package main

type T struct{ first, branch, loop, last int }

var t T

func start() { go func() {}() }

func main() {
	t.first = 1
	if t.first > len("a") {
		t.branch = 1
		start()
	}
	for range 3 {
		t.loop = 1
		println()
	}
	t.last = 1
}
`)
	for _, touch := range infoOf(t, res, "main").Touches {
		want := touch.Field.FieldName == "first" || touch.Field.FieldName == "branch"
		if touch.Private != want {
			t.Errorf("access to %s: private = %v, want %v", touch.Field, touch.Private, want)
		}
	}
}

// TestWaitsOfUsers checks that a wait reaches the direct and indirect users of a
// function, whatever the order of the functions in the source is.
func TestWaitsOfUsers(t *testing.T) {
	res, _, _ := runPassOnSource(t, "example.com/p", `package p

import "slices"

func a(ch chan int) { b(ch) }
func b(ch chan int) { defer c(ch); d() }
func c(ch chan int) { a(ch); <-ch }
func d()            { e() }
func e()            { d() }
func f(ch chan int, x []int) {
	slices.SortFunc(x, func(p, q int) int { a(ch); return p - q })
}
func g(x []int) { slices.SortFunc(x, func(p, q int) int { d(); return p - q }) }
`, NoWaitAnalyzer)
	want := map[string]bool{"a": true, "b": true, "c": true, "d": false, "e": false, "f": true, "f$1": true, "g": false, "g$1": false}
	for fn, got := range res.(*WaitResult).mayWait {
		if got != want[fn.Name()] {
			t.Errorf("%s can wait = %v, want %v", fn.Name(), got, want[fn.Name()])
		}
	}
}

// TestConcurrentQueries lets several goroutines ask one Result, as the analyzers
// locks and reach do. The race detector finds a cache without a lock.
func TestConcurrentQueries(t *testing.T) {
	res := resultOf(t, "example.com/p", `package p

type T struct{ next *T; n int }

func open() *T { return &T{} }

func F(p, q *T) {
	x, y := &T{}, open()
	x.n, y.n, p.n, q.n = 1, 2, 3, 4
	go use(x, y, p, q)
}

func use(...*T) {}
`)
	fi := infoOf(t, res, "F")
	ask := func() (out []bool) {
		for _, touch := range fi.Touches {
			addr, at := ssa.Value(touch.Addr), touch.At()
			out = append(out, fi.PrivateAt(addr, at), fi.NewAt(addr, at), fi.NewIfParamAt(0, addr, at), fi.NewIfParamAt(1, addr, at))
		}
		return out
	}
	want := []bool{
		true, true, true, true, // x
		true, true, true, true, // y
		false, false, true, false, // p
		false, false, false, true, // q
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if got := ask(); !slices.Equal(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
	wg.Wait()
}

func TestLockClassName(t *testing.T) {
	res := resultOf(t, "example.com/p", `package p

import "sync"

type inner struct{ mu sync.Mutex }

type S struct {
	mu  sync.Mutex
	in  *inner
}

var global struct{ mu sync.Mutex }

func (s *S) F(n *int) {
	s.in.mu.Lock()
	s.in.mu.Unlock()
	func(n *int) {
		s.mu.Lock()
		global.mu.Lock()
		global.mu.Unlock()
		s.mu.Unlock()
	}(n)
}
`)
	aliases := aliasIndex{pkg: res.Package.Pkg}
	var got []string
	for _, fi := range res.Funcs {
		for _, acq := range fi.Acquires {
			name, _ := aliases.className(fi.Fn, acq.Key)
			got = append(got, name)
		}
	}
	// The key of the lock in the closure has the parameters of F.
	if want := []string{"p.inner.mu", "p.S.mu", "p.global.mu"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	fn := res.Funcs[0].Fn
	for _, tc := range []struct {
		key  engine.LockKey
		want string
	}{
		{engine.LockKey{Origin: engine.LockOriginGlobalField, PkgPath: "example.com/q", Symbol: "State", FieldPath: "mu"}, "q.State.mu"},
		{engine.LockKey{Origin: engine.LockOriginGlobal, PkgPath: "example.com/p", Symbol: "m"}, "p.m"},
		{engine.LockKey{Origin: engine.LockOriginParamField, ParamIdx: 0}, ""},
		{engine.LockKey{Origin: engine.LockOriginParamField, ParamIdx: 7, FieldPath: "mu"}, ""},
		{engine.LockKey{Origin: engine.LockOriginParamField, FieldPath: "none"}, ""},
	} {
		if got, ok := aliases.className(fn, tc.key); got != tc.want || ok != (tc.want != "") {
			t.Errorf("%s: got %q, %v, want %q", tc.key, got, ok, tc.want)
		}
	}
}
