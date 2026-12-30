package outcome

import (
	"fmt"
	"go/token"
	"go/types"
	"math"
	"math/big"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// TestWalk looks for a way from the start of a function to the call of end. The name of a function tells if there is one.
func TestWalk(t *testing.T) {
	t.Parallel()
	for name, fn := range functionsOf(t, `
import (
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/http/httputil"
	"os"
	"strings"
)

var _ = os.ErrNotExist

func end()
func get() error
func number() int

func neverOppositeNil(err error) { if err == nil { return }; if err == nil { end() } }
func wayOtherNil(a, b error) { if a == nil { return }; if b == nil { end() } }
func neverNegated(ok bool) { no := !ok; if ok { return }; if !no { end() } }
func neverKept(n int) { small := n < 5; if n < 3 { if !small { end() } } }
func wayKept(n int) { small := n < 5; if n < 9 { if !small { end() } } }
func neverBetween(n int) { if n > 3 && n < 4 { end() } }
func neverDivided(n int) { if n >= 300 && n/100 == 2 { end() } }
func neverMirrored(a, b int) { if a < b { if b < a { end() } } }

func neverBoth(a, b bool) { x := a && b; if x && !b { end() } }
func neverEither(a, b bool) { x := a || b; if !x && b { end() } }
func wayEither(a, b bool) { x := a || b; if x && !b { end() } }
func neverPhi(fail bool) { var err error; if fail { err = errors.New("a") }; if err != nil && !fail { end() } }
func wayPhi(fail bool) { var err error; if fail { err = get() }; if err != nil { end() } }
func neverVariable(fail bool) { err := get(); defer func() { _ = err }(); if err != nil { return }; if err != nil { end() } }
func wayVariable() { err := get(); defer func() { _ = err }(); if err != nil { return }; err = get(); if err != nil { end() } }

func neverOtherChannel(ok bool) {
	var done chan int; if ok { done = make(chan int) }; go func() { println(<-done) }(); if ok { println(); if done == nil { end() } }
}
func wayOtherChannel(ok bool) {
	var done chan int; set := func() { done = nil }; if ok { done = make(chan int) }; if ok { set(); if done == nil { end() } }
}

func neverIsNil(err error) { if err == nil && errors.Is(err, io.EOF) { end() } }
func neverSameIs(err error) { if errors.Is(err, io.EOF) { return }; if errors.Is(err, io.EOF) { end() } }
func neverIsEqual(err error) { if errors.Is(err, io.EOF) { return }; if err == io.EOF { end() } }
func neverTwoErrors(err error) { if err == io.EOF && err == io.ErrUnexpectedEOF { end() } }
func neverNotExist(err error) { if os.IsNotExist(err) && err == nil { end() } }
func wayTwoIs(err error) { if errors.Is(err, io.EOF) && errors.Is(err, io.ErrUnexpectedEOF) { end() } }

func neverStatus(resp *http.Response) { if resp.StatusCode == 204 && resp.StatusCode/100 != 2 { end() } }
func wayUpgraded(resp *http.Response) { if resp.StatusCode < 200 { end() } }
func waySetStatus(resp *http.Response) { if resp.StatusCode == 200 { return }; resp.StatusCode = 200; if resp.StatusCode == 200 { end() } }
func hide5(resp *http.Response) { hide4(resp) }
func hide4(resp *http.Response) { hide3(resp) }
func hide3(resp *http.Response) { hide2(resp) }
func hide2(resp *http.Response) { hide(resp) }
func wayFarStatus(resp *http.Response) { if resp.StatusCode == 200 { return }; hide5(resp); if resp.StatusCode == 200 { end() } }
func hide(resp *http.Response) { resp.StatusCode = 200 }
func wayHiddenStatus(resp *http.Response) { if resp.StatusCode == 200 { return }; hide(resp); if resp.StatusCode == 200 { end() } }

func neverSecondTime(n int) { for i := 0; i < 2; i++ { if i == 5 { end() } } }
func wayLastTime() { for i := 0; i < 2; i++ { if i == 1 { end() } } }
func wayNextTime() { for { if get() != nil { continue }; end() } }
func wayOtherTime() { failed := false; for range 9 { if failed { end() }; if get() != nil { failed = true } } }

func neverDone() { select { case <-context.Background().Done(): end(); case <-make(chan int): end() } }
func neverCanceled() { ctx, cancel := context.WithCancel(context.Background()); defer cancel(); select { case <-ctx.Done(): end(); case <-make(chan int): } }
func neverCanceledYet(x any) { ctx, cancel := context.WithCancel(context.WithValue(context.TODO(), "a", x)); select { case <-ctx.Done(): end(); case <-make(chan int): }; cancel() }
func neverCanceledAgain() { for { ctx, cancel := context.WithCancel(context.Background()); select { case <-ctx.Done(): end(); default: }; cancel() } }
func neverCanceledChild() { ctx, stop := context.WithCancel(context.Background()); defer stop(); child, cancel := context.WithCancelCause(ctx); defer cancel(nil); select { case <-child.Done(): end(); default: } }
func wayCanceled() { ctx, cancel := context.WithCancel(context.Background()); cancel(); select { case <-ctx.Done(): end(); default: } }
func wayCanceledBefore() { ctx, cancel := context.WithCancel(context.Background()); for range 2 { select { case <-ctx.Done(): end(); default: }; cancel() } }
func wayCanceledByGo() { ctx, cancel := context.WithCancel(context.Background()); go cancel(); select { case <-ctx.Done(): end(); case <-make(chan int): } }
func wayCanceledByLiteral() { ctx, cancel := context.WithCancel(context.Background()); go func() { cancel() }(); select { case <-ctx.Done(): end(); case <-make(chan int): } }
func wayCanceledParent(ctx context.Context) { ctx, cancel := context.WithCancel(ctx); defer cancel(); select { case <-ctx.Done(): end(); case <-make(chan int): } }
func wayCanceledInParent() { ctx, stop := context.WithCancel(context.Background()); child, cancel := context.WithCancel(ctx); defer cancel(); stop(); select { case <-child.Done(): end(); default: } }
func wayTimeout() { ctx, cancel := context.WithTimeout(context.Background(), 1); defer cancel(); select { case <-ctx.Done(): end(); case <-make(chan int): } }
func neverSent() { ch := make(chan int); select { case <-ch: end(); default: } }
func waySent() { ch := make(chan int, 1); ch <- 1; select { case <-ch: end(); default: } }

func neverNilEntry() { var all map[string]int; for range all { end() } }
func neverEntry() { all := map[string]int{}; println(len(all)); for range all { end() } }
func wayEntry(name string) { all := map[string]int{}; all[name] = 1; for range all { end() } }

func neverText(mode string) { if mode != "read" { return }; if mode == "write" { end() } }
func wayLargeUnsigned(x uint64) { if x > math.MaxInt64 { end() } }
func wayLargerUnsigned(x uint) { if x >= 1<<63 { if x > 1<<63 { end() } } }
func wayLargeHalf(x uint64) { if x > math.MaxInt64-1 { if x/2 > 1<<62 { end() } } }
func waySmallHalf(x uint64) { if x/2 >= 1<<62 + 1 { return }; if x >= 1<<63 { end() } }
func wayLastHalf(x int64) { if x/2 == math.MaxInt64/2 && x == math.MaxInt64-1 { end() } }
func wayLastTenth(x int64) { if x/10 == math.MaxInt64/10 && x == math.MaxInt64-7 { end() } }
func wayFirstTenth(x int64) { if x/10 == math.MinInt64/10 && x == math.MinInt64+8 { end() } }
func wayConverted(x int) { if x > 200 { if int8(x) < 0 { end() } } }
func neverSmallType(x uint8) { if int(x) > 3 { return }; if x > 100 && x < 100 { end() } }
func neverBeyondType(x, y uint8) { if x < 0 || y > 255 { end() } }

var ErrAlias = io.EOF

func wayAlias(err error) { if err == io.EOF { if err == ErrAlias { end() } } }
func wayStandardAlias(err error) { if err == http.ErrLineTooLong { if err == httputil.ErrLineTooLong { end() } } }
func neverFileAlias(err error) { if errors.Is(err, fs.ErrNotExist) { return }; if errors.Is(err, os.ErrNotExist) { end() } }
func wayNilTarget(err, target error) { if errors.Is(err, target) { if err == nil { end() } } }
func wayNotEqual(x any) { if x != x { end() } }
func neverUnequal(p *int) { if p != p { end() } }
func wayTypes(x any) { if x == 1 { if x == int8(1) { return }; end() } }
func neverByte(x any) { if x == byte(1) { if x != uint8(1) { end() } } }

func recovers() (ok bool) { defer func() { ok = true }(); return false }
func wayDeferredResult() { if recovers() { end() } }

func exists(name string) bool { _, err := os.Stat(name); return err == nil }
func isRead(mode string) bool { return mode == "read" || strings.HasPrefix(mode, "r") }
var limit int
func isLarge(n int) bool { return n > limit }
func wayExists(name string) { if exists(name) { return }; if exists(name) { end() } }
func wayLarge(n int) { if isLarge(n) { return }; limit = 0; if isLarge(n) { end() } }
func neverRead(mode string) { if isRead(mode) { return }; if isRead(mode) { end() } }
func neverPrefix(s string) { if strings.HasPrefix(s, "a") { return }; println(); if strings.HasPrefix(s, "a") { end() } }
func neverKeptPrefix(s string) { x := s; if len(s) > 3 { x = "b" + s }; if strings.HasPrefix(x, "a") { return }; if strings.HasPrefix(x, "a") { end() } }
func wayNextPrefix(all []string) { s := ""; for _, next := range all { if strings.HasPrefix(s, "a") { return }; s = next; if strings.HasPrefix(s, "a") { end() } } }

func wayTwoRuns() { ch := make(chan int, 1); for range 3 { func() { select { case ch <- 1: default: end() } }() } }
func neverOneRun() { ch := make(chan int, 1); select { case ch <- 1: default: end() } }

func neverEmpty(s string) { if s == "" { return }; if len(s) == 0 { end() } }
`) {
		if fn.Parent() != nil && strings.HasPrefix(name, "wayTwoRuns") {
			name = "way"
		} else if name == "wayTwoRuns" {
			continue // its function literal has the call
		}
		never := strings.HasPrefix(name, "never")
		if !never && !strings.HasPrefix(name, "way") || fn.Parent() != nil && name != "way" {
			continue
		}
		found := Walk(nil, Way{Start: Place{fn.Blocks[0], 0}}, struct{}{}, toEnd)
		if (found == nil) != never {
			t.Errorf("%s: found = %t", name, found != nil)
		}
	}
}

// TestWalkLimit looks for a way in a function with too many different ways.
func TestWalkLimit(t *testing.T) {
	t.Parallel()
	var conditions strings.Builder
	for i := range 1200 {
		fmt.Fprintf(&conditions, "	if all[%d] == %d { n++ }\n", i, i+1)
	}
	fn := functionsOf(t, "func end()\nfunc many(all []int, last string) (n int) {\n"+conditions.String()+"	if last == \"\" { end() }\n	return n\n}\n")["many"]
	if Walk(nil, Way{Start: Place{fn.Blocks[0], 0}}, struct{}{}, toEnd) == nil {
		t.Error("no way")
	}
}

// toEnd are the steps of a walk to the call of end.
var toEnd = Steps[struct{}]{Visit: func(instr ssa.Instruction, at struct{}) (struct{}, Verdict) {
	if call, ok := instr.(*ssa.Call); ok && call.Call.StaticCallee() != nil && call.Call.StaticCallee().Name() == "end" {
		return at, Occurs
	}
	return at, Continues
}}

// functionsOf returns the functions of a package with the source src, by name.
func functionsOf(t *testing.T, src string) map[string]*ssa.Function {
	t.Helper()
	functions := make(map[string]*ssa.Function)
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": "package p\n" + src, "p/p.s": ""})
	analyzertest.Run(t, dir, &analysis.Analyzer{
		Name:     "testfunctions",
		Doc:      "gives the functions",
		Requires: []*analysis.Analyzer{engine.Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			for _, fn := range pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs {
				functions[fn.Name()] = fn
			}
			return nil, nil
		},
	}, "p")
	if len(functions) == 0 {
		t.Fatal("no functions")
	}
	return functions
}

// TestNumbers compares the sets with the numbers themselves: for each type, each pair of comparisons, and each quotient.
func TestNumbers(t *testing.T) {
	t.Parallel()
	inSet := func(set numbers, x *big.Int) bool {
		return slices.ContainsFunc(set, func(s span) bool {
			return x.Cmp(big.NewInt(s.low)) >= 0 && (s.high == math.MaxInt64 || x.Cmp(big.NewInt(s.high)) <= 0)
		})
	}
	matches := func(op token.Token, x, k *big.Int) bool {
		switch op {
		case token.LSS:
			return x.Cmp(k) < 0
		case token.GTR:
			return x.Cmp(k) > 0
		}
		return x.Cmp(k) == 0
	}
	between := func(low, high int64) (all []*big.Int) {
		for n := low; n <= high; n++ {
			all = append(all, big.NewInt(n))
		}
		return all
	}
	// near returns the numbers around each of the given ones that are not less than low and not greater than high.
	near := func(low, high *big.Int, more ...*big.Int) (all []*big.Int) {
		for _, n := range append(more, low, high, big.NewInt(0), big.NewInt(math.MaxInt64), big.NewInt(math.MaxInt64/2), big.NewInt(math.MinInt64/2)) {
			for _, delta := range between(-3, 3) {
				x := new(big.Int).Add(n, delta)
				known := slices.ContainsFunc(all, func(other *big.Int) bool { return other.Cmp(x) == 0 })
				if !known && x.Cmp(low) >= 0 && x.Cmp(high) <= 0 {
					all = append(all, x)
				}
			}
		}
		return all
	}
	last := new(big.Int).SetUint64(math.MaxUint64)
	for _, tc := range []struct {
		kind           types.BasicKind
		values, limits []*big.Int
		divisors       []int64
	}{
		{types.Int8, between(-128, 127), between(-128, 127), []int64{1, 2, 3, 10, 100, 127}},
		{types.Uint8, between(0, 255), between(0, 255), []int64{1, 2, 3, 10, 100, 255}},
		{types.Int64, near(big.NewInt(math.MinInt64), big.NewInt(math.MaxInt64)), near(big.NewInt(math.MinInt64), big.NewInt(math.MaxInt64)), []int64{1, 2, 3, 10, math.MaxInt64}},
		{types.Uint64, near(big.NewInt(0), last), near(big.NewInt(0), big.NewInt(math.MaxInt64)), []int64{1, 2, 3, 10, math.MaxInt64}},
	} {
		all := numbersOf(types.Typ[tc.kind])
		check := func(name string, set numbers, want func(x *big.Int) bool) {
			for i := range set {
				if set[i].low > set[i].high || i > 0 && set[i-1].high >= set[i].low-1 {
					t.Fatalf("%s: %s: the ranges %v have no order, or no gap", types.Typ[tc.kind], name, set)
				}
			}
			count := 0
			for _, x := range tc.values {
				if inSet(set, x) != want(x) {
					t.Fatalf("%s: %s: %v has %v = %t", types.Typ[tc.kind], name, set, x, !want(x))
				}
				if want(x) {
					count++
				}
			}
			if _, ok := set.one(); ok && count > 1 {
				t.Fatalf("%s: %s: %v has more than one number", types.Typ[tc.kind], name, set)
			}
		}
		check("all", all, func(*big.Int) bool { return true })
		type test struct {
			op  token.Token
			k   *big.Int
			set numbers
		}
		var tests []test
		for _, op := range []token.Token{token.LSS, token.EQL, token.GTR} {
			for _, k := range tc.limits {
				if k.Cmp(big.NewInt(math.MaxInt64)) < 0 {
					tests = append(tests, test{op, k, compared(op, k.Int64())})
				}
			}
		}
		for i, a := range tests {
			name := a.op.String() + a.k.String()
			check(name, all.and(a.set), func(x *big.Int) bool { return matches(a.op, x, a.k) })
			check("not "+name, all.and(a.set.others()), func(x *big.Int) bool { return !matches(a.op, x, a.k) })
			for _, divisor := range tc.divisors {
				quotient := func(x *big.Int) *big.Int { return new(big.Int).Quo(x, big.NewInt(divisor)) }
				if set, ok := a.set.dividedBy(divisor); ok {
					check("quotient "+name, all.and(set), func(x *big.Int) bool { return matches(a.op, quotient(x), a.k) })
					check("not quotient "+name, all.and(set.others()), func(x *big.Int) bool { return !matches(a.op, quotient(x), a.k) })
				} else if tc.kind == types.Int8 || tc.kind == types.Uint8 {
					t.Fatalf("no set for a quotient %s", name)
				}
			}
			if len(tests) > 300 && i%5 != 0 { // each limit, but not each pair with it
				continue
			}
			for _, b := range tests {
				if both, first := all.and(a.set).and(b.set), all.and(a.set); len(both) == 0 || both.equal(first) {
					// Only these two results decide a condition.
					for _, x := range tc.values {
						if matches(a.op, x, a.k) && matches(b.op, x, b.k) != (len(both) > 0) {
							t.Fatalf("%s: after %s, the set for %s%v is %v, but %v is possible", types.Typ[tc.kind], name, b.op, b.k, both, x)
						}
					}
				}
			}
		}
	}
}

// TestTable changes a table while another one, and a loop, have the same entries.
func TestTable(t *testing.T) {
	t.Parallel()
	var a table[int]
	for _, key := range []int{5, 1, 3} {
		a.set(key, key*10)
	}
	b := a.clone()
	for key := range a.all() {
		a.set(key+1, 0)
	}
	a.delete(1)
	b.deleteFunc(func(key, value int) bool { return value == 30 })
	keys := func(t table[int]) (keys []int) {
		for key := range t.all() {
			keys = append(keys, key)
		}
		return keys
	}
	if got := keys(a); !slices.Equal(got, []int{2, 3, 4, 5, 6}) {
		t.Errorf("a has %v", got)
	}
	if got := keys(b); !slices.Equal(got, []int{1, 5}) {
		t.Errorf("b has %v", got)
	}
	if value, ok := b.get(5); !ok || value != 50 {
		t.Errorf("b[5] = %d, %t", value, ok)
	}
}
