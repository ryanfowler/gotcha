package outcome

import (
	"math"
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
	"net/http"
	"os"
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

func neverIsNil(err error) { if err == nil && errors.Is(err, io.EOF) { end() } }
func neverSameIs(err error) { if errors.Is(err, io.EOF) { return }; if errors.Is(err, io.EOF) { end() } }
func neverIsEqual(err error) { if errors.Is(err, io.EOF) { return }; if err == io.EOF { end() } }
func neverTwoErrors(err error) { if err == io.EOF && err == io.ErrUnexpectedEOF { end() } }
func neverNotExist(err error) { if os.IsNotExist(err) && err == nil { end() } }
func wayTwoIs(err error) { if errors.Is(err, io.EOF) && errors.Is(err, io.ErrUnexpectedEOF) { end() } }

func neverStatus(resp *http.Response) { if resp.StatusCode == 204 && resp.StatusCode/100 != 2 { end() } }
func neverLowStatus(resp *http.Response) { if resp.StatusCode < 200 { end() } }

func neverSecondTime(n int) { for i := 0; i < 2; i++ { if i == 5 { end() } } }
func wayLastTime() { for i := 0; i < 2; i++ { if i == 1 { end() } } }
func wayNextTime() { for { if get() != nil { continue }; end() } }
func wayOtherTime() { failed := false; for range 9 { if failed { end() }; if get() != nil { failed = true } } }

func neverDone() { select { case <-context.Background().Done(): end(); case <-make(chan int): end() } }
func neverSent() { ch := make(chan int); select { case <-ch: end(); default: } }
func waySent() { ch := make(chan int, 1); ch <- 1; select { case <-ch: end(); default: } }

func neverText(mode string) { if mode != "read" { return }; if mode == "write" { end() } }
func neverEmpty(s string) { if s == "" { return }; if len(s) == 0 { end() } }
`) {
		never := strings.HasPrefix(name, "never")
		if !never && !strings.HasPrefix(name, "way") || fn.Parent() != nil {
			continue
		}
		steps := Steps[struct{}]{Visit: func(instr ssa.Instruction, at struct{}) (struct{}, Verdict) {
			if call, ok := instr.(*ssa.Call); ok && call.Call.StaticCallee() != nil && call.Call.StaticCallee().Name() == "end" {
				return at, Occurs
			}
			return at, Continues
		}}
		found, limited := Walk(nil, Way{Start: Place{fn.Blocks[0], 0}}, struct{}{}, steps)
		if limited || (found == nil) != never {
			t.Errorf("%s: found = %t, limited = %t", name, found != nil, limited)
		}
	}
}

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

func TestNumbers(t *testing.T) {
	t.Parallel()
	success := numbers{{2, 2}}.dividedBy(100)
	for _, tc := range []struct {
		name      string
		got, want numbers
	}{
		{"a quotient", success, numbers{{200, 299}}},
		{"a quotient of zero", numbers{{0, 0}}.dividedBy(10), numbers{{-9, 9}}},
		{"a negative quotient", numbers{{-2, -1}}.dividedBy(10), numbers{{-29, -10}}},
		{"both", numbers{{0, 5}, {9, 20}}.and(numbers{{4, 10}}), numbers{{4, 5}, {9, 10}}},
		{"none", numbers{{0, 5}}.and(numbers{{6, 7}}), nil},
		{"others", numbers{{3, 3}}.others(), numbers{{math.MinInt64, 2}, {4, math.MaxInt64}}},
		{"others of all", allNumbers.others(), nil},
	} {
		if !tc.got.equal(tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, tc.got, tc.want)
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
