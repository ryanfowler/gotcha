package races

import (
	"go/types"
	"reflect"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// runOnProgram calls run with the program of a package that has the source src.
func runOnProgram(t *testing.T, src string, run func(*analysis.Pass, *engine.Program)) {
	t.Helper()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": src})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	ran := false
	analyzertest.Run(t, dir, &analysis.Analyzer{
		Name:       "racesprogram",
		Doc:        "gives a test the program of a package",
		Requires:   []*analysis.Analyzer{engine.Analyzer},
		ResultType: reflect.TypeFor[int](),
		Run: func(pass *analysis.Pass) (any, error) {
			if pass.Pkg.Name() == "p" {
				ran = true
				run(pass, pass.ResultOf[engine.Analyzer].(*engine.Program))
			}
			return 0, nil
		},
	}, "p")
	if !ran {
		t.Fatal("the analyzer did not run")
	}
}

// TestOrdersAreLazy checks that a question that needs no order does not compute
// the orders of the package, and that an order goes through calls, through a
// recursion, and through a function that comes later in the source.
func TestOrdersAreLazy(t *testing.T) {
	t.Parallel()
	runOnProgram(t, `package p

import "sync"

func first(mu *sync.Mutex, ch chan int)  { second(mu, ch) }
func second(mu *sync.Mutex, ch chan int) { third(mu, ch); mu.Lock() }
func third(mu *sync.Mutex, ch chan int) {
	if ch != nil {
		first(mu, nil)
	}
	last(ch)
}
func last(ch chan int) { defer recv(ch) }
func recv(ch chan int) { <-ch }
func quiet()           {}
func callsQuiet()      { quiet() }
`, func(pass *analysis.Pass, prog *engine.Program) {
		o := newOrders(pass, prog)
		for _, fn := range prog.Funcs {
			if !o.isLocal(fn) {
				t.Errorf("%s is not local", fn)
			}
			if _, ok := o.lookupFact(fn, true); ok {
				t.Errorf("%s has an imported fact", fn)
			}
		}
		if o.solved {
			t.Error("isLocal and lookupFact computed the orders")
		}
		all := order{acquire: byLock | bySignal, release: bySignal}
		signal := order{bySignal, bySignal}
		want := map[string]order{
			"first": all, "second": all, "third": all, "last": signal, "recv": signal,
			"quiet": {}, "callsQuiet": {},
		}
		for _, fn := range prog.Funcs {
			if ord, ok := want[fn.Name()]; ok && o.function(fn) != ord {
				t.Errorf("the order of %s is %v, want %v", fn.Name(), o.function(fn), ord)
			}
		}
		if !o.solved || o.solving != nil {
			t.Error("the orders are not complete")
		}
	})
}

// TestSpareCapacityUsesTargetSizes checks that the size of the elements comes
// from the target: three words fill a block of memory only with 64 bits.
func TestSpareCapacityUsesTargetSizes(t *testing.T) {
	runOnProgram(t, `package p

var words = [3]uintptr{1, 2, 3}

var copied = append([]uintptr(nil), words[:]...)
`, func(pass *analysis.Pass, prog *engine.Program) {
		for arch, want := range map[string]int{"amd64": 0, "386": 1} {
			target := *pass
			target.TypesSizes = types.SizesFor("gc", arch)
			c := &checker{pass: &target, prog: prog}
			if got := len(c.spareCapacity()); got != want {
				t.Errorf("%s: %d variables with spare capacity, want %d", arch, got, want)
			}
		}
	})
}

// TestPurePackages checks the packages for which this analysis and package lockset have
// different answers.
func TestPurePackages(t *testing.T) {
	for path, want := range map[string]bool{
		"fmt": true, "crypto/hmac": true, "math/cmplx": true, "hash": true, "context": true, "runtime": true, "unsafe": true,
		"log/slog": false, "os": false, "sync": false,
	} {
		if got := isPurePackage(path); got != want {
			t.Errorf("isPurePackage(%q) = %v, want %v", path, got, want)
		}
	}
}
