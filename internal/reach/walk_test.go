package reach

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
)

func receiver(path string) []callArg { return []callArg{{Object: claim.Object{Path: path}, Set: true}} }

// TestRunsOfRecursion checks that the places of a recursion have the same runs, whichever place the walk examines first.
func TestRunsOfRecursion(t *testing.T) {
	summary := &Summary{
		Package: "p",
		Entries: []entry{{Func: "p.serve", Frame: []root{{Type: "p.S"}}, In: "p.main"}},
		Calls: []call{
			{Caller: "p.main", Callee: "p.work", Async: true, Frame: []root{{Type: "p.S"}}},
			{Caller: "p.serve", Callee: "p.a", Args: receiver("")},
			{Caller: "p.work", Callee: "p.c", Args: receiver("")},
			{Caller: "p.a", Callee: "p.b", Args: receiver("")},
			{Caller: "p.b", Callee: "p.c", Args: receiver(""), Locked: true},
			{Caller: "p.c", Callee: "p.a", Args: receiver(""), After: engine.MayWait},
			{Caller: "p.a", Callee: "p.a", Args: receiver("")},
		},
	}
	runs := func(p *Program, fn string) (out []string) {
		for _, r := range p.runs(claim.Place{Func: fn}) {
			out = append(out, fmt.Sprintf("%s locked=%v after=%v", r.fn, r.locked, r.after))
		}
		return out
	}
	want := map[string][]string{
		"p.a": {route{after: engine.NoWait}.text("p.serve"), route{after: engine.MayWait}.text("p.work")},
		"p.b": {route{after: engine.NoWait}.text("p.serve"), route{after: engine.MayWait}.text("p.work")},
		"p.c": {route{locked: true, after: engine.NoWait}.text("p.serve"), route{after: engine.NoWait}.text("p.work")},
	}
	for _, order := range [][]string{{"p.a", "p.b", "p.c"}, {"p.c", "p.b", "p.a"}, {"p.b", "p.a", "p.c"}} {
		p := Join([]*Summary{summary})
		for _, fn := range order {
			if got := runs(p, fn); !slices.Equal(got, want[fn]) {
				t.Errorf("in the order %v, the runs of %s are %q, want %q", order, fn, got, want[fn])
			}
		}
	}
}

func (r route) text(fn string) string {
	return fmt.Sprintf("%s locked=%v after=%v", fn, r.locked, r.after)
}

// TestRunsOfGrowingPath checks a recursion that gives the object a longer path each time. Each field is only one time in a path.
func TestRunsOfGrowingPath(t *testing.T) {
	calls := []call{{Caller: "p.serve", Callee: "p.visit", Args: receiver("")}}
	for _, field := range []string{"left", "right", "[*]"} {
		calls = append(calls, call{Caller: "p.visit", Callee: "p.visit", Args: receiver(field)})
	}
	p := Join([]*Summary{{Package: "p", Entries: []entry{{Func: "p.serve", Frame: []root{{Type: "p.Node"}}, In: "p.main"}}, Calls: calls}})
	paths := make(map[string]bool)
	for _, r := range p.runs(claim.Place{Func: "p.visit"}) {
		paths[r.object.Path] = true
	}
	for path, want := range map[string]bool{"": true, "left": true, "right.left": true, "[*].left.[*]": true, "left.left": false, "left.right.left": false} {
		if paths[path] != want {
			t.Errorf("a run with the path %q: %v, want %v", path, paths[path], want)
		}
	}
}

// TestLimitOfPaths checks that the walk ends for a recursion through many fields, also if the places are examined one by one.
func TestLimitOfPaths(t *testing.T) {
	var calls []call
	for i := range 9 {
		calls = append(calls, call{Caller: "p.visit", Callee: "p.visit", Args: receiver(fmt.Sprint("f", i))})
	}
	p := Join([]*Summary{{Package: "p", Calls: calls}})
	const asked = 20
	for i := range asked {
		p.runs(claim.Place{Func: "p.visit", Object: claim.Object{Path: fmt.Sprint("g", i)}})
	}
	if got := len(p.runners().stops); got > maxPaths+asked {
		t.Errorf("%d places, want at most %d", got, maxPaths+asked)
	}
}

// TestClientWays checks the ways from the call of a client to its access. One way must have no wait and no lock, and no test of a field
// that the constructor sets. The other ways do not matter.
func TestClientWays(t *testing.T) {
	const lib = "example.com/lib"
	fn := func(name string) string { return "(*" + lib + ".C)." + name }
	tested := engine.FieldTests{lib + ".C.off": {"false"}}
	for _, tc := range []struct {
		name string
		ways []call
		want bool
	}{
		{"a direct call", []call{{}}, true},
		{"a test of a field that the constructor sets", []call{{Tests: tested}}, false},
		{"a wait", []call{{After: engine.MayWait}}, false},
		{"a lock", []call{{Locked: true}}, false},
		{"a different condition on each way", []call{{Tests: tested}, {After: engine.MayWait}, {Locked: true}}, false},
		{"one good way", []call{{Tests: tested}, {After: engine.MayWait}, {}, {Locked: true}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := []call{{Caller: lib + ".New", Callee: fn("run"), Async: true, Leaves: true, Frame: []root{{Type: lib + ".C"}}, Returned: []handedBack{{Type: lib + ".C"}}}}
			for _, way := range tc.ways {
				way.Caller, way.Callee, way.Args = fn("Len"), fn("len"), receiver("")
				calls = append(calls, way)
			}
			p := Join([]*Summary{{Package: lib, Calls: calls, Sets: map[string][]string{lib + ".New": {lib + ".C.off"}}}})
			access := func(name string) claim.Access { return claim.Access{Place: claim.Place{Func: fn(name)}} }
			c := claim.NeedSupport(&claim.Claim{Use: access("len"), Changes: []claim.Access{access("run")}})
			if _, got := p.supported(c); got != tc.want {
				t.Errorf("supported = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestUnlocked compares unlocked to a search for each function, in programs with random calls. The programs have recursions.
func TestUnlocked(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	name := func(i int) string { return fmt.Sprint("p.f", i) }
	results := make(map[bool]int)
	for range 300 {
		n := 2 + rnd.IntN(12)
		summary := &Summary{Package: "p"}
		for range n + rnd.IntN(n) {
			summary.Calls = append(summary.Calls, call{Caller: name(rnd.IntN(n)), Callee: name(rnd.IntN(n)), Async: rnd.IntN(12) == 0, Locked: rnd.IntN(3) == 0})
		}
		if rnd.IntN(3) == 0 {
			summary.Entries = []entry{{Func: name(rnd.IntN(n)), In: "p.main"}}
		}
		s := Join([]*Summary{summary}).runners()
		var search func(fn string, seen map[string]bool) bool
		search = func(fn string, seen map[string]bool) bool {
			seen[fn] = true
			return len(s.callers[fn]) == 0 || len(s.starters[fn])+len(s.entries[fn]) > 0 ||
				slices.ContainsFunc(s.callers[fn], func(c incoming) bool { return !c.Locked && !seen[c.Caller] && search(c.Caller, seen) })
		}
		for i := range n {
			want := search(name(i), make(map[string]bool))
			results[want]++
			if got := s.unlocked(name(i)); got != want {
				t.Fatalf("unlocked(%s) = %v, want %v; calls %+v", name(i), got, want, summary.Calls)
			}
		}
	}
	if results[true] < 100 || results[false] < 100 {
		t.Errorf("the programs have the results %v", results)
	}
}

// BenchmarkStartersOfHelper examines a helper that each function of a chain of calls starts as a goroutine.
func BenchmarkStartersOfHelper(b *testing.B) {
	for _, n := range []int{1000, 2000, 4000} {
		summary := &Summary{Package: "p"}
		for i := range n {
			caller := fmt.Sprint("p.f", i)
			summary.Calls = append(summary.Calls,
				call{Caller: caller, Callee: fmt.Sprint("p.f", i+1), Args: receiver("")},
				call{Caller: caller, Callee: "p.help", Async: true, Frame: []root{{Type: "p.S"}}})
		}
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			for b.Loop() {
				Join([]*Summary{summary}).runs(claim.Place{Func: "p.help"})
			}
		})
	}
}
