package inspect

import (
	"testing"

	"golang.org/x/tools/go/ssa"
)

// branchFacts returns the fact after the true side of each branch of fn.
func branchFacts(t *testing.T, fn *ssa.Function) (facts []Fact) {
	t.Helper()
	for _, branch := range instrs[*ssa.If](fn) {
		f, ok := FactAfter(branch.Block(), branch.Block().Succs[0])
		if !ok {
			t.Fatalf("%s: no fact for %v", fn.Name(), branch.Cond)
		}
		facts = append(facts, f)
	}
	return facts
}

// TestContradicts compares the facts of two branches.
func TestContradicts(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, `
func valid(name string) bool

func negated(ok bool) { no := !ok; if ok { println() }; if no { println() } }
func opposite(p *int) { if p == nil { println() }; if p != nil { println() } }
func swapped(p *int) { if nil == p { println() }; if p != nil { println() } }
func order(a, b int) { if a < b { println() }; if a >= b { println() } }
func mirrored(a, b int) { if a > b { println() }; if b >= a { println() } }
func question(s string) { no := !valid(s); if valid(s) { println() }; if no { println() } }

func same(ok bool) { if ok { println() }; if ok { println() } }
func other(p, q *int) { if p == nil { println() }; if q != nil { println() } }
func constants(n int) { if n == 1 { println() }; if n != 2 { println() } }
func strict(a, b int) { if a < b { println() }; if a > b { println() } }
`)
	for name, want := range map[string]bool{
		"negated": true, "opposite": true, "swapped": true, "order": true, "mirrored": true, "question": true,
		"same": false, "other": false, "constants": false,
		"strict": false, // these are two different questions, which can both have the answer no
	} {
		facts := branchFacts(t, c.function(t, name))
		if len(facts) != 2 {
			t.Fatalf("%s has %d branches, want 2", name, len(facts))
		}
		if got := facts[0].Contradicts(facts[1]); got != want {
			t.Errorf("%s: Contradicts = %t, want %t", name, got, want)
		}
		if facts[0].Contradicts(facts[1]) != facts[1].Contradicts(facts[0]) {
			t.Errorf("%s: Contradicts is not symmetric", name)
		}
	}
}

// TestFactAfterFloat: floating-point numbers have no order if one is NaN.
func TestFactAfterFloat(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, "func compare(a, b float64) { if a < b { println() }; if a >= b { println() } }")
	facts := branchFacts(t, c.function(t, "compare"))
	if facts[0].Contradicts(facts[1]) {
		t.Error("a < b contradicts !(a >= b) for floating-point numbers")
	}
}

func TestFixed(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, `
func next() bool

func parameter(ok bool) { for { if ok { println() } } }
func again() { for { if next() { println() } } }
func once() { ok := next(); for { if ok { println() } } }
`)
	for name, want := range map[string]bool{"parameter": true, "again": false, "once": true} {
		if got := branchFacts(t, c.function(t, name))[0].Fixed(); got != want {
			t.Errorf("%s: Fixed = %t, want %t", name, got, want)
		}
	}
}

func TestImplied(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, `
func either(a, b bool) { x := a || b; if x { println() } else { println() } }
func both(a, b bool) { x := a && b; if x { println() } else { println() } }
`)
	for name, tells := range map[string]bool{"either": false, "both": true} { // the value of x that tells the value of b
		fn := c.function(t, name)
		branches := instrs[*ssa.If](fn)
		branch := branches[len(branches)-1]
		for _, holds := range []bool{true, false} {
			f, ok := FactOf(branch.Cond, holds)
			if !ok {
				t.Fatalf("%s: no fact", name)
			}
			last, ok := f.implied()
			if ok != (holds == tells) || ok && (last.X != fn.Params[1] || last.Holds != holds) {
				t.Errorf("%s: if x is %t, implied = %v, %t", name, holds, last, ok)
			}
		}
	}
}

// TestLearnAtStep examines what a path knows of a phi after each edge to it.
func TestLearnAtStep(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, `
import "errors"

func get() error

func join(fail bool) {
	var err error
	if fail { err = errors.New("a") }
	if err != nil { println() }
}

func unknown(fail bool) {
	var err error
	if fail { err = get() }
	if err != nil { println() }
}
`)
	for name, wantKnown := range map[string]bool{"join": true, "unknown": false} {
		fn := c.function(t, name)
		tested := TestedPhis(fn)
		if len(tested) != 1 {
			t.Fatalf("%s: got %d tested phis, want 1", name, len(tested))
		}
		phi := tested[0].phi
		question := branchFacts(t, fn)[1]
		for i, pred := range phi.Block().Preds {
			learned := LearnAtStep(PhiFacts{}, tested, Edge{pred, phi.Block()}, func(f Fact) (holds, known bool) { return f.Answer(PhiFacts{}, tested) })
			isNil, known := question.Answer(learned, tested)
			if value, ok := phi.Edges[i].(*ssa.Const); ok {
				if !known || !isNil {
					t.Errorf("%s: after the edge with %v, nil = %t, known = %t", name, value, isNil, known)
				}
			} else if known != wantKnown || isNil {
				t.Errorf("%s: after the edge with %v, nil = %t, known = %t, want known = %t", name, phi.Edges[i], isNil, known, wantKnown)
			}
		}
		// After the last branch, the value is of no interest.
		last := instrs[*ssa.If](fn)[1].Block()
		if got := LearnAtStep(PhiFacts{}.learn(0, true), tested, Edge{last, last.Succs[0]}, nil); got != (PhiFacts{}) {
			t.Errorf("%s: the path still knows %v after the last branch", name, got)
		}
	}
}

func TestLoopsThatStart(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, `
func start()
func outside()

func workers(n int) { outside(); for range n { start() } }
func nested(n int) { outside(); for range n { for range n { start() } } }
func sometimes(n int) { outside(); for i := range n { if i > 1 { start() } } }
func within(n int) { for range n { outside(); start() } }
`)
	for name, want := range map[string]int{"workers": 1, "nested": 1, "sometimes": 0, "within": 0} {
		fn := c.function(t, name)
		if got := loopsThatStart(callOf(t, fn, "start"), callOf(t, fn, "outside")); len(got) != want {
			t.Errorf("%s: got %d loops, want %d", name, len(got), want)
		}
	}
}
