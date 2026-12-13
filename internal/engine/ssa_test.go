package engine

import (
	"slices"
	"testing"

	"golang.org/x/tools/go/ssa"
)

const callSrc = `package p

type Shape interface{ Area() int }

type A struct{}
type B struct{}

func (A) Area() int { return 1 }
func (B) Area() int { return 2 }

type W interface{ W() }

type W1 struct{}
type W2 struct{}
type W3 struct{}
type W4 struct{}

func (W1) W() {}
func (W2) W() {}
func (W3) W() {}
func (W4) W() {}

func static() int { return A{}.Area() }

func useTwo(c bool) int {
	var s Shape = A{}
	if c {
		s = B{}
	}
	return s.Area()
}

func useFour(i int) {
	var w W = W1{}
	switch i {
	case 1:
		w = W2{}
	case 2:
		w = W3{}
	case 3:
		w = W4{}
	}
	w.W()
}

func closureVar(c bool) int {
	f := func() int { return 1 }
	if c {
		f = func() int { return 2 }
	}
	return f()
}

func unknown(f func()) { f() }

var hook = func() {}

func setHook()  { hook = func() { println() } }
func callHook() { hook() }

type G[T any] struct{ v T }

func (g *G[T]) get() T { return g.v }

func generic() int {
	g := &G[int]{}
	return g.get()
}

func (A) run() {}

func boundMethod() {
	f := A{}.run
	f()
}
`

func TestResolveCallee(t *testing.T) {
	res := buildSSA(t, callSrc)
	prog := NewProgram(res)
	cg := BuildLocalCallGraph(res)
	tests := []struct {
		fn   string
		want []string
	}{
		{"static", []string{"Area"}},
		{"useTwo", []string{"Area", "Area"}},
		{"useFour", nil}, // four targets exceed the limit
		{"closureVar", []string{"closureVar$1", "closureVar$2"}},
		{"unknown", nil}, // no target in the package
		{"callHook", []string{"init$1", "setHook$1"}},
		{"generic", []string{"get"}}, // the generic method, not its instance
		{"boundMethod", nil},         // a bound-method wrapper is unknown
	}
	for _, tt := range tests {
		t.Run(tt.fn, func(t *testing.T) {
			fn := srcFunc(t, res, tt.fn)
			var call *ssa.Call
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if c, ok := instr.(*ssa.Call); ok {
						call = c
					}
				}
			}
			if call == nil {
				t.Fatal("no call found")
			}
			for name, targets := range map[string][]*ssa.Function{
				"ResolveCallee":   ResolveCallee(cg, call),
				"Program.Callees": prog.Callees(call),
			} {
				var got []string
				for _, target := range targets {
					if target.Synthetic != "" {
						t.Errorf("%s returned synthetic function %s", name, target)
					}
					got = append(got, target.Name())
				}
				// No sorting here: the order itself must be deterministic.
				if !slices.Equal(got, tt.want) {
					t.Errorf("%s = %v, want %v", name, got, tt.want)
				}
			}
		})
	}
}

func TestAllFunctionsIncludesNestedClosures(t *testing.T) {
	res := buildSSA(t, `package p
func outer() { func() { func() {}() }() }
`)
	var names []string
	for _, fn := range AllFunctions(res) {
		names = append(names, fn.Name())
	}
	want := []string{"outer", "outer$1", "outer$1$1"}
	if !slices.Equal(names, want) {
		t.Errorf("AllFunctions = %v, want %v", names, want)
	}
}

func TestResolveCalleeOrderIsStable(t *testing.T) {
	res := buildSSA(t, callSrc)
	fn := srcFunc(t, res, "useTwo")
	call, _ := findInstr(fn, func(c *ssa.Call) bool { return c.Call.IsInvoke() })
	var first []*ssa.Function
	for i := range 20 {
		got := ResolveCallee(BuildLocalCallGraph(res), call)
		if i == 0 {
			first = got
		} else if !slices.Equal(got, first) {
			t.Fatalf("run %d: order %v differs from %v", i, got, first)
		}
	}
	if len(first) != 2 {
		t.Fatalf("got %d targets, want 2", len(first))
	}
}

func TestBuildLocalCallGraphLimit(t *testing.T) {
	res := buildSSA(t, callSrc)
	if cg := buildLocalCallGraphLimit(res, 1); cg != nil {
		t.Fatalf("expected nil callgraph when source function count exceeds limit, got %v", cg)
	}
	if cg := buildLocalCallGraphLimit(res, maxVTAFuncs); cg == nil {
		t.Fatalf("expected non-nil callgraph within limit")
	}

	// Verify the cap also triggers when promoted-method wrappers push the
	// total count over the limit.
	wrapRes := buildSSA(t, `package p
type inner struct{}
func (inner) A() {}
func (inner) B() {}
func (inner) C() {}
type outer struct{ inner }
func use() { var o outer; o.A(); o.B(); o.C() }
`)
	srcCount := len(AllFunctions(wrapRes))
	if wrapRes.Pkg.Func("init") != nil {
		srcCount++
	}
	if cg := buildLocalCallGraphLimit(wrapRes, srcCount); cg != nil {
		t.Fatalf("expected nil callgraph when promoted wrappers exceed limit (%d)", srcCount)
	}
}
