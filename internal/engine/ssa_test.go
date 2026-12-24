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
	// total count over the limit. Only the wrappers that the package can
	// call count: o.A() calls the method of inner and not a wrapper.
	for _, tt := range []struct {
		use   string
		limit bool
	}{
		{"func use(i interface{ A(); B(); C() }) { i.A(); i.B(); i.C() }", true},
		{"func use(o outer) { o.A(); o.B(); o.C() }", false},
	} {
		wrapRes := buildSSA(t, `package p
type inner struct{}
func (inner) A() {}
func (inner) B() {}
func (inner) C() {}
type outer struct{ inner }
`+tt.use)
		srcCount := len(AllFunctions(wrapRes))
		if wrapRes.Pkg.Func("init") != nil {
			srcCount++
		}
		if cg := buildLocalCallGraphLimit(wrapRes, srcCount); (cg == nil) != tt.limit {
			t.Errorf("%s: over the limit = %t, want %t", tt.use, cg == nil, tt.limit)
		}
	}
}

func TestCanResolveDynamicAndSoleCallee(t *testing.T) {
	firstCall := func(t *testing.T, fn *ssa.Function) ssa.CallInstruction {
		t.Helper()
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if c, ok := instr.(ssa.CallInstruction); ok {
					return c
				}
			}
		}
		t.Fatalf("no call instruction in %s", fn.Name())
		return nil
	}

	// Package with no MakeInterface and no first-class function values, plus
	// builtins (append/len) alongside an unrelated closure: builtins and
	// unresolvable dynamic calls must not trigger VTA construction.
	res := buildSSA(t, `package p
type Doer interface{ Do() }
func callIface(d Doer) { d.Do() }
func callFn(f func(int) int) int { return f(1) }
func callBuiltin(s []int) []int { return append(s, 1) }
func helper() {}
func callStatic() { helper() }
`)
	prog := NewProgram(res)

	for _, name := range []string{"callIface", "callFn", "callBuiltin"} {
		fn := srcFunc(t, res, name)
		call := firstCall(t, fn)
		if prog.CanResolveDynamic(call) {
			t.Errorf("%s: expected CanResolveDynamic=false", name)
		}
		if got := prog.Callees(call); got != nil {
			t.Errorf("%s: Callees = %v, want nil", name, got)
		}
		if got := prog.SoleCallee(call); got != nil {
			t.Errorf("%s: SoleCallee = %v, want nil", name, got)
		}
	}
	if prog.cg != nil {
		t.Fatalf("VTA call graph was built despite no possible local targets")
	}

	staticCall := firstCall(t, srcFunc(t, res, "callStatic"))
	if got := prog.SoleCallee(staticCall); got == nil || got.Name() != "helper" {
		t.Fatalf("callStatic: SoleCallee = %v, want helper", got)
	}
	if prog.cg != nil {
		t.Fatalf("VTA call graph was built for a static call")
	}

	// Builtin call must return false even when a function value with the same
	// arity exists in the package.
	resBuiltin := buildSSA(t, `package p
func useAppend(s []int) []int { return append(s, 1) }
func takesTwo(a []int, b int) []int { return a }
var fnVal = takesTwo
`)
	progBuiltin := NewProgram(resBuiltin)
	builtinCall := firstCall(t, srcFunc(t, resBuiltin, "useAppend"))
	if progBuiltin.CanResolveDynamic(builtinCall) {
		t.Fatalf("useAppend: expected CanResolveDynamic=false for builtin even with matching func value")
	}
	if got := progBuiltin.Callees(builtinCall); got != nil {
		t.Fatalf("useAppend: Callees = %v, want nil", got)
	}
	if progBuiltin.cg != nil {
		t.Fatalf("VTA call graph was built for a builtin call")
	}

	// Package where a concrete type is boxed into an interface (including
	// promoted methods) and a closure is passed to a helper: VTA must run and
	// resolve the dynamic calls.
	res2 := buildSSA(t, `package p
type Doer interface{ Do() }
type base struct{}
func (base) Do() {}
type impl struct{ base }
func run(d Doer) { d.Do() }
func callClosure(f func(int) int) int { return f(1) }
func entry() {
	run(impl{})
	x := 1
	_ = callClosure(func(n int) int { return n + x })
}
`)
	prog2 := NewProgram(res2)
	dynCall := firstCall(t, srcFunc(t, res2, "run"))
	if !prog2.CanResolveDynamic(dynCall) {
		t.Fatalf("run: expected CanResolveDynamic=true")
	}
	if got := prog2.CallGraph(); got == nil {
		t.Fatalf("run: expected non-nil CallGraph")
	}
	closCall := firstCall(t, srcFunc(t, res2, "callClosure"))
	if !prog2.CanResolveDynamic(closCall) {
		t.Fatalf("callClosure: expected CanResolveDynamic=true")
	}
	if got := prog2.SoleCallee(closCall); got == nil {
		t.Fatalf("callClosure: expected SoleCallee to resolve closure")
	}
}
