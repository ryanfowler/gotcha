package engine

import (
	"testing"

	"golang.org/x/tools/go/ssa"
)

func TestLocateAndOverlaps(t *testing.T) {
	res := buildSSA(t, `package p

type item struct{ a, b int }
type outer struct{ in item }

func sameField(p *item)       { p.a = 1; p.a = 2 }
func diffFields(p *item)      { p.a = 1; p.b = 2 }
func diffConstIdx(s []int)    { s[0] = 1; s[1] = 2 }
func sameConstIdx(s []int)    { s[0] = 1; s[0] = 2 }
func unknownIdx(s []int, i int) { s[i] = 1; s[i] = 2 }
func rangeConstIdx(s []int)   { for i := range s { s[i] = 1 }; s[0] = 2 }
func sameUnknownElem(s []item, i int) { p := &s[i]; p.a = 1; p.a = 2 }
func elemAndField(s []outer, i int) { p := &s[i]; p.in = item{}; p.in.a = 1 }
func elemDiffFields(s []item, i int) { p := &s[i]; p.a = 1; p.b = 2 }
func diffMapKeys(m map[string]*item) { m["a"].a = 1; m["b"].a = 2 }
func prefixPath(p *outer)     { p.in = item{}; p.in.a = 1 }
func loopElemBirth(items []*item) {
	for _, it := range items {
		it.a = 1
	}
}
`)
	loc := Locator{StableMap: func(ssa.Value) bool { return true }}
	storeLocs := func(fnName string) []Location {
		fn := srcFunc(t, res, fnName)
		var out []Location
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				st, ok := instr.(*ssa.Store)
				if !ok {
					continue
				}
				if _, isAlloc := st.Addr.(*ssa.Alloc); isAlloc {
					continue
				}
				l, ok := loc.Locate(st.Addr)
				if !ok {
					t.Fatalf("%s: Locate(%v) failed", fnName, st.Addr)
				}
				out = append(out, l)
			}
		}
		return out
	}

	for _, tc := range []struct {
		fn      string
		overlap bool
	}{
		{"sameField", true},
		{"diffFields", false},
		{"diffConstIdx", false},
		{"sameConstIdx", true},
		{"unknownIdx", false},
		{"sameUnknownElem", true},
		{"elemAndField", true},
		{"elemDiffFields", false},
		{"rangeConstIdx", true},
		{"diffMapKeys", false},
		{"prefixPath", true},
	} {
		t.Run(tc.fn, func(t *testing.T) {
			locs := storeLocs(tc.fn)
			if len(locs) != 2 {
				t.Fatalf("got %d store locations, want 2", len(locs))
			}
			if got := locs[0].Overlaps(locs[1]); got != tc.overlap {
				t.Errorf("%q.Overlaps(%q) = %v, want %v", locs[0].Path, locs[1].Path, got, tc.overlap)
			}
			if got := locs[1].Overlaps(locs[0]); got != tc.overlap {
				t.Errorf("%q.Overlaps(%q) = %v, want %v", locs[1].Path, locs[0].Path, got, tc.overlap)
			}
		})
	}

	t.Run("loopElemBirth", func(t *testing.T) {
		locs := storeLocs("loopElemBirth")
		if len(locs) != 1 {
			t.Fatalf("got %d store locations, want 1", len(locs))
		}
		if locs[0].Birth() == nil {
			t.Errorf("loop element location %q has nil Birth", locs[0].Path)
		}
	})
}

// TestSameElementOverlap checks locations whose paths have unknown elements. An equal birth identifies only a sole unknown element.
func TestSameElementOverlap(t *testing.T) {
	root, birth, other := new(ssa.Parameter), new(ssa.Lookup), new(ssa.Lookup)
	for _, tc := range []struct {
		a, b           string
		birthA, birthB ssa.Instruction
		overlap        bool
	}{
		{"[?]*.n", "[?]*.n", birth, birth, true},
		{"[?].in", "[?].in.n", birth, birth, true},
		{"[?]*.n", "[?]*.m", birth, birth, false},
		{"[?]*.n", "[?]*.n", birth, other, false},
		{"[?]*.n", "[?]*.n", birth, nil, false},
		{"[?]*.n", "[?]*.n", nil, nil, false},
		{"[?]*.m[?]*.n", "[?]*.m[?]*.n", birth, birth, false},
		{"[*]*.m[?]*.n", "[*]*.m[?]*.n", birth, birth, false},
		{"[0..]*.m[?]*.n", "[0..]*.m[?]*.n", birth, birth, false},
	} {
		a := Location{Root: root, Path: tc.a, birth: tc.birthA}
		b := Location{Root: root, Path: tc.b, birth: tc.birthB}
		if a.Overlaps(b) != tc.overlap || b.Overlaps(a) != tc.overlap {
			t.Errorf("%q and %q, same birth %v: overlap is %v and %v, want %v",
				tc.a, tc.b, tc.birthA == tc.birthB, a.Overlaps(b), b.Overlaps(a), tc.overlap)
		}
	}
}

func TestLeft(t *testing.T) {
	res := buildSSA(t, `package p

type item struct{ n int }

var items = map[string]*item{}

func selects(k string) { items[k].n = 1 }
func caller()          { selects("a") }
`)
	fn := srcFunc(t, res, "selects")
	var l Location
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if st, ok := instr.(*ssa.Store); ok {
				l, _ = Locator{Stable: func(ssa.Value) bool { return true }}.Locate(st.Addr)
			}
		}
	}
	if l.birth == nil || !l.Overlaps(l) {
		t.Fatalf("the location %q does not identify its element", l.Path)
	}
	if kept := l.Left(srcFunc(t, res, "caller")); kept != l {
		t.Errorf("Left of another function changes %#v to %#v", l, kept)
	}
	left := l.Left(fn)
	if left.birth != nil || !left.Same(l) {
		t.Errorf("Left gives %#v, want %#v without a birth", left, l)
	}
	if left.Overlaps(left) {
		t.Errorf("the element %q has an identity outside of its function", left.Path)
	}
}

func TestVariable(t *testing.T) {
	res := buildSSA(t, `package p

func reg(p *int) {}

func nestedEscaped() int {
	x := 1
	reg(&x)
	var out int
	func() {
		func() {
			out = x
		}()
	}()
	return out
}

func genericNested[T any](v T) T {
	x := v
	var out T
	func() {
		func() {
			out = x
		}()
	}()
	return out
}

func useGeneric() int { return genericNested(1) }
`)
	for _, name := range []string{"nestedEscaped", "genericNested"} {
		t.Run(name, func(t *testing.T) {
			fn := srcFunc(t, res, name)
			inner := fn.AnonFuncs[0].AnonFuncs[0]
			if len(inner.FreeVars) == 0 {
				t.Fatalf("no FreeVars in %s", inner)
			}
			for _, fv := range inner.FreeVars {
				got, ok := Variable(fv)
				if !ok {
					t.Fatalf("Variable(%s) failed", fv)
				}
				alloc, ok := got.(*ssa.Alloc)
				if !ok || alloc.Parent() != fn {
					t.Errorf("Variable(%s) = %v (%T, parent %v), want *ssa.Alloc in %s", fv, got, got, got.Parent(), fn)
				}
				// Non-FreeVar returns itself.
				same, ok := Variable(alloc)
				if !ok || same != alloc {
					t.Errorf("Variable(%v) = (%v, %v), want (%v, true)", alloc, same, ok, alloc)
				}
			}
		})
	}
}
