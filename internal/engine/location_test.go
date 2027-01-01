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
