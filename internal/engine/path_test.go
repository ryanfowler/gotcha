package engine_test

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"slices"
	"testing"

	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"

	"github.com/ryanfowler/gotcha/internal/engine"
)

func TestParseAndFormatPath(t *testing.T) {
	cases := []struct {
		raw  string
		want []engine.PathStep
	}{
		{"", nil},
		{".a.b", []engine.PathStep{{Kind: engine.StepField, Name: "a"}, {Kind: engine.StepField, Name: "b"}}},
		{".cells[0].data[12]", []engine.PathStep{
			{Kind: engine.StepField, Name: "cells"},
			{Kind: engine.StepIndex, Index: 0},
			{Kind: engine.StepField, Name: "data"},
			{Kind: engine.StepIndex, Index: 12},
		}},
		{`*["a"].x`, []engine.PathStep{
			{Kind: engine.StepDeref},
			{Kind: engine.StepMapKey, Name: "a"},
			{Kind: engine.StepField, Name: "x"},
		}},
		{`*[-1].x`, []engine.PathStep{
			{Kind: engine.StepDeref},
			{Kind: engine.StepIndex, Index: -1},
			{Kind: engine.StepField, Name: "x"},
		}},
		{".ptr*.items[?].~", []engine.PathStep{
			{Kind: engine.StepField, Name: "ptr"},
			{Kind: engine.StepDeref},
			{Kind: engine.StepField, Name: "items"},
			{Kind: engine.StepAnyElem},
			{Kind: engine.StepSomeState},
		}},
		{".m[]", []engine.PathStep{{Kind: engine.StepField, Name: "m"}, {Kind: engine.StepMapBody}}},
		{".s[*]", []engine.PathStep{{Kind: engine.StepField, Name: "s"}, {Kind: engine.StepAllElems}}},
		{".s[0..]", []engine.PathStep{{Kind: engine.StepField, Name: "s"}, {Kind: engine.StepSliceRange}}},
		{".~writer", []engine.PathStep{{Kind: engine.StepSomeState, Name: "writer"}}},
		{".conn*.~reader", []engine.PathStep{
			{Kind: engine.StepField, Name: "conn"},
			{Kind: engine.StepDeref},
			{Kind: engine.StepSomeState, Name: "reader"},
		}},
	}
	for _, tc := range cases {
		got, ok := engine.ParsePath(tc.raw)
		if !ok {
			t.Fatalf("ParsePath(%q) failed", tc.raw)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("ParsePath(%q) = %+v, want %+v", tc.raw, got, tc.want)
		}
		if roundTrip := engine.FormatPath(got); roundTrip != tc.raw {
			t.Errorf("FormatPath(%q) = %q", tc.raw, roundTrip)
		}
	}
	for _, bad := range []string{"[abc]", "foo", ".", "[1", `["unterminated]`} {
		if _, ok := engine.ParsePath(bad); ok {
			t.Errorf("ParsePath(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestAccessPathRelation(t *testing.T) {
	r1 := new(ssa.Alloc)
	r2 := new(ssa.Alloc)
	p1 := new(ssa.Parameter)
	p2 := new(ssa.Parameter)
	b1 := new(ssa.Alloc)
	b2 := new(ssa.Alloc)

	mk := func(root ssa.Value, path string, birth ssa.Instruction) engine.AccessPath {
		steps, ok := engine.ParsePath(path)
		if !ok {
			t.Fatalf("ParsePath(%q) failed", path)
		}
		return engine.AccessPath{Root: root, Steps: steps, Birth: birth}
	}

	cases := []struct {
		name string
		a, b engine.AccessPath
		want engine.AliasRelation
	}{
		{"same-field", mk(r1, ".a.b", b1), mk(r1, ".a.b", b1), engine.AliasMust},
		{"distinct-alloc-inline", mk(r1, ".a", b1), mk(r2, ".a", b2), engine.AliasDisjoint},
		{"distinct-alloc-deref", mk(r1, ".p*.x", b1), mk(r2, ".p*.x", b2), engine.AliasMay},
		{"distinct-params", mk(p1, ".a", nil), mk(p2, ".a", nil), engine.AliasMay},
		{"nil-root", mk(nil, ".a", nil), mk(r1, ".a", b1), engine.AliasMay},
		{"different-birth-same-root", mk(r1, ".a", b1), mk(r1, ".a", b2), engine.AliasMay},
		{"nil-and-nonnil-birth", mk(r1, ".a", nil), mk(r1, ".a", b1), engine.AliasMay},
		{"different-field", mk(r1, ".a", b1), mk(r1, ".b", b1), engine.AliasDisjoint},
		{"different-ptr-fields-deref", mk(r1, ".p*.x", b1), mk(r1, ".q*.x", b1), engine.AliasMay},
		{"different-const-index", mk(r1, ".arr[0]", b1), mk(r1, ".arr[1]", b1), engine.AliasDisjoint},
		{"different-string-keys", mk(r1, `.m["a"]`, b1), mk(r1, `.m["b"]`, b1), engine.AliasDisjoint},
		{"different-neg-int-keys", mk(r1, `.m[-1]`, b1), mk(r1, `.m[-2]`, b1), engine.AliasDisjoint},
		{"struct-and-inline-field", mk(r1, ".a", b1), mk(r1, ".a.b", b1), engine.AliasMay},
		{"array-and-all-elems", mk(r1, ".arr", b1), mk(r1, ".arr[*]", b1), engine.AliasMay},
		{"array-and-range", mk(r1, ".arr", b1), mk(r1, ".arr[0..]", b1), engine.AliasMay},
		{"ptr-field-and-pointee", mk(r1, ".p", b1), mk(r1, ".p*.x", b1), engine.AliasDisjoint},
		{"map-header-and-body", mk(r1, ".m", b1), mk(r1, ".m[]", b1), engine.AliasDisjoint},
		{"map-body-vs-body", mk(r1, ".m[]", b1), mk(r1, ".m[]", b1), engine.AliasMay},
		{"map-body-vs-key", mk(r1, ".m[]", b1), mk(r1, `.m["a"]`, b1), engine.AliasMay},
		{"somestate-vs-field", mk(r1, ".~", b1), mk(r1, ".a", b1), engine.AliasMay},
		{"somestate-vs-somestate", mk(r1, ".~", b1), mk(r1, ".~", b1), engine.AliasMay},
		{"named-somestate-distinct", mk(r1, ".~writer", b1), mk(r1, ".~reader", b1), engine.AliasDisjoint},
		{"named-somestate-same", mk(r1, ".~writer", b1), mk(r1, ".~writer", b1), engine.AliasMay},
		{"named-vs-unnamed-somestate", mk(r1, ".~writer", b1), mk(r1, ".~", b1), engine.AliasMay},
		{"named-somestate-vs-field", mk(r1, ".~writer", b1), mk(r1, ".a", b1), engine.AliasMay},
		{"named-somestate-vs-whole", mk(r1, "", b1), mk(r1, ".~writer", b1), engine.AliasMay},
		{"named-somestate-after-deref-same-prefix", mk(r1, ".conn*.~writer", b1), mk(r1, ".conn*.~reader", b1), engine.AliasDisjoint},
		{"dynamic-index-vs-dynamic", mk(r1, ".s[?]", b1), mk(r1, ".s[?]", b1), engine.AliasMay},
		{"dynamic-index-vs-const", mk(r1, ".s[?]", b1), mk(r1, ".s[0]", b1), engine.AliasMay},
		{"all-elems-vs-const", mk(r1, ".s[*]", b1), mk(r1, ".s[0]", b1), engine.AliasMay},
		{"range-vs-const", mk(r1, ".s[0..]", b1), mk(r1, ".s[2]", b1), engine.AliasMay},
	}
	for _, tc := range cases {
		if got := tc.a.Relation(tc.b); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
		if got := tc.b.Relation(tc.a); got != tc.want {
			t.Errorf("%s (symmetric): got %v, want %v", tc.name, got, tc.want)
		}
	}

	if !mk(r1, ".p*.x", b1).HasDeref() {
		t.Error("expected HasDeref true")
	}
	if mk(r1, ".p.x", b1).HasDeref() {
		t.Error("expected HasDeref false")
	}
	if !mk(r1, ".s[?].x", b1).HasUnknownIndex() {
		t.Error("expected HasUnknownIndex true")
	}
}

func TestAccessPathFromRealSSA(t *testing.T) {
	const src = `package p

type item struct{ x int }

func MapKeys() {
	ms := map[string]*item{"a": {}, "b": {}}
	ms["a"].x = 1
	ms["b"].x = 2
	mi := map[int]*item{-1: {}, -2: {}}
	mi[-1].x = 1
	mi[-2].x = 2
}

func DynamicSlice(s []int, i int) {
	s[i] = 1
	s[i] = 2
	s[0] = 3
}

func TwoParams(a, b *item) {
	a.x = 1
	b.x = 2
}

func PhiAlias(cond bool, a, b *item) {
	p := a
	if cond {
		p = b
	}
	a.x = 1
	p.x = 2
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	conf := types.Config{Importer: importer.Default()}
	pkg := types.NewPackage("p", "p")
	ssaPkg, _, err := ssautil.BuildPackage(&conf, fset, pkg, []*ast.File{file}, ssa.InstantiateGenerics)
	if err != nil {
		t.Fatal(err)
	}
	loc := engine.Locator{StableMap: func(ssa.Value) bool { return true }}
	storePaths := func(fnName string) []engine.AccessPath {
		fn := ssaPkg.Func(fnName)
		if fn == nil {
			t.Fatalf("missing func %s", fnName)
		}
		var out []engine.AccessPath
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
					continue
				}
				ap, ok := l.AccessPath()
				if !ok {
					t.Fatalf("%s: AccessPath failed for %q", fnName, l.Path)
				}
				out = append(out, ap)
			}
		}
		return out
	}

	// MapKeys: string and negative int keys parse cleanly and are disjoint.
	mp := storePaths("MapKeys")
	if len(mp) < 4 {
		t.Fatalf("MapKeys: expected >= 4 store paths, got %d", len(mp))
	}
	if got := mp[0].Relation(mp[1]); got != engine.AliasDisjoint {
		t.Errorf("MapKeys ms[\"a\"].x vs ms[\"b\"].x = %v, want AliasDisjoint", got)
	}
	if got := mp[2].Relation(mp[3]); got != engine.AliasDisjoint {
		t.Errorf("MapKeys mi[-1].x vs mi[-2].x = %v, want AliasDisjoint", got)
	}

	// DynamicSlice: s[i] vs s[i] and s[i] vs s[0] must be AliasMay (not Disjoint).
	sp := storePaths("DynamicSlice")
	if len(sp) != 3 {
		t.Fatalf("DynamicSlice: expected 3 store paths, got %d", len(sp))
	}
	if got := sp[0].Relation(sp[1]); got != engine.AliasMay {
		t.Errorf("DynamicSlice s[i] vs s[i] = %v, want AliasMay", got)
	}
	if got := sp[0].Relation(sp[2]); got != engine.AliasMay {
		t.Errorf("DynamicSlice s[i] vs s[0] = %v, want AliasMay", got)
	}

	// TwoParams: two pointer parameters may alias.
	pp := storePaths("TwoParams")
	if len(pp) != 2 {
		t.Fatalf("TwoParams: expected 2 store paths, got %d", len(pp))
	}
	if got := pp[0].Relation(pp[1]); got != engine.AliasMay {
		t.Errorf("TwoParams a.x vs b.x = %v, want AliasMay", got)
	}

	// PhiAlias: a and phi(a, b) may alias.
	ph := storePaths("PhiAlias")
	if len(ph) != 2 {
		t.Fatalf("PhiAlias: expected 2 store paths, got %d", len(ph))
	}
	if got := ph[0].Relation(ph[1]); got != engine.AliasMay {
		t.Errorf("PhiAlias a.x vs p.x = %v, want AliasMay", got)
	}
}

// TestRelationAgreesWithOverlaps checks that locations that overlap are never
// disjoint, and that one location with itself overlaps if the relation is AliasMust.
func TestRelationAgreesWithOverlaps(t *testing.T) {
	root := new(ssa.Alloc)
	steps := []string{"", ".a", ".b", "*", "[]", "[0]", "[1]", `["k"]`, "[?]", "[*]", "[0..]", ".~", ".~w"}
	var locs []engine.Location
	for _, x := range steps {
		for _, y := range steps {
			for _, z := range steps {
				locs = append(locs, engine.Location{Root: root, Path: x + y + z})
			}
		}
	}
	paths := make([]engine.AccessPath, len(locs))
	for i, l := range locs {
		var ok bool
		if paths[i], ok = l.AccessPath(); !ok {
			t.Fatalf("no AccessPath for %q", l.Path)
		}
	}
	for i, a := range locs {
		for j, b := range locs {
			relation, overlaps := paths[i].Relation(paths[j]), a.Overlaps(b)
			if overlaps && relation == engine.AliasDisjoint || !overlaps && relation == engine.AliasMust {
				t.Fatalf("%q and %q: Overlaps = %v, Relation = %v", a.Path, b.Path, overlaps, relation)
			}
		}
	}
}
