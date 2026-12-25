package races

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"

	"github.com/ryanfowler/gotcha/internal/engine"
)

func buildTestSSA(t *testing.T, src string) (*token.FileSet, *types.Package, *ssa.Package) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	conf := types.Config{}
	pkg := types.NewPackage("p", "p")
	ssaPkg, _, err := ssautil.BuildPackage(&conf, fset, pkg, []*ast.File{f}, ssa.SanityCheckFunctions)
	if err != nil {
		t.Fatal(err)
	}
	return fset, pkg, ssaPkg
}

// TestViewOfSymbolicResliceNonzeroStart directly verifies Bug 3:
// s1 := s[2:len(s)-1]; s2 := s1[:len(s)-2] yields start=2, end=0, limit=0
// (0 spare capacity) and s3 := s1[:] yields start=2, end=-1, limit=0.
func TestViewOfSymbolicResliceNonzeroStart(t *testing.T) {
	_, _, ssaPkg := buildTestSSA(t, `package p

func f(s []int) ([]int, []int) {
	s1 := s[2 : len(s)-1]
	s2 := s1[:len(s)-2]
	s3 := s1[:]
	return s2, s3
}
`)
	fn := ssaPkg.Func("f")
	if fn == nil {
		t.Fatal("missing func f")
	}
	var ret *ssa.Return
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if r, ok := instr.(*ssa.Return); ok {
				ret = r
			}
		}
	}
	if ret == nil || len(ret.Results) != 2 {
		t.Fatalf("unexpected return: %v", ret)
	}

	v2, ok := viewOf(ret.Results[0], 0)
	if !ok {
		t.Fatal("expected viewOf(s2) to succeed")
	}
	if v2.start != 2 || v2.end != 0 || v2.limit != 0 {
		t.Errorf("viewOf(s2) = {start:%d end:%d limit:%d}, want {start:2 end:0 limit:0}", v2.start, v2.end, v2.limit)
	}

	v3, ok := viewOf(ret.Results[1], 0)
	if !ok {
		t.Fatal("expected viewOf(s3) to succeed")
	}
	if v3.start != 2 || v3.end != -1 || v3.limit != 0 {
		t.Errorf("viewOf(s3) = {start:%d end:%d limit:%d}, want {start:2 end:-1 limit:0}", v3.start, v3.end, v3.limit)
	}
}

// TestStatelessBuiltins is a regression test for Bug 9:
// mutating builtins (delete, clear, copy, close, append) must NOT be treated
// as stateless, while pure builtins (len, cap) remain stateless.
func TestStatelessBuiltins(t *testing.T) {
	_, _, ssaPkg := buildTestSSA(t, `package p

type wrapper struct {
	m  map[string]int
	s  []int
	ch chan int
}

func (w *wrapper) run() {}

func (w *wrapper) delAndRun(k string) {
	delete(w.m, k)
	w.run()
}

func (w *wrapper) clearAndRun() {
	clear(w.m)
	w.run()
}

func (w *wrapper) copyAndRun(dst []int) {
	copy(dst, w.s)
	w.run()
}

func (w *wrapper) closeAndRun() {
	close(w.ch)
	w.run()
}

func (w *wrapper) appendAndRun() {
	_ = append(w.s, 1)
	w.run()
}

func (w *wrapper) lenAndRun() int {
	n := len(w.m)
	w.run()
	return n
}
`)
	c := &checker{}
	findRunCall := func(name string) *ssa.Call {
		var fn *ssa.Function
		for _, m := range ssaPkg.Members {
			if tp, ok := m.(*ssa.Type); ok {
				if meth := ssaPkg.Prog.LookupMethod(types.NewPointer(tp.Type()), ssaPkg.Pkg, name); meth != nil {
					fn = meth
				}
			}
		}
		if fn == nil {
			t.Fatalf("missing method %s", name)
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if call, ok := instr.(*ssa.Call); ok {
					if callee := call.Call.StaticCallee(); callee != nil && callee.Name() == "run" {
						return call
					}
				}
			}
		}
		t.Fatalf("missing run() call in %s", name)
		return nil
	}

	for _, name := range []string{"delAndRun", "clearAndRun", "copyAndRun", "closeAndRun", "appendAndRun"} {
		if c.transparent(findRunCall(name)) {
			t.Errorf("transparent(%s) = true, want false", name)
		}
	}
	if !c.transparent(findRunCall("lenAndRun")) {
		t.Errorf("transparent(lenAndRun) = false, want true")
	}
}

// TestFindLooseCellsIncludesSyntheticInit is a regression test for Bug 10a:
// package-level variable initializers (in synthetic init) taking the address
// of a global must mark that global in looseGlobals.
func TestFindLooseCellsIncludesSyntheticInit(t *testing.T) {
	fset, pkg, ssaPkg := buildTestSSA(t, `package p

var escapedGlobal = 1
var alias = &escapedGlobal
var directGlobal = 2

func readBoth() int {
	return escapedGlobal + directGlobal + *alias
}
`)
	ssaRes := &buildssa.SSA{Pkg: ssaPkg}
	for _, m := range ssaPkg.Members {
		if fn, ok := m.(*ssa.Function); ok && fn.Name() != "init" {
			ssaRes.SrcFuncs = append(ssaRes.SrcFuncs, fn)
		}
	}
	prog := &engine.Program{
		SSA:   ssaRes,
		Funcs: ssaRes.SrcFuncs,
	}
	c := &checker{
		pass: &analysis.Pass{Fset: fset, Pkg: pkg},
		prog: prog,
	}
	c.findLooseCells()

	escaped := ssaPkg.Var("escapedGlobal")
	direct := ssaPkg.Var("directGlobal")
	if !c.looseGlobals[escaped] {
		t.Errorf("expected escapedGlobal (taken address in var alias = &escapedGlobal) to be in looseGlobals")
	}
	if c.looseGlobals[direct] {
		t.Errorf("expected directGlobal not to be in looseGlobals")
	}
}

// TestRepresentativeDeterministicCrossFileOrder is a regression test for Bug 10b:
// representative must order positions with c.before (filename + offset) rather
// than raw token.Pos, which depends on file parse order.
func TestRepresentativeDeterministicCrossFileOrder(t *testing.T) {
	fset := token.NewFileSet()
	// Add b.go first so its token.Pos is numerically smaller than a.go's.
	fileB := fset.AddFile("b.go", -1, 100)
	fileA := fset.AddFile("a.go", -1, 100)
	posB := fileB.Pos(10)
	posA := fileA.Pos(10)
	if !(posB < posA) {
		t.Fatalf("expected raw posB (%d) < posA (%d)", posB, posA)
	}

	c := &checker{
		pass: &analysis.Pass{Fset: fset},
	}
	s := &summary{}
	members := []*access{
		{pos: posB},
		{pos: posA},
	}
	rep := c.representative(s, members)
	if rep.pos != posA {
		t.Errorf("representative chose pos=%v (%s), want posA=%v (%s)",
			rep.pos, fset.Position(rep.pos), posA, fset.Position(posA))
	}
}

func TestNameLooksLikeLock(t *testing.T) {
	wantTrue := []string{
		"lock", "Lock", "RLock", "WLock", "TryLock", "Acquire",
		"waitAndLockForWrite", "spinLock", "bufLock", "syncLock", "dbLock",
		"lockBlock", "blockLock",
	}
	for _, name := range wantTrue {
		if !nameLooksLikeLock(name) {
			t.Errorf("nameLooksLikeLock(%q) = false, want true", name)
		}
	}
	wantFalse := []string{
		"readBlock", "Block", "block", "clock", "WallClock", "flock", "Flock",
		"Unlock", "RUnlock", "tryUnlock", "BLOCK", "CLOCK", "FLOCK",
	}
	for _, name := range wantFalse {
		if nameLooksLikeLock(name) {
			t.Errorf("nameLooksLikeLock(%q) = true, want false", name)
		}
	}
}
