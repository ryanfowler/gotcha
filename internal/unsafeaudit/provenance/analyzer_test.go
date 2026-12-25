package provenance_test

import (
	"go/ast"
	"go/types"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"
	"golang.org/x/tools/go/analysis/checker"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/unsafeaudit/provenance"
)

func testdata(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "..", "testdata"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestFacts checks the exported unsafe summaries of provenance.Analyzer.
func TestFacts(t *testing.T) {
	analyzertest.Run(t, testdata(t), provenance.Analyzer, "provenance/dep")
}

// dump reports what Result gives to other analyzers: the provenance of
// each returned value, the mutated arguments of each call, and each
// call of a C function.
var dump = &analysis.Analyzer{
	Name:     "dump",
	Doc:      "reports the results of the provenance analyzer",
	Requires: []*analysis.Analyzer{engine.Analyzer, provenance.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		res := pass.ResultOf[provenance.Analyzer].(*provenance.Result)
		for _, fn := range pass.ResultOf[engine.Analyzer].(*engine.Program).SSA.SrcFuncs {
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					switch x := instr.(type) {
					case *ssa.Return:
						if len(x.Results) != 1 || !ast.IsExported(fn.Name()) {
							continue
						}
						p := res.Of(x.Results[0])
						msg := "of: " + p.Kind.String()
						if p.OriginType != nil {
							msg += " " + types.TypeString(p.OriginType, nil)
						}
						if p.SafepointHit.IsValid() {
							msg += " crossed"
						}
						pass.Reportf(x.Pos(), "%s", msg)
					case *ssa.Call:
						var names []string
						for _, arg := range res.Mutated(x) {
							names = append(names, arg.Name())
						}
						if len(names) > 0 {
							pass.Reportf(x.Pos(), "mutated: %s", strings.Join(names, ", "))
						}
						if callee := x.Common().StaticCallee(); callee != nil {
							if name, ok := provenance.CFuncName(callee); ok {
								pass.Reportf(x.Pos(), "C function %s", name)
							}
						}
					}
				}
			}
		}
		return nil, nil
	},
}

// TestResult checks the API that the other checks of the unsafe module use.
func TestResult(t *testing.T) {
	analyzertest.Run(t, testdata(t), dump, "provenance/api")
}

// TestRealPackages runs the analyzer over standard-library packages
// that are full of valid unsafe code. Every safepoint violation there is a false
// positive.
func TestRealPackages(t *testing.T) {
	if testing.Short() {
		t.Skip("loads and analyzes large packages")
	}
	pkgs, err := packages.Load(&packages.Config{Mode: packages.LoadAllSyntax}, "syscall", "reflect", "strings", "os")
	if err != nil {
		t.Fatal(err)
	}
	graph, err := checker.Analyze([]*analysis.Analyzer{provenance.Analyzer}, pkgs, nil)
	if err != nil {
		t.Fatal(err)
	}
	for act := range graph.All() {
		if act.Err != nil {
			t.Errorf("%s: %v", act, act.Err)
		}
		if res, ok := act.Result.(*provenance.Result); ok {
			for _, sp := range res.Safepoints {
				t.Errorf("%s: unexpected safepoint in %s: %s", act.Package.Fset.Position(sp.Pos), sp.Fn, sp.HitLabel)
			}
		}
	}
}

func TestFactsOnlyClosureReadOnly(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p // want package:"pkg-readonly"

import "unsafe"

func F(s string) []byte { // want F:"returns-readonly"
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	return func() []byte { return b }()
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, provenance.FactsOnlyAnalyzer, "p")
}

// TestFactsOnlyWithoutImports checks a package that uses reflect.Value.Pointer
// without an import of reflect. Only the type information shows the use, so
// FactsOnlyAnalyzer needs engine.Syntax.
func TestFactsOnlyWithoutImports(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"dep/dep.go": `package dep

import "reflect"

func Value(p *int) reflect.Value { return reflect.ValueOf(p) }
`,
		"p/p.go": `package p // want package:"pkg-uintptr"

import "dep"

func Addr(p *int) uintptr { // want Addr:"returns-uintptr"
	return dep.Value(p).Pointer()
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, provenance.FactsOnlyAnalyzer, "p")
}

func TestNilReturnNotForeign(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"nilonly/nilonly.go": `package nilonly

import (
	"errors"
	"unsafe"
)

type Foo struct{ X int }

var errUnimpl = errors.New("unimplemented")

func Stub() *Foo { return nil }

func Unimpl() (*Foo, error) { return nil, errUnimpl }

func NilUnsafe() unsafe.Pointer { return nil }
`,
		"foreignok/foreignok.go": `package foreignok // want package:"pkg-foreign"

import "unsafe"

func _Cfunc_malloc(n uintptr) unsafe.Pointer { return nil }

func AllocOrNil(n uintptr) unsafe.Pointer { // want AllocOrNil:"^returns-foreign$"
	if n == 0 {
		return nil
	}
	return _Cfunc_malloc(n)
}

func AllocTypedOrNil(n uintptr) (*int, error) { // want AllocTypedOrNil:"^returns-foreign$"
	if n == 0 {
		return nil, nil
	}
	return (*int)(_Cfunc_malloc(n)), nil
}

func MixedGoOrForeign(useC bool) unsafe.Pointer {
	if useC {
		return _Cfunc_malloc(8)
	}
	return unsafe.Pointer(new(int))
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, provenance.Analyzer, "nilonly", "foreignok")
	analyzertest.Run(t, dir, provenance.FactsOnlyAnalyzer, "nilonly", "foreignok")
}

func TestSliceHeaderLenNotReadOnly(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"reflect"
	"unsafe"
)

func CopyLenViaView(s string, buf []byte) []byte {
	var b []byte
	sh := (*reflect.StringHeader)(unsafe.Pointer(&s))
	bh := (*reflect.SliceHeader)(unsafe.Pointer(&b))
	bh.Data = uintptr(unsafe.Pointer(&buf[0]))
	bh.Len = sh.Len
	bh.Cap = sh.Len
	return b
}

func CopyLenViaLiteral(s string, buf []byte) []byte {
	sh := (*reflect.StringHeader)(unsafe.Pointer(&s))
	bh := reflect.SliceHeader{
		Data: uintptr(unsafe.Pointer(&buf[0])),
		Len:  sh.Len,
		Cap:  sh.Len,
	}
	return *(*[]byte)(unsafe.Pointer(&bh))
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, provenance.Analyzer, "p")

	checkNoReadOnly := &analysis.Analyzer{
		Name:     "checknoreadonly",
		Doc:      "verifies returned byte slices are not ProvReadOnlyBytes",
		Requires: []*analysis.Analyzer{engine.Analyzer, provenance.Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			res := pass.ResultOf[provenance.Analyzer].(*provenance.Result)
			for _, fn := range pass.ResultOf[engine.Analyzer].(*engine.Program).SSA.SrcFuncs {
				for _, b := range fn.Blocks {
					for _, instr := range b.Instrs {
						ret, ok := instr.(*ssa.Return)
						if !ok || len(ret.Results) != 1 {
							continue
						}
						if got := res.Of(ret.Results[0]).Kind; got == provenance.ProvReadOnlyBytes {
							t.Errorf("%s: returned slice unexpectedly has ProvReadOnlyBytes", fn.Name())
						}
					}
				}
			}
			return nil, nil
		},
	}
	analyzertest.Run(t, dir, checkNoReadOnly, "p")
}

func TestNoImportObjectFactAfterRun(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"dep/dep.go": `package dep

func Fill(b []byte) {
	for i := range b {
		b[i] = 1
	}
}

func ReadOnly(b []byte) int {
	return len(b)
}

func Unused(b []byte) {
	b[0] = 2
}
`,
		"use/use.go": `package use

import (
	"dep"
	"unsafe"
)

func StaticCall(s string) {
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	dep.Fill(b)
	_ = dep.ReadOnly(b)
}

func DynamicCall(s string, cond bool) {
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	f := dep.Fill
	if !cond {
		f = func(x []byte) { dep.Fill(x) }
	}
	f(b)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	var unusedFn atomic.Pointer[ssa.Function]
	wrappedProv := *provenance.Analyzer
	origRun := provenance.Analyzer.Run
	wrappedProv.Run = func(pass *analysis.Pass) (any, error) {
		if pass.Pkg.Name() == "dep" {
			for _, fn := range pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs {
				if fn.Name() == "Unused" {
					unusedFn.Store(fn)
				}
			}
		}
		var done atomic.Bool
		origImport := pass.ImportObjectFact
		pass.ImportObjectFact = func(obj types.Object, fact analysis.Fact) bool {
			if done.Load() {
				t.Errorf("ImportObjectFact(%v) called after provenance.Analyzer returned for %s", obj, pass.Pkg.Path())
			}
			return origImport(obj, fact)
		}
		res, err := origRun(pass)
		done.Store(true)
		return res, err
	}

	var sawStaticMut, sawDynamicMut, sawStaticSum, sawUnusedSum bool
	consumer := &analysis.Analyzer{
		Name:     "consumer",
		Doc:      "queries Result.Summary and Result.Mutated after provenance.Analyzer finishes",
		Requires: []*analysis.Analyzer{engine.Analyzer, &wrappedProv},
		Run: func(pass *analysis.Pass) (any, error) {
			if pass.Pkg.Name() != "use" {
				return nil, nil
			}
			prog := pass.ResultOf[engine.Analyzer].(*engine.Program)
			res := pass.ResultOf[&wrappedProv].(*provenance.Result)
			for _, fn := range prog.Funcs {
				for _, b := range fn.Blocks {
					for _, instr := range b.Instrs {
						call, ok := instr.(ssa.CallInstruction)
						if !ok {
							continue
						}
						mut := res.Mutated(call)
						if fn.Name() == "StaticCall" {
							if sc := call.Common().StaticCallee(); sc != nil && sc.Name() == "Fill" {
								if len(mut) != 1 {
									t.Errorf("StaticCall: Mutated(dep.Fill) = %v, want 1 arg", mut)
								} else {
									sawStaticMut = true
								}
								if sum := res.Summary(sc); !slices.Contains(sum.MutatesByteSliceParam, 0) {
									t.Errorf("Summary(dep.Fill).MutatesByteSliceParam = %v, want [0]", sum.MutatesByteSliceParam)
								} else {
									sawStaticSum = true
								}
							}
						}
						if fn.Name() == "DynamicCall" && call.Common().StaticCallee() == nil {
							if _, isBuiltin := call.Common().Value.(*ssa.Builtin); !isBuiltin {
								if len(mut) != 1 {
									t.Errorf("DynamicCall: Mutated(f) = %v, want 1 arg", mut)
								} else {
									sawDynamicMut = true
								}
							}
						}
					}
				}
			}
			if unused := unusedFn.Load(); unused != nil {
				sum := res.Summary(unused)
				if sum == nil {
					t.Errorf("Summary(dep.Unused) = nil, want non-nil empty summary")
				} else {
					sawUnusedSum = true
				}
			}
			return nil, nil
		},
	}

	analyzertest.Run(t, dir, consumer, "use")
	if !sawStaticMut || !sawDynamicMut || !sawStaticSum || !sawUnusedSum {
		t.Errorf("missing assertions: staticMut=%v dynamicMut=%v staticSum=%v unusedSum=%v",
			sawStaticMut, sawDynamicMut, sawStaticSum, sawUnusedSum)
	}
}
