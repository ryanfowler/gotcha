package lockset

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

func TestLockFreeMatchesFullPath(t *testing.T) {
	const src = `package p

type setter interface{ set(int) }

type item struct {
	x int
}

func (it *item) set(v int) { it.x = v }

func gen[T any](it *item, _ T) { it.x = 2 }

func helperMethodVal(it *item) { it.x = 3 }

func ctor() *item {
	it := &item{}
	gen(it, 1)
	f := func() { helperMethodVal(it) }
	f()
	return it
}

func useIface(s setter) {
	s.set(4)
}

func publish() {
	useIface(&item{})
}

func alwaysPanic(it *item) {
	defer func() { it.x = 5 }()
	panic("boom")
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Implicits:  make(map[ast.Node]types.Object),
		Instances:  make(map[*ast.Ident]types.Instance),
		Scopes:     make(map[ast.Node]*types.Scope),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
	}
	cfg := &types.Config{Importer: importer.Default()}
	pkg, err := cfg.Check("p", fset, []*ast.File{file}, info)
	if err != nil {
		t.Fatal(err)
	}

	results := make(map[*analysis.Analyzer]any)
	for _, a := range []*analysis.Analyzer{engine.NoReturnAnalyzer, engine.Analyzer} {
		in := make(map[*analysis.Analyzer]any)
		for _, req := range a.Requires {
			in[req] = results[req]
		}
		pass := &analysis.Pass{
			Analyzer:         a,
			Fset:             fset,
			Files:            []*ast.File{file},
			Pkg:              pkg,
			TypesInfo:        info,
			TypesSizes:       types.SizesFor("gc", "amd64"),
			ResultOf:         in,
			Report:           func(analysis.Diagnostic) {},
			ImportObjectFact: func(types.Object, analysis.Fact) bool { return false },
			ExportObjectFact: func(types.Object, analysis.Fact) {},
		}
		res, err := a.Run(pass)
		if err != nil {
			t.Fatalf("%s: %v", a.Name, err)
		}
		results[a] = res
	}

	runMode := func(forceFull bool) *Result {
		pass := &analysis.Pass{
			Analyzer:         Analyzer,
			Fset:             fset,
			Files:            []*ast.File{file},
			Pkg:              pkg,
			TypesInfo:        info,
			TypesSizes:       types.SizesFor("gc", "amd64"),
			ResultOf:         map[*analysis.Analyzer]any{engine.Analyzer: results[engine.Analyzer]},
			Report:           func(analysis.Diagnostic) {},
			ImportObjectFact: func(types.Object, analysis.Fact) bool { return false },
			ExportObjectFact: func(types.Object, analysis.Fact) {},
		}
		a := &pkgAnalysis{
			pass:    pass,
			prog:    results[engine.Analyzer].(*engine.Program),
			infos:   make(map[*ssa.Function]*FuncInfo),
			dynamic: make(map[TypeKey]bool),
		}
		if forceFull {
			a.hasLocks = true
		} else {
			a.hasLocks = a.detectLocks()
			if a.hasLocks {
				t.Fatalf("expected detectLocks() == false for lock-free fixture")
			}
		}
		for _, fn := range a.prog.Funcs {
			a.info(fn)
		}
		res := &Result{Package: a.prog.SSA.Pkg, DynamicLockTypes: a.dynamic}
		for _, fn := range a.prog.Funcs {
			if fi := a.infos[fn]; fi != nil {
				res.Funcs = append(res.Funcs, fi)
			}
		}
		res.Outliers = a.resolveEntries(res.Funcs, true)
		return res
	}

	fast := runMode(false)
	full := runMode(true)
	if len(fast.Funcs) != len(full.Funcs) {
		t.Fatalf("func count mismatch: fast=%d full=%d", len(fast.Funcs), len(full.Funcs))
	}
	for i := range fast.Funcs {
		ff, fl := fast.Funcs[i], full.Funcs[i]
		if !ff.Entry.equal(fl.Entry) {
			t.Errorf("%s: Entry mismatch: fast=%+v full=%+v", ff.Fn.Name(), ff.Entry, fl.Entry)
		}
		if len(ff.Touches) != len(fl.Touches) {
			t.Errorf("%s: touch count mismatch: fast=%d full=%d", ff.Fn.Name(), len(ff.Touches), len(fl.Touches))
			continue
		}
		for j := range ff.Touches {
			tf, tl := ff.Touches[j], fl.Touches[j]
			if tf.Private != tl.Private || tf.MaybePrivate != tl.MaybePrivate || tf.Ambiguous != tl.Ambiguous || tf.Once != tl.Once {
				t.Errorf("%s touch %d: fast=(priv=%v maybePriv=%v amb=%v once=%v) full=(priv=%v maybePriv=%v amb=%v once=%v)",
					ff.Fn.Name(), j, tf.Private, tf.MaybePrivate, tf.Ambiguous, tf.Once, tl.Private, tl.MaybePrivate, tl.Ambiguous, tl.Once)
			}
		}
	}
}

func TestLockFreeFactsWithTouchesMatchesFullPath(t *testing.T) {
	cases := []struct {
		name       string
		src        string
		wantNoCall bool
	}{
		{
			name: "with_touches",
			src: `package p

type Counter struct {
	N int64
}

func helper(c *Counter) { c.N = 1 }

func New() *Counter {
	c := &Counter{}
	helper(c)
	return c
}

func init() {
	c := &Counter{}
	defer helper(c)
	go helper(c)
}
`,
		},
		{
			name:       "without_touches",
			wantNoCall: true,
			src: `package p

func New() *int {
	v := 42
	return &v
}

func Use() int {
	p := New()
	return *p
}
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "p.go", tc.src, 0)
			if err != nil {
				t.Fatal(err)
			}
			info := &types.Info{
				Types:      make(map[ast.Expr]types.TypeAndValue),
				Defs:       make(map[*ast.Ident]types.Object),
				Uses:       make(map[*ast.Ident]types.Object),
				Implicits:  make(map[ast.Node]types.Object),
				Selections: make(map[*ast.SelectorExpr]*types.Selection),
				Scopes:     make(map[ast.Node]*types.Scope),
				Instances:  make(map[*ast.Ident]types.Instance),
			}
			conf := types.Config{Importer: importer.Default()}
			pkg, err := conf.Check("example.com/p", fset, []*ast.File{file}, info)
			if err != nil {
				t.Fatal(err)
			}

			results := make(map[*analysis.Analyzer]any)
			for _, a := range []*analysis.Analyzer{engine.NoReturnAnalyzer, engine.Analyzer} {
				in := make(map[*analysis.Analyzer]any)
				for _, req := range a.Requires {
					in[req] = results[req]
				}
				pass := &analysis.Pass{
					Analyzer:         a,
					Fset:             fset,
					Files:            []*ast.File{file},
					Pkg:              pkg,
					TypesInfo:        info,
					TypesSizes:       types.SizesFor("gc", "amd64"),
					ResultOf:         in,
					Report:           func(analysis.Diagnostic) {},
					ImportObjectFact: func(types.Object, analysis.Fact) bool { return false },
					ExportObjectFact: func(types.Object, analysis.Fact) {},
				}
				res, err := a.Run(pass)
				if err != nil {
					t.Fatalf("%s: %v", a.Name, err)
				}
				results[a] = res
			}

			runFacts := func(forceFull bool) *Result {
				pass := &analysis.Pass{
					Analyzer:         FactsOnlyAnalyzer,
					Fset:             fset,
					Files:            []*ast.File{file},
					Pkg:              pkg,
					TypesInfo:        info,
					TypesSizes:       types.SizesFor("gc", "amd64"),
					ResultOf:         map[*analysis.Analyzer]any{engine.Analyzer: results[engine.Analyzer]},
					Report:           func(analysis.Diagnostic) {},
					ImportObjectFact: func(types.Object, analysis.Fact) bool { return false },
					ExportObjectFact: func(types.Object, analysis.Fact) {},
				}
				if !forceFull {
					res, err := run(pass, modeFactsWithTouches)
					if err != nil {
						t.Fatal(err)
					}
					return res.(*Result)
				}
				a := &pkgAnalysis{
					pass:     pass,
					prog:     results[engine.Analyzer].(*engine.Program),
					mode:     modeFactsWithTouches,
					hasLocks: true,
					infos:    make(map[*ssa.Function]*FuncInfo),
					dynamic:  make(map[TypeKey]bool),
				}
				for _, fn := range a.prog.Funcs {
					a.info(fn)
				}
				res := &Result{Package: a.prog.SSA.Pkg, DynamicLockTypes: a.dynamic}
				for _, fn := range a.prog.Funcs {
					if fi := a.infos[fn]; fi != nil {
						res.Funcs = append(res.Funcs, fi)
					}
				}
				a.resolveEntries(res.Funcs, false)
				return res
			}

			fast := runFacts(false)
			full := runFacts(true)
			if len(fast.Funcs) != len(full.Funcs) {
				t.Fatalf("func count mismatch: fast=%d full=%d", len(fast.Funcs), len(full.Funcs))
			}
			for i := range fast.Funcs {
				ff, fl := fast.Funcs[i], full.Funcs[i]
				if ff.Summary.ReturnsFresh != fl.Summary.ReturnsFresh || ff.Summary.MaybeFresh != fl.Summary.MaybeFresh {
					t.Errorf("%s: Summary mismatch: fast=%+v full=%+v", ff.Fn.Name(), ff.Summary, fl.Summary)
				}
				if len(ff.Touches) != len(fl.Touches) {
					t.Errorf("%s: touch count mismatch: fast=%d full=%d", ff.Fn.Name(), len(ff.Touches), len(fl.Touches))
					continue
				}
				for j := range ff.Touches {
					tf, tl := ff.Touches[j], fl.Touches[j]
					if tf.Private != tl.Private || tf.Once != tl.Once {
						t.Errorf("%s touch %d: fast=(priv=%v once=%v) full=(priv=%v once=%v)",
							ff.Fn.Name(), j, tf.Private, tf.Once, tl.Private, tl.Once)
					}
				}
				if tc.wantNoCall {
					if len(ff.Calls) != 0 {
						t.Errorf("%s: expected 0 Calls on touchless lock-free pkg, got %d", ff.Fn.Name(), len(ff.Calls))
					}
					continue
				}
				if len(ff.Calls) != len(fl.Calls) {
					t.Errorf("%s: Calls count mismatch: fast=%d full=%d", ff.Fn.Name(), len(ff.Calls), len(fl.Calls))
					continue
				}
				fullByInstr := make(map[ssa.Instruction]*CallSite, len(fl.Calls))
				for _, cl := range fl.Calls {
					fullByInstr[cl.Instr] = cl
				}
				for _, cf := range ff.Calls {
					cl, ok := fullByInstr[cf.Instr]
					if !ok || cf.Async != cl.Async || len(cf.Callees) != len(cl.Callees) {
						t.Errorf("%s call %v: mismatch fast=%+v full=%+v", ff.Fn.Name(), cf.Instr, cf, cl)
					}
				}
			}
		})
	}
}
