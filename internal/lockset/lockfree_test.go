package lockset

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/analysis/passes/ctrlflow"
	"golang.org/x/tools/go/analysis/passes/inspect"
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
	for _, a := range []*analysis.Analyzer{inspect.Analyzer, ctrlflow.Analyzer, buildssa.Analyzer, engine.Analyzer} {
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
		res.Outliers = a.resolveEntries(res.Funcs)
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
