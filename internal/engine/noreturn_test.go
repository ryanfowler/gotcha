package engine

import (
	"go/ast"
	"go/importer"
	"go/token"
	"go/types"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/ctrlflow"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ssa"
)

func TestNoReturnMatchesCtrlflow(t *testing.T) {
	const src = `package p

func empty() {}

func simpleReturn(x int) int {
	y := x + 1
	return y
}

func alwaysPanic() {
	panic("boom")
}

func panicThenReturn() int {
	panic("boom")
	return 1
}

func deferBeforePanic() {
	defer func() { _ = recover() }()
	panic("boom")
}

func callNoReturn() {
	alwaysPanic()
}

func callNoReturnForValue() int {
	x := panicWithResult()
	return x
}

func panicWithResult() int {
	panic("boom")
}

func conditionalPanic(b bool) {
	if b {
		panic("boom")
	}
}

func bothBranchesPanic(b bool) {
	if b {
		panic("a")
	} else {
		alwaysPanic()
	}
}

func infiniteLoop() {
	for {
	}
}

func loopWithBreak(b bool) {
	for {
		if b {
			break
		}
	}
}

func emptySelect() {
	select {}
}

func gotoSkipsPanic(b bool) {
	if b {
		goto end
	}
	panic("boom")
end:
	return
}

func mutualA() { mutualB() }
func mutualB() { mutualA() }

func callerOfMutual() {
	mutualA()
}

func panicAfterStmt() {
	x := 1
	_ = x
	alwaysPanic()
}

func deferAfterPanic() {
	panic("boom")
	defer func() {}()
}
`
	fset := token.NewFileSet()
	base := typeCheck(t, fset, "example.com/p", src, importer.ForCompiler(fset, "source", nil))

	// Run ctrlflow.Analyzer as reference.
	cfResults := make(map[*analysis.Analyzer]any)
	cfExported := make(map[*types.Func]bool)
	for _, a := range []*analysis.Analyzer{inspect.Analyzer, ctrlflow.Analyzer} {
		pass := base
		pass.Analyzer = a
		pass.ResultOf = cfResults
		pass.ExportObjectFact = func(obj types.Object, _ analysis.Fact) {
			if fn, ok := obj.(*types.Func); ok {
				cfExported[fn] = true
			}
		}
		res, err := a.Run(&pass)
		if err != nil {
			t.Fatal(err)
		}
		cfResults[a] = res
	}
	cfgs := cfResults[ctrlflow.Analyzer].(*ctrlflow.CFGs)

	// Run NoReturnAnalyzer.
	nrExported := make(map[*types.Func]bool)
	nrPass := base
	nrPass.Analyzer = NoReturnAnalyzer
	nrPass.ExportObjectFact = func(obj types.Object, f analysis.Fact) {
		if _, ok := f.(*NoReturn); !ok {
			t.Errorf("unexpected fact type %T", f)
		}
		if fn, ok := obj.(*types.Func); ok {
			nrExported[fn] = true
		}
	}
	nrResAny, err := NoReturnAnalyzer.Run(&nrPass)
	if err != nil {
		t.Fatal(err)
	}
	nrRes := nrResAny.(*noReturnResult)

	for _, decl := range base.Files[0].Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		fn := base.TypesInfo.Defs[fd.Name].(*types.Func)
		want := cfgs.NoReturn(fn)
		got := nrRes.local[fn]
		if got != want {
			t.Errorf("%s: NoReturn = %v, want %v", fn.Name(), got, want)
		}
		if nrExported[fn] != cfExported[fn] {
			t.Errorf("%s: exported = %v, want %v", fn.Name(), nrExported[fn], cfExported[fn])
		}
	}
}

func TestNoReturnCrossPackageAndIntrinsics(t *testing.T) {
	fset := token.NewFileSet()
	depPass := typeCheck(t, fset, "example.com/dep", `package dep
func Fail() { panic("fail") }
type Box[T any] struct{}
func (Box[T]) Abort() { panic("abort") }
`, importer.Default())

	// Run NoReturnAnalyzer on dep and record exported facts.
	depFacts := make(map[types.Object]bool)
	depPass.Analyzer = NoReturnAnalyzer
	depPass.ExportObjectFact = func(obj types.Object, f analysis.Fact) {
		if _, ok := f.(*NoReturn); ok {
			depFacts[obj] = true
		}
	}
	if _, err := NoReturnAnalyzer.Run(&depPass); err != nil {
		t.Fatal(err)
	}

	// Now type-check a consumer package that imports dep, including a closure
	// and a generic method call.
	useImporter := funcImporter(func(path string) (*types.Package, error) {
		if path == "example.com/dep" {
			return depPass.Pkg, nil
		}
		return importer.Default().Import(path)
	})
	useBase := typeCheck(t, fset, "example.com/use", `package use
import "example.com/dep"
var fn = func(b bool) int {
	if b {
		dep.Fail()
	}
	return 1
}
func CallGeneric(b dep.Box[int]) int {
	b.Abort()
	return 2
}
`, useImporter)

	// Enforce go/analysis per-analyzer fact scoping: only NoReturnAnalyzer can
	// import *NoReturn facts; Analyzer (gotchassa) cannot!
	nrPass := useBase
	nrPass.Analyzer = NoReturnAnalyzer
	nrPass.ImportObjectFact = func(obj types.Object, f analysis.Fact) bool {
		return depFacts[obj]
	}
	nrRes, err := NoReturnAnalyzer.Run(&nrPass)
	if err != nil {
		t.Fatal(err)
	}
	ssaPass := useBase
	ssaPass.Analyzer = Analyzer
	ssaPass.ResultOf = map[*analysis.Analyzer]any{NoReturnAnalyzer: nrRes}
	ssaPass.ImportObjectFact = func(types.Object, analysis.Fact) bool {
		t.Error("gotchassa must not call ImportObjectFact directly")
		return false
	}
	progAny, err := Analyzer.Run(&ssaPass)
	if err != nil {
		t.Fatal(err)
	}
	prog := progAny.(*Program)

	// In CallGeneric, b.Abort() never returns, so the return 2 must be dead
	// (no *ssa.Return in any reachable block).
	cgFn := srcFunc(t, prog.SSA, "CallGeneric")
	for _, blk := range cgFn.Blocks {
		for _, instr := range blk.Instrs {
			if _, ok := instr.(*ssa.Return); ok {
				t.Errorf("CallGeneric has reachable Return after dep.Box[int].Abort()")
			}
		}
	}

	// Verify knownIntrinsicNoReturn for a function and a method.
	rtPkg := types.NewPackage("runtime", "runtime")
	goexit := types.NewFunc(token.NoPos, rtPkg, "Goexit", types.NewSignatureType(nil, nil, nil, nil, nil, false))
	if nr, known := knownIntrinsicNoReturn(goexit); !known || !nr {
		t.Errorf("runtime.Goexit: got (%v, %v), want (true, true)", nr, known)
	}
	zapPkg := types.NewPackage("go.uber.org/zap", "zap")
	loggerName := types.NewTypeName(token.NoPos, zapPkg, "Logger", nil)
	loggerNamed := types.NewNamed(loggerName, types.NewStruct(nil, nil), nil)
	recv := types.NewVar(token.NoPos, zapPkg, "l", types.NewPointer(loggerNamed))
	fatal := types.NewFunc(token.NoPos, zapPkg, "Fatal", types.NewSignatureType(recv, nil, nil, nil, nil, false))
	if nr, known := knownIntrinsicNoReturn(fatal); !known || !nr {
		t.Errorf("(*zap.Logger).Fatal: got (%v, %v), want (true, true)", nr, known)
	}
}

type funcImporter func(path string) (*types.Package, error)

func (f funcImporter) Import(path string) (*types.Package, error) { return f(path) }
