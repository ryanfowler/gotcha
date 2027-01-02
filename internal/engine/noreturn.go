package engine

import (
	"go/ast"
	"go/token"
	"go/types"
	"reflect"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/cfg"
	"golang.org/x/tools/go/types/typeutil"
)

// NoReturn is a fact indicating that a function never returns normally.
type NoReturn struct{}

// AFact marks NoReturn as a go/analysis fact.
func (*NoReturn) AFact() {}

// String returns the human-readable form of the fact.
func (*NoReturn) String() string { return "noReturn" }

// NoReturnAnalyzer identifies functions that never return normally and exports
// a *NoReturn fact for each one. Unlike golang.org/x/tools's ctrlflow
// pass, it walks top-level FuncDecls directly (avoiding inspect.Analyzer),
// skips FuncLits, discards CFGs immediately after checking NoReturn, and uses
// a zero-allocation fast path for straight-line functions.
var NoReturnAnalyzer = &analysis.Analyzer{
	Name:       "gotchanoreturn",
	Doc:        "identifies functions that never return normally",
	Requires:   []*analysis.Analyzer{Syntax},
	Run:        runNoReturn,
	ResultType: reflect.TypeFor[*noReturnResult](),
	FactTypes:  []analysis.Fact{new(NoReturn), new(Checks)},
}

type noReturnResult struct {
	local    map[*types.Func]bool
	imported map[*types.Func]bool
	// ending has the positions of the calls that end the run, if the SSA builder does not know it; see findEndings.
	ending map[token.Pos]bool
	// checked has the calls that return only for a good argument, by their position; see findChecks.
	checked map[token.Pos][]Check
	source  *source  // the syntax for the SSA form, or nil for that of the pass
	built   *Program // the SSA form, if findEndings needed it and found nothing
}

// neverReturns reports whether fn, which code of the package self uses, never
// returns normally.
func (r *noReturnResult) neverReturns(self *types.Package, fn *types.Func) bool {
	if fn == nil {
		return false
	}
	fn = fn.Origin()
	if fn.Pkg() == self {
		return r.local[fn]
	}
	return r.imported[fn]
}

type nrDeclInfo struct {
	decl    *ast.FuncDecl
	started bool
}

type noReturnBuilder struct {
	pass      *analysis.Pass
	funcDecls map[*types.Func]*nrDeclInfo
	noReturn  map[*types.Func]bool
	imported  map[*types.Func]bool
	// trusted tells that the name of a method of an interface decides if it ends the run; see endsByName.
	trusted bool
}

func runNoReturn(pass *analysis.Pass) (any, error) {
	funcDecls := make(map[*types.Func]*ast.FuncDecl)
	var decls []*types.Func

	for _, file := range pass.Files {
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			fn, ok := pass.TypesInfo.Defs[fd.Name].(*types.Func)
			if !ok {
				continue
			}
			funcDecls[fn] = fd
			decls = append(decls, fn)
		}
	}

	// Pre-populate imported no-return facts for every foreign function
	// referenced in this package (including inside function literals and
	// package-level initializers) so engine.Analyzer's SetNoReturn callback
	// is purely read-only and works under go/analysis's per-analyzer fact
	// scoping (analysistest/checker).
	imported := make(map[*types.Func]bool)
	for _, obj := range pass.TypesInfo.Uses {
		fn, ok := obj.(*types.Func)
		if !ok || fn.Pkg() == nil || fn.Pkg() == pass.Pkg {
			continue
		}
		fn = fn.Origin()
		if _, seen := imported[fn]; seen {
			continue
		}
		var nr NoReturn
		imported[fn] = pass.ImportObjectFact(fn, &nr)
	}

	find := func(trusted bool) *noReturnResult {
		b := &noReturnBuilder{
			pass:      pass,
			funcDecls: make(map[*types.Func]*nrDeclInfo, len(decls)),
			imported:  imported,
			trusted:   trusted,
		}
		for fn, decl := range funcDecls {
			b.funcDecls[fn] = &nrDeclInfo{decl: decl}
		}
		for _, fn := range decls {
			b.buildDecl(fn, b.funcDecls[fn])
		}
		return &noReturnResult{local: b.noReturn, imported: imported}
	}
	r := find(true)
	switch r.namesDecide(pass, decls) {
	case decided:
		r.findNamed(pass)
	case open:
		r = find(false)
		r.findEndings(pass)
	}
	r.findChecks(pass, decls, funcDecls)
	if len(r.ending) > 0 || len(r.checked) > 0 {
		r.built = nil
		r.source = r.addStops(pass)
	}
	for fn := range r.local {
		pass.ExportObjectFact(fn, new(NoReturn))
	}
	return r, nil
}

func (b *noReturnBuilder) buildDecl(fn *types.Func, di *nrDeclInfo) {
	if di.started {
		return
	}
	di.started = true

	noreturn, known := knownIntrinsicNoReturn(fn)
	if !known && di.decl.Body != nil {
		noreturn = b.bodyNoReturn(di.decl.Body)
	}
	if noreturn {
		if b.noReturn == nil {
			b.noReturn = make(map[*types.Func]bool)
		}
		b.noReturn[fn] = true
	}
}

// bodyNoReturn reports whether body lacks any reachable normal return.
// For straight-line prefixes it avoids building a CFG; on cyclic call graphs
// this may visit callees in a different order than ctrlflow, which is sound.
func (b *noReturnBuilder) bodyNoReturn(body *ast.BlockStmt) bool {
	// Fast path: scan the straight-line prefix of body.List. None of the
	// straight-line statements can jump to a label, so:
	//   - DeferStmt or ReturnStmt immediately proves a reachable return path.
	//   - An ExprStmt call that never returns immediately proves no return.
	//   - Falling off the end of body.List proves an implicit return.
	// Any control-flow statement falls back to cfg.New only if the remaining
	// statements contain a construct that can diverge.
	for i, s := range body.List {
		switch s := s.(type) {
		case *ast.BadStmt, *ast.SendStmt, *ast.IncDecStmt,
			*ast.GoStmt, *ast.EmptyStmt, *ast.AssignStmt, *ast.DeclStmt:
			continue
		case *ast.DeferStmt, *ast.ReturnStmt:
			return false
		case *ast.ExprStmt:
			if call, ok := s.X.(*ast.CallExpr); ok && !b.callMayReturn(call) {
				return true
			}
			continue
		default:
			// Only build a full go/cfg.CFG if the remaining statements contain
			// a construct that can prevent normal return in go/cfg (conditionless
			// for loop, empty select, goto, or a non-returning ExprStmt call).
			if !b.stmtsMayDiverge(body.List[i:]) {
				return false
			}
			return cfg.New(body, b.callMayReturn).NoReturn()
		}
	}
	return false
}

// stmtsMayDiverge reports whether list contains any statement that can prevent
// normal return in go/cfg: a conditionless ForStmt, an empty SelectStmt, a
// goto BranchStmt, or an ExprStmt calling panic or a noReturn function.
func (b *noReturnBuilder) stmtsMayDiverge(list []ast.Stmt) bool {
	for _, s := range list {
		if b.stmtMayDiverge(s) {
			return true
		}
	}
	return false
}

func (b *noReturnBuilder) stmtMayDiverge(s ast.Stmt) bool {
	if s == nil {
		return false
	}
	switch s := s.(type) {
	case *ast.ExprStmt:
		if call, ok := s.X.(*ast.CallExpr); ok && !b.callMayReturn(call) {
			return true
		}
	case *ast.BranchStmt:
		return s.Tok == token.GOTO
	case *ast.BlockStmt:
		return b.stmtsMayDiverge(s.List)
	case *ast.IfStmt:
		return b.stmtMayDiverge(s.Init) || b.stmtMayDiverge(s.Body) || b.stmtMayDiverge(s.Else)
	case *ast.SwitchStmt:
		return b.stmtMayDiverge(s.Init) || b.stmtMayDiverge(s.Body)
	case *ast.TypeSwitchStmt:
		return b.stmtMayDiverge(s.Init) || b.stmtMayDiverge(s.Assign) || b.stmtMayDiverge(s.Body)
	case *ast.CaseClause:
		return b.stmtsMayDiverge(s.Body)
	case *ast.CommClause:
		return b.stmtsMayDiverge(s.Body)
	case *ast.SelectStmt:
		if s.Body == nil || len(s.Body.List) == 0 {
			return true
		}
		return b.stmtMayDiverge(s.Body)
	case *ast.ForStmt:
		if s.Cond == nil {
			return true
		}
		return b.stmtMayDiverge(s.Init) || b.stmtMayDiverge(s.Body) || b.stmtMayDiverge(s.Post)
	case *ast.RangeStmt:
		return b.stmtMayDiverge(s.Body)
	case *ast.LabeledStmt:
		return b.stmtMayDiverge(s.Stmt)
	}
	return false
}

func (b *noReturnBuilder) callMayReturn(call *ast.CallExpr) bool {
	if id, ok := call.Fun.(*ast.Ident); ok && b.pass.TypesInfo.Uses[id] == panicBuiltin {
		return false
	}
	fn := typeutil.StaticCallee(b.pass.TypesInfo, call)
	if fn == nil {
		method, _ := typeutil.Callee(b.pass.TypesInfo, call).(*types.Func)
		return method == nil || !endsTest(method) && !(b.trusted && endsByName(method))
	}
	if di, ok := b.funcDecls[fn]; ok {
		b.buildDecl(fn, di)
		return !b.noReturn[fn]
	}
	return !b.imported[fn.Origin()]
}

var panicBuiltin = types.Universe.Lookup("panic").(*types.Builtin)

// knownIntrinsicNoReturn matches golang.org/x/tools/go/analysis/passes/ctrlflow's
// knownIntrinsic list.
func knownIntrinsicNoReturn(fn *types.Func) (noreturn, known bool) {
	switch {
	case FuncIs(fn,
		"syscall.Exit", "syscall.ExitProcess", "syscall.ExitThread",
		"runtime.Goexit", "runtime.fatalthrow", "runtime.fatalpanic", "runtime.exit",
		"(*go.uber.org/zap.Logger).Fatal", "(*go.uber.org/zap.Logger).Panic",
		"(*go.uber.org/zap.SugaredLogger).Fatal", "(*go.uber.org/zap.SugaredLogger).Fatalw", "(*go.uber.org/zap.SugaredLogger).Fatalf",
		"(*go.uber.org/zap.SugaredLogger).Panic", "(*go.uber.org/zap.SugaredLogger).Panicw", "(*go.uber.org/zap.SugaredLogger).Panicf",
		"(*github.com/sirupsen/logrus.Logger).Exit", "(*github.com/sirupsen/logrus.Logger).Panic",
		"(*github.com/sirupsen/logrus.Logger).Panicf", "(*github.com/sirupsen/logrus.Logger).Panicln",
		"(*github.com/sirupsen/logrus.Entry).Panic", "(*github.com/sirupsen/logrus.Entry).Panicf", "(*github.com/sirupsen/logrus.Entry).Panicln",
		"k8s.io/klog.Exit", "k8s.io/klog.ExitDepth", "k8s.io/klog.Exitf", "k8s.io/klog.Exitln",
		"k8s.io/klog.Fatal", "k8s.io/klog.FatalDepth", "k8s.io/klog.Fatalf", "k8s.io/klog.Fatalln",
		"k8s.io/klog/v2.Exit", "k8s.io/klog/v2.ExitDepth", "k8s.io/klog/v2.Exitf", "k8s.io/klog/v2.Exitln",
		"k8s.io/klog/v2.Fatal", "k8s.io/klog/v2.FatalDepth", "k8s.io/klog/v2.Fatalf", "k8s.io/klog/v2.Fatalln"):
		return true, true
	case FuncIs(fn, "internal/abi.EscapeNonString", "hash/maphash.Comparable"):
		return false, true
	}
	return false, false
}
