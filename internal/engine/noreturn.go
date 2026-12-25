package engine

import (
	"go/ast"
	"go/token"
	"go/types"
	"reflect"
	"slices"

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
	FactTypes:  []analysis.Fact{new(NoReturn)},
}

type noReturnResult struct {
	local    map[*types.Func]bool
	imported map[*types.Func]bool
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
}

func runNoReturn(pass *analysis.Pass) (any, error) {
	var funcDecls map[*types.Func]*nrDeclInfo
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
			if funcDecls == nil {
				funcDecls = make(map[*types.Func]*nrDeclInfo)
			}
			funcDecls[fn] = &nrDeclInfo{decl: fd}
			decls = append(decls, fn)
		}
	}

	b := &noReturnBuilder{
		pass:      pass,
		funcDecls: funcDecls,
	}
	for _, fn := range decls {
		b.buildDecl(fn, funcDecls[fn])
	}
	// Pre-populate imported no-return facts for every foreign function
	// referenced in this package (including inside function literals and
	// package-level initializers) so engine.Analyzer's SetNoReturn callback
	// is purely read-only and works under go/analysis's per-analyzer fact
	// scoping (analysistest/checker).
	for _, obj := range pass.TypesInfo.Uses {
		fn, ok := obj.(*types.Func)
		if !ok || fn.Pkg() == nil || fn.Pkg() == pass.Pkg {
			continue
		}
		if origin := fn.Origin(); origin != nil {
			fn = origin
		}
		if _, seen := b.imported[fn]; seen {
			continue
		}
		var nr NoReturn
		isNR := pass.ImportObjectFact(fn, &nr)
		if b.imported == nil {
			b.imported = make(map[*types.Func]bool)
		}
		b.imported[fn] = isNR
	}
	return &noReturnResult{local: b.noReturn, imported: b.imported}, nil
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
		b.pass.ExportObjectFact(fn, new(NoReturn))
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
		return true
	}
	if di, ok := b.funcDecls[fn]; ok {
		b.buildDecl(fn, di)
		return !b.noReturn[fn]
	}
	if origin := fn.Origin(); origin != nil {
		fn = origin
	}
	if v, ok := b.imported[fn]; ok {
		return !v
	}
	var nr NoReturn
	isNR := b.pass.ImportObjectFact(fn, &nr)
	if b.imported == nil {
		b.imported = make(map[*types.Func]bool)
	}
	b.imported[fn] = isNR
	return !isNR
}

var panicBuiltin = types.Universe.Lookup("panic").(*types.Builtin)

// knownIntrinsicNoReturn matches golang.org/x/tools/go/analysis/passes/ctrlflow's
// knownIntrinsic list.
func knownIntrinsicNoReturn(fn *types.Func) (noreturn, known bool) {
	if isFuncNamed(fn, "syscall", "Exit", "ExitProcess", "ExitThread") ||
		isFuncNamed(fn, "runtime", "Goexit", "fatalthrow", "fatalpanic", "exit") ||
		isMethodNamed(fn, "go.uber.org/zap", "Logger", "Fatal", "Panic") ||
		isMethodNamed(fn, "go.uber.org/zap", "SugaredLogger", "Fatal", "Fatalw", "Fatalf", "Panic", "Panicw", "Panicf") ||
		isMethodNamed(fn, "github.com/sirupsen/logrus", "Logger", "Exit", "Panic", "Panicf", "Panicln") ||
		isMethodNamed(fn, "github.com/sirupsen/logrus", "Entry", "Panic", "Panicf", "Panicln") ||
		isFuncNamed(fn, "k8s.io/klog", "Exit", "ExitDepth", "Exitf", "Exitln", "Fatal", "FatalDepth", "Fatalf", "Fatalln") ||
		isFuncNamed(fn, "k8s.io/klog/v2", "Exit", "ExitDepth", "Exitf", "Exitln", "Fatal", "FatalDepth", "Fatalf", "Fatalln") {
		return true, true
	}
	if isFuncNamed(fn, "internal/abi", "EscapeNonString") ||
		isFuncNamed(fn, "hash/maphash", "Comparable") {
		return false, true
	}
	return false, false
}

func isFuncNamed(fn *types.Func, pkgPath string, names ...string) bool {
	if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != pkgPath {
		return false
	}
	if fn.Signature().Recv() != nil {
		return false
	}
	return slices.Contains(names, fn.Name())
}

func isMethodNamed(fn *types.Func, pkgPath, recvName string, names ...string) bool {
	if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != pkgPath {
		return false
	}
	recv := fn.Signature().Recv()
	if recv == nil {
		return false
	}
	if !slices.Contains(names, fn.Name()) {
		return false
	}
	t := types.Unalias(recv.Type())
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	return ok && named.Obj().Name() == recvName
}
