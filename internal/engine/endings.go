package engine

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

// This file finds the calls that end the run, but for which the syntax does not show the function:
//
//	s.log.Fatal("no data") // s.log is an interface
//
//	die := log.Fatal
//	die("no data")
//
// The SSA form then has no code after such a call, as it has none after log.Fatal. Thus each rule gets the same answer, and no rule has to
// ask for it.
//
// For a method of an interface, the name is usually sufficient. But the package can show that it calls a logger that does nothing. Only then,
// and for function values, gotcha needs a first SSA form to find the functions that the call can run.

// endingNames has the names of the functions of log, klog, logrus, zap, and testing that end the program or the goroutine, or panic.
var endingNames = strings.Fields("Fatal Fatalf Fatalln Fatalw FatalContext FatalDepth Panic Panicf Panicln Panicw Exit Exitf Exitln ExitFunc FailNow")

// endsByName reports whether obj is a method of an interface, or a function in a field, with one of the names endingNames. The code does
// not always show what it does, so its name decides. Such a function has no result.
func endsByName(obj types.Object) bool {
	if obj == nil || !slices.Contains(endingNames, obj.Name()) {
		return false
	}
	sig, ok := obj.Type().Underlying().(*types.Signature)
	if !ok || sig.Results().Len() > 0 || strings.HasPrefix(obj.Name(), "Exit") && !exitsProcess(sig) {
		return false
	}
	if variable, ok := obj.(*types.Var); ok {
		return variable.IsField()
	}
	return sig.Recv() != nil && types.IsInterface(sig.Recv().Type())
}

// exitsProcess reports whether a function named Exit has the parameters of os.Exit, or those of a logger. The method Exit of a state or of
// a window, which returns, has others.
func exitsProcess(sig *types.Signature) bool {
	if sig.Variadic() {
		return true
	}
	if sig.Params().Len() != 1 {
		return false
	}
	code, ok := sig.Params().At(0).Type().Underlying().(*types.Basic)
	return ok && code.Info()&types.IsInteger != 0
}

// endsTest reports whether the method m of testing.TB ends the test.
func endsTest(m *types.Func) bool {
	return m.Pkg() != nil && m.Pkg().Path() == "testing" && FuncIs(m,
		"(testing.TB).FailNow", "(testing.TB).Fatal", "(testing.TB).Fatalf",
		"(testing.TB).Skip", "(testing.TB).SkipNow", "(testing.TB).Skipf")
}

// decision tells if the names of the methods show each call of a package that ends the run.
type decision int

const (
	nothing decision = iota // there is no such call
	decided
	open // the package can have functions that decide
)

// namesDecide examines the functions that the package uses. decls has the functions that the package declares. The values in the standard
// library do not matter: no rule examines it.
func (r *noReturnResult) namesDecide(pass *analysis.Pass, decls []*types.Func) decision {
	returning := make(map[string]bool) // the names of the methods of the package that return
	for _, fn := range decls {
		if fn.Signature().Recv() != nil && !r.local[fn] && slices.Contains(endingNames, fn.Name()) {
			returning[fn.Name()] = true
		}
	}
	standard := IsStdlibPkg(pass.Pkg.Path())
	result := nothing
	var ends map[*ast.Ident]bool // the uses of functions that end the run
	for id, obj := range pass.TypesInfo.Uses {
		fn, isFunc := obj.(*types.Func)
		switch {
		case !isFunc:
			if !standard && endsByName(obj) {
				return open
			}
			continue
		case endsTest(fn) || endsByName(fn):
			if result = decided; !standard && !endsTest(fn) && returning[fn.Name()] {
				return open
			}
		case standard || !r.neverReturns(pass.Pkg, fn):
			continue
		}
		if ends == nil {
			ends = make(map[*ast.Ident]bool)
		}
		ends[id] = true
	}
	if len(ends) == 0 || standard {
		return result
	}
	eachCall(pass.Files, func(call *ast.CallExpr) { delete(ends, calleeIdent(call)) })
	if len(ends) > 0 { // function values
		return open
	}
	return result
}

func eachCall(files []*ast.File, visit func(call *ast.CallExpr)) {
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				visit(call)
			}
			return true
		})
	}
}

// calleeIdent returns the name of the function or the method that the code calls, or nil.
func calleeIdent(call *ast.CallExpr) *ast.Ident {
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		return fun
	case *ast.SelectorExpr:
		return fun.Sel
	}
	return nil
}

// findNamed adds the calls whose name shows that they end the run.
func (r *noReturnResult) findNamed(pass *analysis.Pass) {
	r.ending = make(map[token.Pos]bool)
	eachCall(pass.Files, func(call *ast.CallExpr) {
		if fn, ok := pass.TypesInfo.Uses[calleeIdent(call)].(*types.Func); ok && (endsTest(fn) || endsByName(fn)) {
			r.ending[call.Lparen] = true
		}
	})
	r.source = endAfter(pass, r.ending)
}

// findEndings adds the calls and the functions of the package that end the run, and that the names do not show.
func (r *noReturnResult) findEndings(pass *analysis.Pass) {
	p := build(pass, r)
	e := endings{p: p, fns: make(map[*ssa.Function]bool)}
	Repeat(p.Funcs, func(fn *ssa.Function) bool {
		if e.fns[fn] || fn.Recover != nil || e.returns(fn) {
			return false
		}
		e.fns[fn] = true
		return true
	})
	ending := make(map[token.Pos]bool)
	for _, fn := range p.Funcs {
		AnyInstr(fn, func(instr ssa.Instruction) bool {
			if call, ok := instr.(*ssa.Call); ok && !endsBlock(call) && e.ends(call) {
				ending[call.Pos()] = true
			}
			return false
		})
	}
	if len(ending) == 0 {
		r.built = p
		return
	}
	r.ending = ending
	for fn := range e.fns {
		if obj, ok := fn.Object().(*types.Func); ok && obj.Pkg() == pass.Pkg {
			if r.local == nil {
				r.local = make(map[*types.Func]bool)
			}
			r.local[obj.Origin()] = true
		}
	}
	r.source = endAfter(pass, ending)
}

// endsBlock reports whether the SSA form has no code after call.
func endsBlock(call *ssa.Call) bool {
	end, ok := lastInstr(call.Block()).(*ssa.Panic)
	return ok && end.Pos() == call.Pos()
}

// endings has the functions of a package that end the run.
type endings struct {
	p   *Program
	fns map[*ssa.Function]bool
}

// ends reports whether the call ends the run. If the package shows each function that it can run, they decide. A logger that does nothing
// returns.
func (e *endings) ends(call *ssa.Call) bool {
	if e.p.NeverReturns(call) {
		return true
	}
	funcs, known := e.p.KnownFuncs(call)
	if known {
		return !slices.ContainsFunc(funcs, func(fn *ssa.Function) bool { return !e.fns[Declared(fn)] && !e.p.EndsRun(fn) })
	}
	if call.Call.IsInvoke() {
		return endsByName(call.Call.Method)
	}
	if load, ok := call.Call.Value.(*ssa.UnOp); ok && load.Op == token.MUL {
		if addr, ok := load.X.(*ssa.FieldAddr); ok {
			field, ok := FieldVar(addr)
			return ok && endsByName(field)
		}
	}
	return false
}

// returns reports whether a way through fn gets to a return statement without a call that ends the run.
func (e *endings) returns(fn *ssa.Function) bool {
	if len(fn.Blocks) == 0 {
		return true
	}
	seen := make([]bool, len(fn.Blocks))
	work := []*ssa.BasicBlock{fn.Blocks[0]}
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[b.Index] {
			continue
		}
		seen[b.Index] = true
		if slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			return ok && e.ends(call)
		}) {
			continue
		}
		if _, ok := lastInstr(b).(*ssa.Return); ok {
			return true
		}
		work = append(work, b.Succs...)
	}
	return false
}

// KnownFuncs returns the functions that call can run. known is false if it possibly runs others. A package variable has the functions that
// its package gives it: other code usually changes it only for a test.
func (p *Program) KnownFuncs(call *ssa.Call) (funcs []*ssa.Function, known bool) {
	if callee := call.Call.StaticCallee(); callee != nil {
		return []*ssa.Function{callee}, true
	}
	if funcs, all := p.VariableFuncs(&call.Call); len(funcs) > 0 {
		return funcs, all
	}
	if !p.KnowsCallees(call) { // this costs less than Callees
		return nil, false
	}
	funcs = p.Callees(call)
	return funcs, len(funcs) > 0
}

// EndsRun reports whether no run of fn returns. fn can also be a method value or a method expression.
func (p *Program) EndsRun(fn *ssa.Function) bool {
	obj, ok := fn.Object().(*types.Func)
	return ok && p.noReturn != nil && (p.noReturn.neverReturns(p.SSA.Pkg.Pkg, obj) || endsTest(obj) || endsByName(obj))
}

// source is the syntax from which the SSA form of a package comes.
type source struct {
	files []*ast.File
	info  *types.Info
	// originals has the function of the real syntax for each changed one.
	originals map[ast.Node]ast.Node
}

// endAfter returns the syntax of the package with a panic after each statement that is a call with one of the positions. The SSA builder adds
// the same panic after a call of a function for which NeverReturns is true. The syntax of the pass stays as it is, because other
// analyzers read it at the same time.
func endAfter(pass *analysis.Pass, calls map[token.Pos]bool) *source {
	e := &editor{info: cloneInfo(pass.TypesInfo), changed: make(map[ast.Node]ast.Node)}
	e.after = func(stmt *ast.ExprStmt) []ast.Stmt {
		if call, ok := ast.Unparen(stmt.X).(*ast.CallExpr); ok && calls[call.Lparen] {
			return []ast.Stmt{e.panicAt(call)}
		}
		return nil
	}
	for pos := range calls {
		e.targets = append(e.targets, pos)
	}
	return e.source(pass.Files)
}

// panicAt returns the statement that the SSA builder adds after the call of a function that does not return.
func (e *editor) panicAt(call *ast.CallExpr) ast.Stmt {
	text := &ast.BasicLit{ValuePos: call.Lparen, Kind: token.STRING, Value: `"noreturn"`}
	fun := &ast.Ident{NamePos: call.Pos(), Name: "panic"}
	stop := &ast.CallExpr{Fun: fun, Lparen: call.Lparen, Args: []ast.Expr{text}, Rparen: call.Rparen}
	e.info.Uses[fun] = panicBuiltin
	e.info.Types[text] = types.TypeAndValue{Type: types.Typ[types.String], Value: constant.MakeString("noreturn")}
	e.info.Types[stop] = types.TypeAndValue{Type: types.NewTuple()}
	return &ast.ExprStmt{X: stop}
}
