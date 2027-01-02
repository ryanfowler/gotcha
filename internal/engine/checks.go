package engine

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/cfg"
	"golang.org/x/tools/go/types/typeutil"
)

// This file finds the functions that return only for a good argument:
//
//	func NoError(t testing.TB, err error) {
//		if err != nil {
//			t.Fatal(err)
//		}
//	}
//
// The SSA form then has a condition after each call, as if the caller had the check; see checkedCall.

// known is what the code shows about a value, or about a call of a function.
type known int8

const (
	notKnown known = iota
	isNil
	notNil
	typedNil // an interface that is not nil, but possibly contains a nil pointer
	isTrue
	isFalse
	noReturn // the call does not return
)

// not returns the negation of a bool.
func (k known) not() known {
	switch k {
	case isTrue:
		return isFalse
	case isFalse:
		return isTrue
	}
	return notKnown
}

func knownBool(b bool) known {
	if b {
		return isTrue
	}
	return isFalse
}

// Checks is the fact that the arguments of a function can decide if it returns, or which bool it returns.
type Checks struct{ List []Check }

// Check tells the result of each call for which the parameter has the value.
type Check struct {
	Param  int // without the receiver, or -1 if the result is the same for all arguments
	Value  known
	Result known
}

// AFact marks Checks as a go/analysis fact.
func (*Checks) AFact() {}

// checker finds the checks of the functions that the package declares and uses.
type checker struct {
	pass  *analysis.Pass
	nr    *noReturnResult
	decls map[*types.Func]*ast.FuncDecl
	found map[any][]Check // for a *types.Func or a *ast.FuncLit; has no checks for a function until its examination ends
	fixed map[*types.Var]ast.Expr
}

// fixedValues returns the values of the variables that no code changes after their declaration, if the type is a function or reflect.Value. They
// show the function that a call runs:
//
//	must := func(err error) { require.NoError(t, err) }
//	must(run())
func fixedValues(pass *analysis.Pass) map[*types.Var]ast.Expr {
	values := make(map[*types.Var]ast.Expr)
	changed := make(map[types.Object]bool)
	declare := func(name *ast.Ident, value ast.Expr) {
		v, ok := pass.TypesInfo.Defs[name].(*types.Var)
		if !ok || v.Parent() == pass.Pkg.Scope() && v.Exported() {
			return
		}
		if _, isFunc := v.Type().Underlying().(*types.Signature); isFunc || TypeIs(v.Type(), "reflect.Value") {
			values[v] = value
		}
	}
	change := func(expr ast.Expr) {
		if id, ok := ast.Unparen(expr).(*ast.Ident); ok {
			changed[pass.TypesInfo.Uses[id]] = true
		}
	}
	for _, file := range pass.Files {
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				for i, left := range x.Lhs {
					change(left)
					if name, ok := left.(*ast.Ident); ok && x.Tok == token.DEFINE && len(x.Lhs) == len(x.Rhs) {
						declare(name, x.Rhs[i])
					}
				}
			case *ast.ValueSpec:
				if len(x.Names) == len(x.Values) {
					for i, name := range x.Names {
						declare(name, x.Values[i])
					}
				}
			case *ast.RangeStmt:
				change(x.Key)
				change(x.Value)
			case *ast.UnaryExpr:
				if x.Op == token.AND {
					change(x.X)
				}
			}
			return true
		})
	}
	maps.DeleteFunc(values, func(v *types.Var, _ ast.Expr) bool { return changed[v] })
	return values
}

// value returns the value of expr, if this is a variable that no code changes, or expr.
func (c *checker) value(expr ast.Expr) ast.Expr {
	expr = ast.Unparen(expr)
	if id, ok := expr.(*ast.Ident); ok {
		if v, ok := c.pass.TypesInfo.Uses[id].(*types.Var); ok && c.fixed[v] != nil {
			return ast.Unparen(c.fixed[v])
		}
	}
	return expr
}

// of returns the checks of fn.
func (c *checker) of(fn *types.Func) []Check {
	fn = fn.Origin()
	if checks, ok := c.found[fn]; ok {
		return checks
	}
	c.found[fn] = nil
	if fn.Pkg() == nil || IsStdlibPkg(fn.Pkg().Path()) || !canCheck(fn.Signature()) {
		return nil
	}
	if fn.Pkg() != c.pass.Pkg {
		var fact Checks
		if c.pass.ImportObjectFact(fn, &fact) {
			c.found[fn] = fact.List
		}
	} else if decl := c.decls[fn]; decl != nil && decl.Body != nil {
		c.found[fn] = c.examine(fn.Signature(), decl.Body)
	}
	return c.found[fn]
}

// canCheck reports whether a function with the signature can have checks that matter.
func canCheck(sig *types.Signature) bool {
	switch sig.Results().Len() {
	case 0:
	case 1:
		return isBool(sig.Results().At(0).Type())
	default:
		return false
	}
	for i := range fixedParams(sig) {
		if len(valuesOf(sig.Params().At(i).Type())) > 0 {
			return true
		}
	}
	return false
}

// fixedParams returns the number of parameters that have one argument each.
func fixedParams(sig *types.Signature) int {
	if sig.Variadic() {
		return sig.Params().Len() - 1
	}
	return sig.Params().Len()
}

func isBool(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsBoolean != 0
}

func isTypeParam(t types.Type) bool {
	_, ok := types.Unalias(t).(*types.TypeParam)
	return ok
}

// valuesOf returns the values of a parameter that a function can check.
func valuesOf(t types.Type) []known {
	if isTypeParam(t) {
		return nil
	}
	switch t.Underlying().(type) {
	case *types.Basic:
		if isBool(t) {
			return []known{isTrue, isFalse}
		}
	case *types.Interface:
		return []known{isNil, notNil, typedNil}
	case *types.Pointer, *types.Map, *types.Slice, *types.Chan, *types.Signature:
		return []known{isNil, notNil}
	}
	return nil
}

// examine returns the checks of a function.
func (c *checker) examine(sig *types.Signature, body *ast.BlockStmt) []Check {
	r := run{c: c, tags: make(map[ast.Expr]ast.Expr)}
	returnsBool := sig.Results().Len() == 1
	changed := make(map[types.Object]bool)
	simple, stops := true, returnsBool
	ast.Inspect(body, func(n ast.Node) bool {
		change := func(exprs ...ast.Expr) {
			for _, expr := range exprs {
				if id, ok := ast.Unparen(expr).(*ast.Ident); ok {
					changed[c.pass.TypesInfo.Uses[id]] = true
				}
			}
		}
		switch x := n.(type) {
		case *ast.DeferStmt: // it can call recover
			simple = false
		case *ast.AssignStmt:
			change(x.Lhs...)
		case *ast.RangeStmt:
			change(x.Key, x.Value)
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				change(x.X)
			}
		case *ast.SwitchStmt:
			if x.Tag != nil {
				for _, clause := range x.Body.List {
					for _, value := range clause.(*ast.CaseClause).List {
						r.tags[value] = x.Tag
					}
				}
			}
		case *ast.ExprStmt:
			if call, ok := ast.Unparen(x.X).(*ast.CallExpr); ok && !stops {
				stops = c.neverReturns(call) || slices.ContainsFunc(c.ofCall(call), func(check Check) bool { return check.Result == noReturn })
			}
		}
		return simple
	})
	if !simple || !stops {
		return nil
	}
	graph := cfg.New(body, func(call *ast.CallExpr) bool { return !c.neverReturns(call) })
	if returnsBool {
		if result := r.result(graph); result != notKnown {
			return []Check{{Param: -1, Result: result}}
		}
	}
	var checks []Check
	for i := range fixedParams(sig) {
		r.param = sig.Params().At(i)
		if changed[r.param] {
			continue
		}
		for _, r.value = range valuesOf(r.param.Type()) {
			if result := r.result(graph); result != notKnown {
				checks = append(checks, Check{Param: i, Value: r.value, Result: result})
			}
		}
	}
	return checks
}

// neverReturns reports whether no run of call returns, without a look at its arguments.
func (c *checker) neverReturns(call *ast.CallExpr) bool {
	if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && c.pass.TypesInfo.Uses[id] == panicBuiltin {
		return true
	}
	return c.nr.ending[call.Lparen] || c.nr.neverReturns(c.pass.Pkg, typeutil.StaticCallee(c.pass.TypesInfo, call))
}

// ofCall returns the checks of the function that call runs.
func (c *checker) ofCall(call *ast.CallExpr) []Check {
	sig, ok := c.pass.TypesInfo.TypeOf(call.Fun).Underlying().(*types.Signature)
	if !ok || len(call.Args) < fixedParams(sig) { // not ok is a conversion
		return nil
	}
	if len(call.Args) == 1 {
		if _, ok := c.pass.TypesInfo.TypeOf(call.Args[0]).(*types.Tuple); ok { // the results of one call are the arguments
			return nil
		}
	}
	value := c.value(call.Fun)
	if lit, ok := value.(*ast.FuncLit); ok {
		if _, ok := c.found[lit]; !ok {
			c.found[lit] = nil
			c.found[lit] = c.examine(sig, lit.Body)
		}
		return c.found[lit]
	}
	if sel, ok := value.(*ast.SelectorExpr); ok {
		if selection := c.pass.TypesInfo.Selections[sel]; selection != nil && selection.Kind() == types.MethodExpr {
			return nil
		}
	}
	if fn := typeutil.StaticCallee(c.pass.TypesInfo, &ast.CallExpr{Fun: value}); fn != nil {
		return c.of(fn)
	}
	return nil
}

// paramType returns the type of parameter i of the function that call runs.
func (c *checker) paramType(call *ast.CallExpr, i int) types.Type {
	return c.pass.TypesInfo.TypeOf(call.Fun).Underlying().(*types.Signature).Params().At(i).Type()
}

// run has what is known in the runs of a function that an examination follows.
type run struct {
	c     *checker
	param *types.Var // a parameter that the function does not change, or nil
	value known      // of param
	tags  map[ast.Expr]ast.Expr
}

// result returns what each run of the function does. It is notKnown if two runs can be different.
func (r *run) result(graph *cfg.CFG) known {
	result := noReturn
	seen := make([]bool, len(graph.Blocks))
	work := []*cfg.Block{graph.Blocks[0]}
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[b.Index] {
			continue
		}
		seen[b.Index] = true
		if slices.ContainsFunc(b.Nodes, func(n ast.Node) bool {
			stmt, ok := n.(*ast.ExprStmt)
			if !ok {
				return false
			}
			call, ok := ast.Unparen(stmt.X).(*ast.CallExpr)
			return ok && r.callResult(call) == noReturn
		}) {
			continue
		}
		if ret := b.Return(); ret != nil {
			now := notKnown
			if len(ret.Results) == 1 {
				now = r.eval(ret.Results[0])
			}
			if now != isTrue && now != isFalse || result != noReturn && result != now {
				return notKnown
			}
			result = now
			continue
		}
		work = append(work, r.next(b)...)
	}
	return result
}

// next returns the blocks that can run after b.
func (r *run) next(b *cfg.Block) []*cfg.Block {
	if len(b.Succs) != 2 || len(b.Nodes) == 0 {
		return b.Succs
	}
	cond, ok := b.Nodes[len(b.Nodes)-1].(ast.Expr)
	if !ok {
		return b.Succs
	}
	holds := notKnown
	if tag, ok := r.tags[cond]; ok {
		holds = r.equal(tag, cond)
	} else if b.Succs[0].Kind != cfg.KindRangeBody {
		holds = r.eval(cond)
	}
	switch holds {
	case isTrue:
		return b.Succs[:1]
	case isFalse:
		return b.Succs[1:]
	}
	return b.Succs
}

// eval returns what is known about expr.
func (r *run) eval(expr ast.Expr) known {
	expr = ast.Unparen(expr)
	info := r.c.pass.TypesInfo
	if value := info.Types[expr].Value; value != nil {
		if value.Kind() == constant.Bool {
			return knownBool(constant.BoolVal(value))
		}
		return notKnown
	}
	switch x := expr.(type) {
	case *ast.Ident:
		switch obj := info.Uses[x].(type) {
		case *types.Nil:
			return isNil
		case *types.Var:
			if obj == r.param {
				return r.value
			}
		}
	case *ast.FuncLit, *ast.CompositeLit:
		if len(valuesOf(info.TypeOf(x))) > 0 {
			return notNil
		}
	case *ast.UnaryExpr:
		switch x.Op {
		case token.NOT:
			return r.eval(x.X).not()
		case token.AND:
			return notNil
		}
	case *ast.BinaryExpr:
		switch x.Op {
		case token.EQL:
			return r.equal(x.X, x.Y)
		case token.NEQ:
			return r.equal(x.X, x.Y).not()
		case token.LAND, token.LOR:
			decides := knownBool(x.Op == token.LOR)
			left, right := r.eval(x.X), r.eval(x.Y)
			if left == decides || right == decides {
				return decides
			}
			if left == right {
				return left
			}
		}
	case *ast.CallExpr:
		if fn := typeutil.StaticCallee(info, x); fn != nil && FuncIs(fn, "errors.New", "fmt.Errorf") {
			return notNil
		} else if fn != nil && FuncIs(fn, "(reflect.Value).IsNil") {
			return r.reflectsNil(ast.Unparen(x.Fun))
		}
		if result := r.callResult(x); result != noReturn {
			return result
		}
	}
	return notKnown
}

// reflectsNil returns the value of reflect.ValueOf(x).IsNil() for the method IsNil. It is false for an interface that is not nil. This ignores an
// error that contains a nil pointer: a function such as require.Nil then returns, but usually no code wants this.
func (r *run) reflectsNil(method ast.Expr) known {
	sel, ok := method.(*ast.SelectorExpr)
	if !ok {
		return notKnown
	}
	made, ok := r.c.value(sel.X).(*ast.CallExpr)
	if !ok {
		return notKnown
	}
	if fn := typeutil.StaticCallee(r.c.pass.TypesInfo, made); fn == nil || !FuncIs(fn, "reflect.ValueOf") || r.eval(made.Args[0]) != notNil {
		return notKnown
	}
	return isFalse
}

// equal returns the value of x == y.
func (r *run) equal(x, y ast.Expr) known {
	a, b := r.eval(x), r.eval(y)
	switch {
	case a == notKnown || b == notKnown || a == notNil && b != isNil || b == notNil && a != isNil:
		return notKnown // an interface that is not nil can have each value, also a bool
	case (a == isNil || b == isNil) && !types.Identical(r.c.pass.TypesInfo.TypeOf(x), r.c.pass.TypesInfo.TypeOf(y)) && !r.isNilWord(x) && !r.isNilWord(y):
		return notKnown // one of them becomes an interface, which is then not nil
	}
	return knownBool(a == b)
}

func (r *run) isNilWord(expr ast.Expr) bool {
	id, ok := ast.Unparen(expr).(*ast.Ident)
	return ok && r.c.pass.TypesInfo.Uses[id] == types.Universe.Lookup("nil")
}

// callResult returns what call does: it does not return, or it returns a known bool.
func (r *run) callResult(call *ast.CallExpr) known {
	if r.c.neverReturns(call) {
		return noReturn
	}
	for _, check := range r.c.ofCall(call) {
		if check.Param < 0 || r.argument(call, check.Param) == check.Value {
			return check.Result
		}
	}
	return notKnown
}

// argument returns what is known about the value of parameter i in the called function.
func (r *run) argument(call *ast.CallExpr, i int) known {
	arg := call.Args[i]
	argType := r.c.pass.TypesInfo.TypeOf(arg)
	if types.IsInterface(r.c.paramType(call, i)) && !types.IsInterface(argType) && !r.isNilWord(arg) {
		if slices.Contains(valuesOf(argType), isNil) && r.eval(arg) != notNil {
			return typedNil
		}
		return notNil
	}
	return r.eval(arg)
}

// findChecks adds the calls that return only for a good argument. A call with an argument that is always wrong ends the run.
func (r *noReturnResult) findChecks(pass *analysis.Pass, funcs []*types.Func, decls map[*types.Func]*ast.FuncDecl) {
	if IsStdlibPkg(pass.Pkg.Path()) {
		return
	}
	c := &checker{pass: pass, nr: r, decls: decls, found: make(map[any][]Check), fixed: fixedValues(pass)}
	for _, fn := range funcs { // the order is important if functions call each other
		if checks := c.of(fn); len(checks) > 0 && fn.Exported() {
			pass.ExportObjectFact(fn, &Checks{checks})
		}
	}
	always := make(map[token.Pos]bool)
	r.checked = make(map[token.Pos][]Check)
	for _, file := range pass.Files {
		ast.Inspect(file, func(n ast.Node) bool {
			stmt, ok := n.(*ast.ExprStmt)
			if !ok {
				return true
			}
			call, ok := ast.Unparen(stmt.X).(*ast.CallExpr)
			if !ok || c.neverReturns(call) {
				return true
			}
			known := run{c: c}
			if known.callResult(call) == noReturn {
				always[call.Lparen] = true
				return true
			}
			for _, check := range c.ofCall(call) {
				if check.Result == noReturn && check.Value != typedNil && known.argument(call, check.Param) == notKnown && !isTypeParam(pass.TypesInfo.TypeOf(call.Args[check.Param])) && c.canMove(call, check.Param) {
					r.checked[call.Lparen] = append(r.checked[call.Lparen], check)
				}
			}
			return true
		})
	}
	for pos := range always {
		if r.ending == nil {
			r.ending = make(map[token.Pos]bool)
		}
		r.ending[pos] = true
	}
}

// canMove reports whether the code can get the value of argument i before the other parts of call, with the same result.
func (c *checker) canMove(call *ast.CallExpr, i int) bool {
	arg, before := call.Args[i], append([]ast.Expr{call.Fun}, call.Args[:i]...)
	if !slices.ContainsFunc(before, hasEffect) {
		return true
	}
	return !hasEffect(arg) && c.isLocal(arg) && !slices.ContainsFunc(before, givesVariable)
}

// isLocal reports whether the value of expr depends only on constants and on local variables.
func (c *checker) isLocal(expr ast.Expr) bool {
	return !contains(expr, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr, *ast.StarExpr, *ast.IndexExpr, *ast.SliceExpr:
			return true
		case *ast.Ident:
			v, ok := c.pass.TypesInfo.Uses[x].(*types.Var)
			return ok && v.Parent() == c.pass.Pkg.Scope()
		}
		return false
	})
}

// givesVariable reports whether the code in expr possibly lets other code change a local variable.
func givesVariable(expr ast.Expr) bool {
	return contains(expr, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return true
		case *ast.UnaryExpr:
			return x.Op == token.AND
		}
		return false
	})
}

// hasEffect reports whether expr has a call or receives from a channel.
func hasEffect(expr ast.Expr) bool {
	return contains(expr, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			return true
		case *ast.UnaryExpr:
			return x.Op == token.ARROW
		}
		return false
	})
}

// contains reports whether match is true for a node of expr.
func contains(expr ast.Expr, match func(ast.Node) bool) (found bool) {
	ast.Inspect(expr, func(n ast.Node) bool {
		found = found || n != nil && match(n)
		return !found
	})
	return found
}
