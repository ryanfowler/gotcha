package outcome

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// This file finds which errors a function can give. A condition such as err == io.EOF can be true only if the function that gives err
// can give io.EOF: io.ReadAll reads up to this error, and never gives it. An error that the search does not find is not known.

const maxGivenErrors = 24 // of one function

// The errors of the operating system. Each of them has more than one name in Go.
const (
	errorNumber = "Errno" // some error of the operating system
	notExist    = "ErrNotExist"
	exists      = "ErrExist"
	permission  = "ErrPermission"
)

// systemErrors returns the errors that fn can give. fn belongs to a package that calls the operating system.
func systemErrors(fn *ssa.Function) []facts.GivenError {
	given := []facts.GivenError{{Name: errorNumber}}
	if !slices.ContainsFunc(slices.Collect(fn.Signature.Params().Variables()), func(p *types.Var) bool {
		basic, ok := p.Type().Underlying().(*types.Basic)
		return ok && basic.Kind() == types.String
	}) {
		return given // it gets no path
	}
	given = append(given,
		facts.GivenError{Name: notExist, In: facts.InSystemError}, facts.GivenError{Name: permission, In: facts.InSystemError})
	switch fn.Name() {
	case "Mkdir", "Mkdirat", "Link", "Linkat", "Symlink", "Symlinkat", "Mknod":
		given = append(given, facts.GivenError{Name: exists, In: facts.InSystemError})
	}
	return given
}

// errorName returns the name of the error that a package variable holds.
func errorName(variable *ssa.Global) string {
	return errorNameIn(variable.Pkg.Pkg.Path(), variable.Name())
}

// errorNameIn is errorName for the variable name of the package with the path.
func errorNameIn(path, name string) string {
	if path == "os" || path == "io/fs" || path == "internal/oserror" {
		return name
	}
	return path + "." + name
}

// updateGiven looks for errors that fn can give, and reports whether it found a new one.
func (f *failures) updateGiven(fn *ssa.Function) bool {
	old := f.given[fn]
	if len(old) >= maxGivenErrors {
		return false
	}
	g := &giver{f: f, fn: fn, found: slices.Clone(old), seen: make(map[visited]bool)}
	if callsSystem(f.r.pass.Pkg.Path()) && f.reachesSystem(fn) {
		for _, e := range systemErrors(fn) {
			g.add(e, facts.NotWrapped)
		}
	}
	for _, b := range fn.Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && b != fn.Recover && !engine.Excluded(b) {
			g.visit(ret.Results[len(ret.Results)-1], errorFilter{}.at(b, ret.Results[len(ret.Results)-1]), facts.NotWrapped)
		}
	}
	if len(g.found) == len(old) {
		return false
	}
	f.given[fn] = g.found
	return true
}

func (f *failures) givenBy(fn *ssa.Function) []facts.GivenError {
	if given, ok := f.given[fn]; ok {
		return given
	}
	if obj := objectOf(fn); obj != nil && obj.Pkg() != f.r.pass.Pkg {
		var fact facts.GivesErrors
		f.r.pass.ImportObjectFact(obj, &fact)
		return fact.Errors
	}
	return f.given[engine.Declared(fn)]
}

// giver collects the errors that a value can be.
type giver struct {
	f     *failures
	fn    *ssa.Function
	found []facts.GivenError
	seen  map[visited]bool
}

type visited struct {
	v  ssa.Value
	in facts.Wrapping
}

func (g *giver) add(e facts.GivenError, in facts.Wrapping) {
	e.In = max(e.In, in)
	if !slices.Contains(g.found, e) && len(g.found) < maxGivenErrors {
		g.found = append(g.found, e)
	}
}

// errorFilter has the errors that a value cannot be, because of the conditions on the way to its use.
type errorFilter struct{ not []string }

// at adds the conditions around block b about the error v.
func (e errorFilter) at(b *ssa.BasicBlock, v ssa.Value) errorFilter {
	engine.Conditions(b.Instrs[len(b.Instrs)-1], func(branch *ssa.If, holds bool) { e = e.after(branch, holds, v) })
	return e
}

func (e errorFilter) after(branch *ssa.If, holds bool, v ssa.Value) errorFilter {
	cond, holds := engine.PeelNot(branch.Cond, holds)
	test, ok := errorTestOf(cond)
	if !ok || test.isNil || lastValue(test.err) != lastValue(v) || holds == (test.op == token.EQL) {
		return e
	}
	if name := test.targetName(); name != "" {
		e.not = append(slices.Clip(e.not), name)
	}
	return e
}

// visit adds the errors that v can be. in tells which error is around v in the error that the function gives. If v is a function, visit
// adds the errors that it can give.
func (g *giver) visit(v ssa.Value, filter errorFilter, in facts.Wrapping) {
	v = lastValue(v)
	if g.seen[visited{v, in}] {
		return
	}
	g.seen[visited{v, in}] = true
	add := func(given []facts.GivenError) {
		for _, e := range given {
			if !slices.Contains(filter.not, e.Name) {
				g.add(e, in)
			}
		}
	}
	switch x := v.(type) {
	case *ssa.Parameter:
		if i := slices.Index(g.fn.Params, x); i >= 0 && x.Parent() == g.fn {
			g.add(facts.GivenError{Param: i}, in)
		}
	case *ssa.Function, *ssa.MakeClosure:
		add(named(g.f.givenBy(engine.FuncValue(v))))
	case *ssa.ChangeInterface:
		g.visit(x.X, filter, in)
	case *ssa.Phi:
		for i, edge := range x.Edges {
			pred := x.Block().Preds[i]
			inner := filter.at(pred, edge)
			if branch, ok := pred.Instrs[len(pred.Instrs)-1].(*ssa.If); ok && pred.Succs[0] != pred.Succs[1] {
				inner = inner.after(branch, pred.Succs[0] == x.Block(), edge)
			}
			g.visit(edge, inner, in)
		}
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return
		}
		switch variable := x.X.(type) {
		case *ssa.Global:
			if g.f.hasError(variable) {
				add([]facts.GivenError{{Name: errorName(variable)}})
			}
		case *ssa.FieldAddr:
			if field, ok := engine.FieldVar(variable); ok {
				for _, value := range g.f.kept.values(field) {
					g.visit(value, filter, in)
				}
			}
		case *ssa.Alloc:
			values, _ := valuesOf(variable)
			for _, value := range values {
				g.visit(value, filter, in)
			}
		}
	case *ssa.MakeInterface:
		if inner, around := unwrapped(x); inner != nil {
			g.visit(inner, filter, max(in, around))
		}
	case *ssa.Call, *ssa.Extract:
		call := callOf(v)
		if call == nil {
			return
		}
		add(g.f.givenByCall(call))
		if p, ok := call.Call.Value.(*ssa.Parameter); ok && !call.Call.IsInvoke() {
			g.visit(p, filter, in) // the function gives the errors of the function that it gets
			return
		}
		if engine.SSAFuncIs(call.Call.StaticCallee(), "fmt.Errorf", "errors.Join") {
			for _, arg := range wrappedArguments(&call.Call) {
				g.visit(arg, filter, facts.InOtherError)
			}
			return
		}
		if callee := call.Call.StaticCallee(); callee != nil {
			for _, e := range g.f.givenBy(callee) {
				if e.Name == "" && e.Param < len(call.Call.Args) {
					g.visit(call.Call.Args[e.Param], filter, max(in, e.In))
				}
			}
		}
	}
}

// wrappedArguments returns the errors that errors.Is finds in the result of a call of fmt.Errorf or errors.Join. Only the verb %w of a
// constant format wraps an argument.
func wrappedArguments(call *ssa.CallCommon) []ssa.Value {
	slice, ok := call.Args[len(call.Args)-1].(*ssa.Slice)
	if !ok {
		return nil
	}
	array, ok := slice.X.(*ssa.Alloc)
	if !ok {
		return nil
	}
	if len(call.Args) == 1 {
		return elementsOf(array)
	}
	format, ok := call.Args[0].(*ssa.Const)
	if !ok {
		return nil
	}
	var args []ssa.Value
	for _, i := range wrappedIndexes(constant.StringVal(format.Value)) {
		if value := elementAt(array, i); value != nil {
			args = append(args, value)
		}
	}
	return args
}

// wrappedIndexes returns the indexes of the arguments that the format wraps with %w. A format with other than simple verbs and flags, such
// as one with the index of an argument, gives none.
func wrappedIndexes(format string) []int {
	var indexes []int
	arg := 0
	for {
		_, after, found := strings.Cut(format, "%")
		if !found {
			return indexes
		}
		verb := strings.TrimLeft(after, "+-# 0123456789.")
		if verb == "" || verb[0] == '[' || verb[0] == '*' {
			return nil
		}
		format = verb[1:]
		if verb[0] == '%' {
			continue
		}
		if verb[0] == 'w' {
			indexes = append(indexes, arg)
		}
		arg++
	}
}

// elementAt returns the value that the code assigns to the element of an array, or nil if it does not assign exactly one.
func elementAt(array *ssa.Alloc, index int) ssa.Value {
	var found ssa.Value
	for _, ref := range *array.Referrers() {
		element, ok := ref.(*ssa.IndexAddr)
		if !ok {
			continue
		}
		if k, ok := element.Index.(*ssa.Const); !ok || k.Int64() != int64(index) {
			continue
		}
		for _, use := range *element.Referrers() {
			if store, ok := use.(*ssa.Store); ok && store.Addr == element {
				if found != nil {
					return nil
				}
				found = store.Val
			}
		}
	}
	if change, ok := found.(*ssa.ChangeInterface); ok {
		return change.X
	}
	return found
}

// unwrapped returns the error that a new error contains, such as the field Err of &fs.PathError{Err: err}, and which tests find it. It
// returns nil if the code does not show that the method Unwrap gives this error.
func unwrapped(boxed *ssa.MakeInterface) (ssa.Value, facts.Wrapping) {
	object, ok := boxed.X.(*ssa.Alloc)
	if load, isLoad := boxed.X.(*ssa.UnOp); isLoad {
		object, ok = load.X.(*ssa.Alloc)
	}
	if !ok {
		return nil, 0
	}
	method := methodOf(boxed, "Unwrap")
	if method == nil {
		return nil, 0
	}
	name := errorFieldOf(object.Type().(*types.Pointer).Elem())
	if len(method.Blocks) > 0 {
		name = ""
		for _, b := range method.Blocks {
			if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && b != method.Recover && len(ret.Results) == 1 {
				at := placeOf(ret.Results[0])
				if !slices.Contains(method.Params, parameterAt(place{base: at.base})) || name != "" && name != at.field {
					return nil, 0
				}
				name = at.field
			}
		}
	}
	if name == "" {
		return nil, 0
	}
	values := assignedTo(object, name)
	if len(values) != 1 || !isError(values[0].Type()) {
		return nil, 0
	}
	t := types.Unalias(object.Type().(*types.Pointer).Elem())
	if engine.TypeIs(t, "io/fs.PathError") || engine.TypeIs(t, "os.LinkError") || engine.TypeIs(t, "os.SyscallError") {
		return values[0], facts.InSystemError
	}
	return values[0], facts.InOtherError
}

// errorFieldOf returns the name of the only field with an error of a struct, or "".
func errorFieldOf(t types.Type) string {
	object, ok := t.Underlying().(*types.Struct)
	if !ok {
		return ""
	}
	name := ""
	for field := range object.Fields() {
		if isError(field.Type()) {
			if name != "" {
				return ""
			}
			name = field.Name()
		}
	}
	return name
}

// givenByCall returns the errors that the function of the call can give.
func (f *failures) givenByCall(call *ssa.Call) []facts.GivenError {
	common := &call.Call
	if common.IsInvoke() {
		if common.Method.Name() == "Err" && types.TypeString(common.Value.Type(), nil) == "context.Context" {
			return []facts.GivenError{{Name: "context.Canceled"}, {Name: "context.DeadlineExceeded"}}
		}
		if boxed, ok := unchanged(common.Value).(*ssa.MakeInterface); ok {
			return named(f.givenBy(methodOf(boxed, common.Method.Name())))
		}
		if readsStream(common.Method) {
			return []facts.GivenError{{Name: "io.EOF"}}
		}
		if f.r.prog.KnowsCallees(call) {
			return f.givenByEach(f.r.prog.Callees(call))
		}
		return nil
	}
	return named(f.givenBy(common.StaticCallee()))
}

// givenByEach returns the errors that each of the functions can give: the search does not know which one a call runs.
func (f *failures) givenByEach(callees []*ssa.Function) []facts.GivenError {
	if len(callees) == 0 {
		return nil
	}
	given := named(f.givenBy(callees[0]))
	for _, callee := range callees[1:] {
		other := f.givenBy(callee)
		given = slices.DeleteFunc(given, func(e facts.GivenError) bool { return !slices.Contains(other, e) })
	}
	return given
}

// readsStream reports whether an interface method reads from a stream, as the methods of the package io that give io.EOF at the end. A
// method that only has the same name, such as Read(key string), does something else.
func readsStream(method *types.Func) bool {
	params := method.Signature().Params()
	switch method.Name() {
	case "Read", "ReadAt":
		return params.Len() > 0 && types.Identical(params.At(0).Type(), types.NewSlice(types.Typ[types.Byte]))
	case "ReadByte", "ReadRune":
		return params.Len() == 0 && givesError(method.Signature())
	}
	return false
}

// named returns the errors with a name: the others are parameters.
func named(given []facts.GivenError) []facts.GivenError {
	return slices.DeleteFunc(slices.Clone(given), func(e facts.GivenError) bool { return e.Name == "" })
}

// finds returns the most hidden error that the test finds.
func (t errorTest) finds() facts.Wrapping {
	switch {
	case t.exact:
		return facts.NotWrapped
	case t.name != "":
		return facts.InSystemError
	}
	return facts.InOtherError
}

// targetName returns the name of the error that the test looks for, or "".
func (t errorTest) targetName() string {
	if t.finding != "" {
		return t.finding
	}
	switch t.name {
	case "IsNotExist":
		return notExist
	case "IsExist":
		return exists
	case "IsPermission":
		return permission
	}
	switch x := t.target.(type) {
	case *ssa.UnOp:
		if variable, ok := x.X.(*ssa.Global); ok && x.Op == token.MUL {
			return errorName(variable)
		}
	case *ssa.MakeInterface:
		if named, ok := types.Unalias(x.X.Type()).(*types.Named); ok && named.Obj().Name() == "Errno" {
			return errorNumber
		}
	}
	return ""
}

// canGive reports whether the call that gives the error v can give the error that the test looks for.
func (f *failures) canGive(v ssa.Value, test errorTest) bool {
	call := callOf(v)
	if test.isNil || call == nil {
		return test.isNil
	}
	name := test.targetName()
	if name == "" {
		return false
	}
	g := &giver{f: f, fn: call.Parent(), seen: make(map[visited]bool)}
	g.visit(v, errorFilter{}, facts.NotWrapped)
	return slices.ContainsFunc(g.found, func(e facts.GivenError) bool { return e.Name == name && e.In <= test.finds() })
}
