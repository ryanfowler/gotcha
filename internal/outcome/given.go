package outcome

import (
	"go/token"
	"go/types"
	"slices"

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
	given = append(given, facts.GivenError{Name: notExist, Wrapped: true}, facts.GivenError{Name: permission, Wrapped: true})
	switch fn.Name() {
	case "Mkdir", "Mkdirat", "Link", "Linkat", "Symlink", "Symlinkat", "Mknod":
		given = append(given, facts.GivenError{Name: exists, Wrapped: true})
	}
	return given
}

// errorName returns the name of the error that a package variable holds.
func errorName(variable *ssa.Global) string {
	path := variable.Pkg.Pkg.Path()
	if path == "os" || path == "io/fs" || path == "internal/oserror" {
		return variable.Name()
	}
	return path + "." + variable.Name()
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
			g.add(e, false)
		}
	}
	for _, b := range fn.Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && b != fn.Recover && !engine.Excluded(b) {
			g.visit(engine.ReturnedValue(ret, len(ret.Results)-1), errorFilter{}.at(b, ret.Results[len(ret.Results)-1]), false)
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
	v       ssa.Value
	wrapped bool
}

func (g *giver) add(e facts.GivenError, wrapped bool) {
	e.Wrapped = e.Wrapped || wrapped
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
	if !ok || test.isNil || engine.LastValue(test.err) != engine.LastValue(v) || holds == (test.op == token.EQL) {
		return e
	}
	if name := test.targetName(); name != "" {
		e.not = append(slices.Clip(e.not), name)
	}
	return e
}

// visit adds the errors that v can be. wrapped tells that the function gives them only inside of a different error.
func (g *giver) visit(v ssa.Value, filter errorFilter, wrapped bool) {
	v = engine.LastValue(v)
	if g.seen[visited{v, wrapped}] {
		return
	}
	g.seen[visited{v, wrapped}] = true
	add := func(given []facts.GivenError) {
		for _, e := range given {
			if !slices.Contains(filter.not, e.Name) {
				g.add(e, wrapped)
			}
		}
	}
	switch x := v.(type) {
	case *ssa.Parameter:
		if i := slices.Index(g.fn.Params, x); i >= 0 && x.Parent() == g.fn {
			g.add(facts.GivenError{Param: i}, wrapped)
		}
	case *ssa.ChangeInterface:
		g.visit(x.X, filter, wrapped)
	case *ssa.Phi:
		for i, edge := range x.Edges {
			pred := x.Block().Preds[i]
			inner := filter.at(pred, edge)
			if branch, ok := pred.Instrs[len(pred.Instrs)-1].(*ssa.If); ok && pred.Succs[0] != pred.Succs[1] {
				inner = inner.after(branch, pred.Succs[0] == x.Block(), edge)
			}
			g.visit(edge, inner, wrapped)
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
					g.visit(value, filter, wrapped)
				}
			}
		case *ssa.Alloc:
			values, _ := valuesOf(variable)
			for _, value := range values {
				g.visit(value, filter, wrapped)
			}
		}
	case *ssa.MakeInterface:
		// An error that contains a different one, such as &os.PathError{Err: err}.
		object, ok := x.X.(*ssa.Alloc)
		if load, isLoad := x.X.(*ssa.UnOp); isLoad {
			object, ok = load.X.(*ssa.Alloc)
		}
		if ok {
			for _, value := range assignedTo(object, "") {
				if isError(value.Type()) {
					g.visit(value, filter, true)
				}
			}
		}
	case *ssa.Call, *ssa.Extract:
		call := callOf(v)
		if call == nil {
			return
		}
		add(g.f.givenByCall(call))
		if engine.SSAFuncIs(call.Call.StaticCallee(), "fmt.Errorf", "errors.Join") {
			last := call.Call.Args[len(call.Call.Args)-1]
			if slice, ok := last.(*ssa.Slice); ok {
				if array, ok := slice.X.(*ssa.Alloc); ok {
					for _, arg := range elementsOf(array) {
						if isError(arg.Type()) || types.IsInterface(arg.Type()) {
							if change, ok := arg.(*ssa.ChangeInterface); ok {
								arg = change.X
							}
							g.visit(arg, filter, true)
						}
					}
				}
			}
			return
		}
		if callee := call.Call.StaticCallee(); callee != nil {
			for _, e := range g.f.givenBy(callee) {
				if e.Name == "" && e.Param < len(call.Call.Args) {
					g.visit(call.Call.Args[e.Param], filter, wrapped || e.Wrapped)
				}
			}
		}
	}
}

// givenByCall returns the errors that the function of the call, or a function that it gets, can give.
func (f *failures) givenByCall(call *ssa.Call) []facts.GivenError {
	common := &call.Call
	if common.IsInvoke() {
		switch name := common.Method.Name(); {
		case name == "Err" && types.TypeString(common.Value.Type(), nil) == "context.Context":
			return []facts.GivenError{{Name: "context.Canceled"}, {Name: "context.DeadlineExceeded"}}
		case name == "Read" || name == "ReadAt" || name == "ReadByte" || name == "ReadRune" || name == "Recv":
			return []facts.GivenError{{Name: "io.EOF"}} // as io.Reader documents it
		}
		if boxed, ok := unchanged(common.Value).(*ssa.MakeInterface); ok {
			return named(f.givenBy(methodOf(boxed, common.Method.Name())))
		}
		if f.r.prog.KnowsCallees(call) {
			var given []facts.GivenError
			for _, callee := range f.r.prog.Callees(call) {
				given = append(given, named(f.givenBy(callee))...)
			}
			return given
		}
		return nil
	}
	given := slices.Clone(named(f.givenBy(common.StaticCallee())))
	for _, arg := range common.Args {
		if fn := engine.FuncValue(arg); fn != nil {
			given = append(given, named(f.givenBy(fn))...)
		}
	}
	return given
}

// named returns the errors with a name: the others are parameters.
func named(given []facts.GivenError) []facts.GivenError {
	return slices.DeleteFunc(slices.Clone(given), func(e facts.GivenError) bool { return e.Name == "" })
}

// targetName returns the name of the error that the test looks for, or "".
func (t errorTest) targetName() string {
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
	g.visit(v, errorFilter{}, false)
	return slices.ContainsFunc(g.found, func(e facts.GivenError) bool { return e.Name == name && !(test.exact && e.Wrapped) })
}
