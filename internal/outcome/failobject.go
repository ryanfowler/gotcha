package outcome

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/facts"
)

// This file is about the package variables with an interface type that always hold one object, such as io.Discard.

// objectIn returns the object that the package assigns to its variable, if it assigns exactly one, or nil.
func (f *failures) objectIn(variable *ssa.Global) *ssa.MakeInterface {
	if values := f.globals[place{base: variable}]; len(values) == 1 {
		boxed, _ := values[0].(*ssa.MakeInterface)
		return boxed
	}
	return nil
}

// unchanged is the function unchanged, and also knows the objects of the package variables.
func (f *failures) unchanged(v ssa.Value) ssa.Value {
	v = unchanged(v)
	if load, ok := v.(*ssa.UnOp); ok {
		if variable, ok := load.X.(*ssa.Global); ok {
			if boxed := f.objectIn(variable); boxed != nil {
				return boxed
			}
		}
	}
	return v
}

// exportObjects exports the facts about the variables with an object without data.
func (f *failures) exportObjects() {
	for _, member := range f.r.prog.SSA.Pkg.Members {
		if variable, ok := member.(*ssa.Global); ok && variable.Object() != nil && variable.Object().Exported() {
			if fact := f.factOf(f.objectIn(variable)); fact != nil {
				f.r.pass.ExportObjectFact(variable.Object(), fact)
			}
		}
	}
}

// factOf returns the fact about a variable that holds boxed, or nil if the object has data.
func (f *failures) factOf(boxed *ssa.MakeInterface) *facts.HoldsObject {
	if boxed == nil {
		return nil
	}
	if object, ok := boxed.X.Type().Underlying().(*types.Struct); !ok || object.NumFields() > 0 {
		return nil
	}
	fact := &facts.HoldsObject{}
	methods := boxed.Parent().Prog.MethodSets.MethodSet(boxed.X.Type())
	for i := range methods.Len() {
		if method, ok := methods.At(i).Obj().(*types.Func); ok && givesError(method.Signature()) {
			fact.Methods = append(fact.Methods, method.Name())
			if len(f.waysOf(methodOf(boxed, method.Name()))) > 0 {
				fact.Failing = append(fact.Failing, method.Name())
			}
		}
	}
	return fact
}

// objectOf returns the fact about the object without data that the interface v holds, or nil.
func (f *failures) objectOf(v ssa.Value) *facts.HoldsObject {
	v = f.unchanged(v)
	if boxed, ok := v.(*ssa.MakeInterface); ok {
		return f.factOf(boxed)
	}
	load, ok := v.(*ssa.UnOp)
	if !ok {
		return nil
	}
	variable, ok := load.X.(*ssa.Global)
	if !ok || variable.Object() == nil || variable.Object().Pkg() == f.r.pass.Pkg {
		return nil
	}
	var fact facts.HoldsObject
	if !f.r.pass.ImportObjectFact(variable.Object(), &fact) {
		return nil
	}
	return &fact
}

// usesMethod returns the method of the parameter that one of the ways needs, and that the object has: a function such as io.Copy asks the
// object for a method, and does the work itself only if there is none.
func usesMethod(ways []facts.FailureWay, param int, methods []string) string {
	for _, way := range ways {
		for _, need := range way.Needs {
			if need.Kind == facts.NeedsFailure && need.Param == param && slices.Contains(methods, need.Method) {
				return need.Method
			}
		}
	}
	return ""
}
