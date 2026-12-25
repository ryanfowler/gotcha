package errcheck

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckFreshErrors reports a comparison with an error that the code makes only for this comparison. Each error of
// errors.New is different from all other errors, also from those with the same text:
//
//	if err == errors.New("not found") { // always false
func CheckFreshErrors(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if made := comparedWithNew(c, instr); made != nil && !inspect.UnreachableBlock(b) {
					c.Emit(fn, report.RuleFreshErrorCompare, instr.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
						"no error is equal to a new error",
						"this comparison gives the same result for each error, because "+inspect.CalleeOf(&made.Call).Name()+
							" makes a new error that is different from all others; compare with a package variable",
						[]report.Evidence{
							{Pos: made.Pos(), Label: "the code makes a new error here"},
							{Pos: instr.Pos(), Label: "no error is equal to it", Kind: report.StepConflict},
						})
				}
			}
		}
	}
}

// comparedWithNew returns the call that makes a new error, if instr compares an error with it, and no other code gets
// this new error. Otherwise, it returns nil.
func comparedWithNew(c *inspect.Checker, instr ssa.Instruction) *ssa.Call {
	if result, ok := instr.(ssa.Value); !ok || !decides(result) {
		return nil
	}
	var sides []ssa.Value
	switch x := instr.(type) {
	case *ssa.BinOp:
		if x.Op == token.EQL || x.Op == token.NEQ {
			sides = []ssa.Value{x.X, x.Y}
		}
	case *ssa.Call:
		if callee := inspect.CalleeOf(&x.Call); inspect.ComparesErrors.HasFunc(callee) && len(x.Call.Args) == 2 && !hasIsMethod(x.Call.Args[0]) {
			sides = x.Call.Args[1:]
		}
	}
	for _, side := range sides {
		made, ok := side.(*ssa.Call)
		if !ok || len(*made.Referrers()) != 1 {
			continue
		}
		if callee := inspect.CalleeOf(&made.Call); engine.FuncIs(callee, "errors.New", "fmt.Errorf") {
			return made
		}
	}
	return nil
}

// decides reports whether the code uses the result v, and not only to print it.
func decides(v ssa.Value) bool {
	return v.Referrers() != nil && slices.ContainsFunc(*v.Referrers(), func(use ssa.Instruction) bool {
		if text, ok := use.(*ssa.MakeInterface); ok {
			return !isPrinted(text)
		}
		_, debug := use.(*ssa.DebugRef)
		return !debug
	})
}

// isPrinted reports whether v is an argument for the variable parameters of a function of the package fmt.
func isPrinted(v ssa.Value) bool {
	for _, use := range *v.Referrers() {
		store, ok := use.(*ssa.Store)
		if !ok {
			continue
		}
		element, ok := store.Addr.(*ssa.IndexAddr)
		if !ok {
			continue
		}
		for _, use := range inspect.UsesOfObject(element.X) {
			list, ok := use.(*ssa.Slice)
			if !ok {
				continue
			}
			for _, use := range *list.Referrers() {
				if call, ok := use.(*ssa.Call); ok {
					callee := inspect.CalleeOf(&call.Call)
					return callee != nil && callee.Pkg() != nil && callee.Pkg().Path() == "fmt"
				}
			}
		}
	}
	return false
}

// hasIsMethod reports whether the error has a known type with a method Is. This method can compare the text.
func hasIsMethod(err ssa.Value) bool {
	made, ok := err.(*ssa.MakeInterface)
	if !ok {
		return false
	}
	method, _, _ := types.LookupFieldOrMethod(made.X.Type(), true, nil, "Is")
	_, ok = method.(*types.Func)
	return ok
}
