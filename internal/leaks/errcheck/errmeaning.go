package errcheck

import (
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// This file tells what an error says to the code that gets it, such as errNotFound, and if code does something different for it.

// meaningsOf returns the package variables and the types that code can use to find out what the error err is. An error that errors.New or
// fmt.Errorf makes in the function has none, except for the errors that it contains.
func meaningsOf(err ssa.Value, depth int) (meanings []types.Object) {
	if says := meaningOf(err); says != nil {
		return []types.Object{says}
	}
	var parts []ssa.Value
	switch x := err.(type) {
	case *ssa.Phi:
		parts = x.Edges
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		if engine.SSAFuncIs(callee, "fmt.Errorf") {
			if format, ok := inspect.StringConst(x.Call.Args[0]); ok && !strings.Contains(format, "%w") {
				return nil
			}
		}
		parts = inspect.ArgsOf(&x.Call)
		if callee != nil && callee.Signature.Results().Len() == 1 {
			for _, b := range callee.Blocks {
				if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && b != callee.Recover {
					parts = append(parts, engine.ReturnedValue(ret, 0))
				}
			}
		}
	}
	for _, part := range parts {
		if depth < 4 && types.Implements(part.Type(), errorInterface) {
			meanings = append(meanings, meaningsOf(part, depth+1)...)
		}
	}
	return meanings
}

// meaningOf returns the package variable that err is loaded from, or the type of the package that made it, or nil.
func meaningOf(err ssa.Value) types.Object {
	made, isMade := err.(*ssa.MakeInterface)
	if isMade {
		err = made.X
	}
	if load, ok := err.(*ssa.UnOp); ok {
		if global, ok := load.X.(*ssa.Global); ok && types.Implements(err.Type(), errorInterface) {
			return global.Object()
		}
	}
	if isMade {
		return errorTypeName(err.Type())
	}
	return nil
}

var errorInterface = types.Universe.Lookup("error").Type().Underlying().(*types.Interface)

// errorTypeName returns the name of the type t or *t if it is an error, or nil.
func errorTypeName(t types.Type) types.Object {
	name := t
	if pointer, ok := types.Unalias(t).(*types.Pointer); ok {
		name = pointer.Elem()
	}
	if named, ok := types.Unalias(name).(*types.Named); ok && !types.IsInterface(named) && types.Implements(t, errorInterface) {
		return named.Origin().Obj()
	}
	return nil
}

// errorUsage tells if code does something different for an error.
type errorUsage struct {
	level usageLevel
	at    token.Pos // the comparison or the table, or NoPos
}

type usageLevel int

const (
	neverCompared    usageLevel = iota
	possiblyCompared            // by a different package, or through a table
	compared
)

// errorUsages has the usage of each package variable and each type that the code of the package examines.
type errorUsages map[types.Object]errorUsage

func usageOf(c *inspect.Checker, says types.Object) errorUsage {
	usage := inspect.Memo(c, func() errorUsages { return findErrorUsages(c) })[says]
	if usage.level == neverCompared && says.Exported() && (says.Pkg() != c.Pass.Pkg || says.Pkg().Name() != "main") {
		usage.level = possiblyCompared
	}
	return usage
}

// findErrorUsages examines all the code of the package apart from its tests, which do not continue after an error.
func findErrorUsages(c *inspect.Checker) errorUsages {
	usages := make(errorUsages)
	add := func(says types.Object, level usageLevel, instr ssa.Instruction) {
		if says != nil && usages[says].level < level && !engine.Excluded(instr.Block()) {
			usages[says] = errorUsage{level, instr.Pos()}
		}
	}
	for _, fn := range c.FuncsAndInit() {
		if c.Skip(fn.Pos()) {
			continue
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.BinOp:
				if !engine.IsNilConst(x.X) && !engine.IsNilConst(x.Y) {
					add(meaningOf(x.X), compared, x)
					add(meaningOf(x.Y), compared, x)
				}
			case *ssa.TypeAssert:
				add(errorTypeName(x.AssertedType), compared, x)
			case *ssa.Call:
				// A question about an error, such as errors.Is(err, errNotFound), errors.As(err, &target), or a function of the package.
				results := x.Call.Signature().Results()
				if results.Len() == 0 || !inspect.IsBasic(results.At(results.Len()-1).Type(), types.IsBoolean) {
					return false
				}
				add(errorTypeName(results.At(0).Type()), compared, x) // errors.AsType[*notFoundError](err)
				for _, arg := range inspect.ArgsOf(&x.Call) {
					add(meaningOf(arg), compared, x)
					if target, ok := arg.Type().Underlying().(*types.Pointer); ok {
						add(errorTypeName(target.Elem()), compared, x)
					}
				}
			case *ssa.MapUpdate:
				add(meaningOf(x.Key), possiblyCompared, x)
			}
			return false
		})
	}
	return usages
}
