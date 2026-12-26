package errcheck

import (
	"fmt"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckWrappedErrors reports a comparison of an error that is always false, because the function that gives the
// error always adds a text to it:
//
//	func load(name string) error {
//		data, err := os.ReadFile(name)
//		if err != nil {
//			return fmt.Errorf("load: %w", err)
//		}
//		...
//	}
//
//	if err := load(name); os.IsNotExist(err) { // always false
//
// Only errors.Is and errors.As examine the errors that an error contains.
func CheckWrappedErrors(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				err, how, remedy := directTest(instr)
				if err == nil {
					continue
				}
				if wrap := alwaysWraps(err); wrap.IsValid() {
					reportWrapped(c, fn, instr, wrap, how, remedy)
				}
			}
		}
	}
}

// directTest returns the error that instr examines without a look at the errors that it contains, a text for the
// test, and the function to use as an alternative.
func directTest(instr ssa.Instruction) (err ssa.Value, how, remedy string) {
	switch x := instr.(type) {
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		if callee == nil {
			return nil, "", ""
		}
		switch name := callee.FullName(); name {
		case "os.IsNotExist", "os.IsExist", "os.IsPermission", "os.IsTimeout":
			return x.Call.Args[0], name, "errors.Is"
		}
	case *ssa.BinOp:
		if x.Op != token.EQL && x.Op != token.NEQ || !inspect.IsError(x.X.Type()) {
			return nil, "", ""
		}
		if name := errorVariable(x.Y); name != "" {
			return x.X, "the comparison with " + name, "errors.Is"
		}
		if name := errorVariable(x.X); name != "" {
			return x.Y, "the comparison with " + name, "errors.Is"
		}
	case *ssa.TypeAssert:
		if inspect.IsError(x.X.Type()) && !types.IsInterface(x.AssertedType) {
			return x.X, "the type assertion", "errors.As"
		}
	}
	return nil, "", ""
}

// errorVariable returns the name of the package variable that v reads, or an empty text.
func errorVariable(v ssa.Value) string {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return ""
	}
	if global, ok := load.X.(*ssa.Global); ok {
		return global.Pkg.Pkg.Name() + "." + global.Name()
	}
	return ""
}

// alwaysWraps returns the position of a call that adds a text to an error, if err comes from a function of this
// package whose errors all come from such calls.
func alwaysWraps(err ssa.Value) token.Pos {
	result := 0
	if extract, ok := err.(*ssa.Extract); ok {
		err, result = extract.Tuple, extract.Index
	}
	call, ok := err.(*ssa.Call)
	if !ok {
		return token.NoPos
	}
	callee := call.Call.StaticCallee()
	if callee == nil {
		return token.NoPos
	}
	wrap := token.NoPos
	for _, b := range callee.Blocks {
		if inspect.UnreachableBlock(b) || len(b.Instrs) == 0 {
			continue
		}
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok {
			continue
		}
		value := engine.ReturnedValue(ret, result)
		if k, ok := value.(*ssa.Const); ok && k.IsNil() {
			continue
		}
		made, ok := value.(*ssa.Call)
		if !ok || inspect.ChangesAfterReturn(ret, result) {
			return token.NoPos
		}
		maker := engine.CalleeOf(&made.Call)
		switch {
		case maker == nil:
			return token.NoPos
		case engine.FuncIs(maker, "errors.New"):
		case engine.FuncIs(maker, "fmt.Errorf") || wrapsError.HasFunc(maker):
			wrap = made.Pos()
		default:
			return token.NoPos
		}
	}
	return wrap
}

func reportWrapped(c *inspect.Checker, fn *ssa.Function, test ssa.Instruction, wrap token.Pos, how, remedy string) {
	c.Emit(fn, report.RuleWrappedErrorTest, engine.PosOf(test), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the test does not find the error inside a different error",
		fmt.Sprintf("%s never finds its error, because the called function makes a new error at %s for each failure; use %s, and the verb %%w if the text comes from fmt.Errorf", how, c.At(wrap), remedy),
		[]report.Evidence{
			{Pos: wrap, Label: "the function makes a new error here"},
			{Pos: engine.PosOf(test), Label: "the test examines only the outer error", Kind: report.StepConflict},
		})
}
