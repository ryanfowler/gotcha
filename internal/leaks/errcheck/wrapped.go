package errcheck

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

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

// alwaysWraps returns the position of a call that puts an error in a new one, if each possible value of err is nil or comes from a
// function of this package whose errors are all new.
func alwaysWraps(err ssa.Value) token.Pos {
	wrap := token.NoPos
	for _, v := range possibleErrors(err) {
		result := 0
		if extract, ok := v.(*ssa.Extract); ok {
			v, result = extract.Tuple, extract.Index
		}
		call, ok := v.(*ssa.Call)
		if !ok {
			return token.NoPos
		}
		if wrap = wrapIn(call.Call.StaticCallee(), result); !wrap.IsValid() {
			return token.NoPos
		}
	}
	return wrap
}

// wrapIn returns the position of a call in fn that puts an error in a new one, if the given result of fn is always nil or a new error.
func wrapIn(fn *ssa.Function, result int) token.Pos {
	if fn == nil {
		return token.NoPos
	}
	wrap := token.NoPos
	for _, b := range fn.Blocks {
		if inspect.UnreachableBlock(b) || len(b.Instrs) == 0 {
			continue
		}
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok {
			continue
		}
		errs := possibleErrors(engine.ReturnedValue(ret, result))
		if len(errs) > 0 && engine.ChangesAfterReturn(ret, result) {
			return token.NoPos
		}
		for _, err := range errs {
			inner, ok := newError(err)
			if !ok {
				return token.NoPos
			}
			if inner.IsValid() {
				wrap = inner
			}
		}
	}
	return wrap
}

// possibleErrors returns the values that v can have, without nil. If v is a local variable that only deferred function literals capture, or
// that changes in a branch or a loop, these are the values that the code gives it. A value that the search does not know is its own value.
func possibleErrors(v ssa.Value) (values []ssa.Value) {
	seen := make(map[ssa.Value]bool) // the value of a variable in a loop can come from itself
	var visit func(v ssa.Value)
	visit = func(v ssa.Value) {
		if seen[v] || engine.IsNilConst(v) {
			return
		}
		seen[v] = true
		switch x := v.(type) {
		case *ssa.Phi:
			for _, edge := range x.Edges {
				visit(edge)
			}
			return
		case *ssa.UnOp:
			if stores, ok := storesBefore(x); ok {
				for _, store := range stores {
					visit(store.Val)
				}
				return
			}
		}
		values = append(values, v)
	}
	visit(v)
	return values
}

// storesBefore returns the stores that can give a local variable the value that load reads. ok is false if other code can also change it, such
// as a goroutine or a function that gets its address.
func storesBefore(load *ssa.UnOp) (stores []*ssa.Store, ok bool) {
	variable, ok := load.X.(*ssa.Alloc)
	if !ok || load.Op != token.MUL {
		return nil, false
	}
	isShared := slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.Store:
			return x.Val == variable
		case *ssa.MakeClosure:
			return !engine.OnlyReads(x, variable) && !engine.OnlyDeferred(x)
		}
		return !engine.OnlyLoads(ref)
	})
	if isShared {
		return nil, false
	}
	changes := engine.ChangesOf(variable)
	isUnknown := engine.AnyInstr(load.Parent(), func(instr ssa.Instruction) bool {
		if !changes(instr) || !engine.Reaches(instr, load, changes, nil) {
			return false
		}
		store, isStore := instr.(*ssa.Store)
		if !isStore || store.Addr != variable {
			return true
		}
		stores = append(stores, store)
		return false
	})
	return stores, !isUnknown
}

// newError reports whether v is the result of a call that gives a new error or nil. wrap is the position of the call if it puts a
// different error in the new one.
func newError(v ssa.Value) (wrap token.Pos, ok bool) {
	made, ok := v.(*ssa.Call)
	if !ok {
		return token.NoPos, false
	}
	maker := engine.CalleeOf(&made.Call)
	switch {
	case maker == nil:
		return token.NoPos, false
	case engine.FuncIs(maker, "errors.New"):
		return token.NoPos, true
	}
	return made.Pos(), engine.FuncIs(maker, "fmt.Errorf", "errors.Join") || wrapsError.HasFunc(maker)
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
