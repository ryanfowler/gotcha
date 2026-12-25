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

// A sync.Once runs its function one time, also if the function fails. An error in a local
// variable then reaches only the first caller:
//
//	func Client() (*client, error) {
//		var err error
//		once.Do(func() { shared, err = connect() })
//		return shared, err // the second caller gets nil and nil
//	}
//
// The rule does not report a function that only prepares something and returns the error. Its
// first caller handles the error, and the later callers get no value that is not ready.

// CheckOnceErrors reports a function that gives the error of a sync.Once only to its first
// caller.
func CheckOnceErrors(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if do, ok := instr.(*ssa.Call); ok {
					checkOnce(c, fn, do)
				}
			}
		}
	}
}

// endsWork matches the names of functions such as Close. By convention, the second call of such
// a function does nothing and gives no error.
var endsWork = inspect.NameWords{Contains: inspect.Words("close stop shutdown release teardown cancel clean destroy kill free unlock finish wait abort terminate disconnect flush")}

func checkOnce(c *inspect.Checker, fn *ssa.Function, do *ssa.Call) {
	callee := do.Call.StaticCallee()
	if !engine.SSAFuncIs(callee, "(*sync.Once).Do") || endsWork.Matches(fn.Name()) {
		return
	}
	first, ok := do.Call.Args[1].(*ssa.MakeClosure)
	if !ok {
		return
	}
	run := first.Fn.(*ssa.Function)
	if testsShared(fn, run) {
		return
	}
	if setsFlag(first) {
		return // the function knows whether this call ran the closure
	}
	for i, captured := range first.Bindings {
		variable, ok := captured.(*ssa.Alloc)
		if !ok || !inspect.IsError(variable.Type().(*types.Pointer).Elem()) {
			continue
		}
		stored := storeTo(run.FreeVars[i])
		if stored == nil {
			continue
		}
		ret := returnOf(fn, do, variable)
		if ret == nil || otherWriter(variable, first) {
			continue
		}
		if returnsShared(ret, run) || isShared(do.Call.Args[0]) && worksAfter(fn, do, variable) {
			reportOnce(c, fn, do, stored, ret)
			return
		}
	}
}

// setsFlag reports whether a closure stores true or false in a local variable of the function
// around it.
func setsFlag(closure *ssa.MakeClosure) bool {
	for i, captured := range closure.Bindings {
		if variable, ok := captured.(*ssa.Alloc); !ok || !inspect.IsBasic(variable.Type().(*types.Pointer).Elem(), types.IsBoolean) {
			continue
		}
		if stored := storeTo(closure.Fn.(*ssa.Function).FreeVars[i]); stored != nil {
			if _, constant := stored.Val.(*ssa.Const); constant {
				return true
			}
		}
	}
	return false
}

// storeTo returns a store to addr of a value that can be other than nil. It returns nil if there
// is none.
func storeTo(addr ssa.Value) *ssa.Store {
	for _, ref := range *addr.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == addr && !engine.IsNilConst(store.Val) && !inspect.IsAlwaysNil(store.Val) {
			return store
		}
	}
	return nil
}

// otherWriter reports whether a closure other than first can change the variable, such as a
// deferred closure that sets the error.
func otherWriter(variable *ssa.Alloc, first *ssa.MakeClosure) bool {
	return slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		closure, ok := ref.(*ssa.MakeClosure)
		return ok && closure != first && !inspect.OnlyReads(closure, variable)
	})
}

// returnOf returns the statement that returns the error in variable after the call do. It
// returns nil if there is none, or if the function gives the variable a different value.
func returnOf(fn *ssa.Function, do *ssa.Call, variable *ssa.Alloc) *ssa.Return {
	var found *ssa.Return
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				if x.Addr == variable && !engine.IsSelfStore(x) && engine.MayPrecede(do, x, nil) {
					return nil
				}
			case *ssa.Return:
				if len(x.Results) == 0 || !engine.Dominates(do, x) {
					continue
				}
				if load, ok := engine.ReturnedValue(x, len(x.Results)-1).(*ssa.UnOp); ok && load.X == variable {
					found = x
				}
			}
		}
	}
	return found
}

// worksAfter reports whether fn does work after the call do if the error in variable is nil.
// The later callers then do this work also after a failure of the first one.
func worksAfter(fn *ssa.Function, do *ssa.Call, variable *ssa.Alloc) bool {
	for _, b := range fn.Blocks {
		if b == do.Block() || !do.Block().Dominates(b) || !knownNil(b, do, variable) {
			continue
		}
		for _, instr := range b.Instrs {
			if call, ok := instr.(*ssa.Call); ok && !inspect.IsLogCall(call) {
				return true
			}
		}
	}
	return false
}

// knownNil reports whether a check after the call do shows that the error in variable is nil in
// block b.
func knownNil(b *ssa.BasicBlock, do *ssa.Call, variable *ssa.Alloc) bool {
	for from := b.Idom(); from != nil && do.Block().Dominates(from); b, from = from, from.Idom() {
		f, ok := inspect.FactAfter(from, b)
		if !ok || len(b.Preds) != 1 || !f.IsNilCheck() || !f.Holds {
			continue
		}
		if load, ok := f.X.(*ssa.UnOp); ok && load.X == variable {
			return true
		}
	}
	return false
}

// returnsShared reports whether ret also returns a variable that the closure run sets, and that
// all callers share.
func returnsShared(ret *ssa.Return, run *ssa.Function) bool {
	for i := range len(ret.Results) - 1 {
		load, ok := engine.ReturnedValue(ret, i).(*ssa.UnOp)
		if ok && load.Op == token.MUL && isShared(load.X) && setsSame(run, load.X) {
			return true
		}
	}
	return false
}

// isShared reports whether addr is a package variable, or a field of an object that the
// function did not make.
func isShared(addr ssa.Value) bool {
	switch engine.ObjectRoot(addr).(type) {
	case *ssa.Global, *ssa.Parameter:
		return true
	}
	return false
}

// setsSame reports whether run, or a same-package helper it calls, stores to the same package
// variable or field as addr.
func setsSame(run *ssa.Function, addr ssa.Value) bool {
	return setsSameSeen(run, addr, 0, make(map[*ssa.Function]int))
}

func setsSameSeen(run *ssa.Function, addr ssa.Value, depth int, seen map[*ssa.Function]int) bool {
	if run == nil || depth > 3 {
		return false
	}
	if prev, ok := seen[run]; ok && depth >= prev {
		return false
	}
	seen[run] = depth
	return slices.ContainsFunc(run.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.Store:
				return sameField(x.Addr, addr) && (depth == 0 || isShared(x.Addr))
			case *ssa.Call:
				callee := x.Call.StaticCallee()
				return callee != nil && callee.Pkg == run.Pkg && len(callee.Blocks) > 0 &&
					setsSameSeen(callee, addr, depth+1, seen)
			}
			return false
		})
	})
}

// testsShared reports whether a condition of fn examines a shared variable that the closure run
// sets. The function can then tell later callers about the failure.
func testsShared(fn, run *ssa.Function) bool {
	examines := func(v ssa.Value) bool {
		load, ok := v.(*ssa.UnOp)
		return ok && load.Op == token.MUL && isShared(load.X) && setsSame(run, load.X)
	}
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		if len(b.Instrs) == 0 {
			return false
		}
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			return false
		}
		f, _ := inspect.FactOf(branch.Cond, true)
		return examines(f.X) || examines(f.Y)
	})
}

// sameField reports whether two addresses are of the same package variable, or of the same
// field of a type.
func sameField(a, b ssa.Value) bool {
	x, ok := a.(*ssa.FieldAddr)
	y, ok2 := b.(*ssa.FieldAddr)
	return a == b || ok && ok2 && x.Field == y.Field && types.Identical(x.X.Type(), y.X.Type())
}

func reportOnce(c *inspect.Checker, fn *ssa.Function, do *ssa.Call, stored *ssa.Store, ret *ssa.Return) {
	c.Emit(fn, report.RuleOnceError, do.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"only the first caller gets the error of a sync.Once",
		fmt.Sprintf("the closure stores its error in a local variable at %s, and it runs only one time; if it fails, the next caller of %s gets a nil error; keep the error next to the sync.Once, or use sync.OnceValues",
			c.At(stored.Pos()), fn.Name()),
		[]report.Evidence{
			{Pos: do.Pos(), Label: "the closure runs only for the first caller"},
			{Pos: stored.Pos(), Label: "the closure stores the error in a local variable"},
			{Pos: ret.Pos(), Label: "each later call returns nil here", Kind: report.StepConflict},
		})
}
