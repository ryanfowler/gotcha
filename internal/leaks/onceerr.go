package leaks

import (
	"fmt"
	"go/token"
	"go/types"
	"regexp"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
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

// checkOnceErrors reports a function that gives the error of a sync.Once only to its first
// caller.
func (c *checker) checkOnceErrors() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) || endsWork.MatchString(fn.Name()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if do, ok := instr.(*ssa.Call); ok {
					c.checkOnce(fn, do)
				}
			}
		}
	}
}

// endsWork matches the names of functions such as Close. By convention, the second call of such
// a function does nothing and gives no error.
var endsWork = regexp.MustCompile(`(?i)(close|stop|shutdown|release|teardown|cancel|clean|destroy|kill|free|unlock|finish|wait|abort|terminate|disconnect|flush|write)`)

func (c *checker) checkOnce(fn *ssa.Function, do *ssa.Call) {
	callee := do.Call.StaticCallee()
	if callee == nil || callee.String() != "(*sync.Once).Do" {
		return
	}
	first, ok := do.Call.Args[1].(*ssa.MakeClosure)
	if !ok {
		return
	}
	run := first.Fn.(*ssa.Function)
	_, isGlobal := engine.ObjectRoot(do.Call.Args[0]).(*ssa.Global)
	for i, captured := range first.Bindings {
		variable, ok := captured.(*ssa.Alloc)
		if !ok {
			continue
		}
		stored := storeTo(run, run.FreeVars[i])
		if stored == nil {
			continue
		}
		if !isError(variable.Type().(*types.Pointer).Elem()) {
			if _, flag := stored.Val.(*ssa.Const); flag {
				return // the function knows whether this call ran the closure
			}
			continue
		}
		ret := returnOf(fn, do, variable)
		if ret == nil {
			continue
		}
		if len(ret.Results) == 1 && isGlobal || c.returnsShared(ret, run) {
			c.reportOnce(fn, do, stored, ret)
			return
		}
	}
}

// storeTo returns a store of fn to addr, or nil.
func storeTo(fn *ssa.Function, addr ssa.Value) *ssa.Store {
	for _, ref := range *addr.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == addr {
			return store
		}
	}
	return nil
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

// returnsShared reports whether ret also returns a variable that the closure run sets, and that
// all callers share. The function must not compare the variable with nil.
func (c *checker) returnsShared(ret *ssa.Return, run *ssa.Function) bool {
	for i := range len(ret.Results) - 1 {
		load, ok := engine.ReturnedValue(ret, i).(*ssa.UnOp)
		if !ok || load.Op != token.MUL || !isShared(load.X) {
			continue
		}
		if setsSame(run, load.X) && !comparesNil(ret.Parent(), load.X) {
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

// setsSame reports whether run stores to the same package variable or field as addr.
func setsSame(run *ssa.Function, addr ssa.Value) bool {
	return slices.ContainsFunc(run.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			store, ok := instr.(*ssa.Store)
			return ok && sameField(store.Addr, addr)
		})
	})
}

// comparesNil reports whether fn compares the variable at addr with nil.
func comparesNil(fn *ssa.Function, addr ssa.Value) bool {
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			cmp, ok := instr.(*ssa.BinOp)
			if !ok || !isNilConst(cmp.Y) {
				return false
			}
			load, ok := cmp.X.(*ssa.UnOp)
			return ok && load.Op == token.MUL && sameField(load.X, addr)
		})
	})
}

// sameField reports whether two addresses are of the same package variable, or of the same
// field of a type.
func sameField(a, b ssa.Value) bool {
	x, ok := a.(*ssa.FieldAddr)
	y, ok2 := b.(*ssa.FieldAddr)
	return a == b || ok && ok2 && x.Field == y.Field && types.Identical(x.X.Type(), y.X.Type())
}

func (c *checker) reportOnce(fn *ssa.Function, do *ssa.Call, stored *ssa.Store, ret *ssa.Return) {
	c.emit(fn, report.RuleOnceError, do.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"only the first caller gets the error of a sync.Once",
		fmt.Sprintf("the closure stores its error in a local variable at %s, and it runs only one time; if it fails, the next caller of %s gets a nil error; keep the error next to the sync.Once, or use sync.OnceValues",
			c.at(stored.Pos()), fn.Name()),
		[]report.Evidence{
			{Pos: do.Pos(), Label: "the closure runs only for the first caller"},
			{Pos: stored.Pos(), Label: "the closure stores the error in a local variable"},
			{Pos: ret.Pos(), Label: "each later call returns nil here", Kind: report.StepConflict},
		})
}
