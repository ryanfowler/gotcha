package leaks

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A flag shows that an operation runs, so that a second one does not start. If the operation fails and the function
// returns early, the flag stays set, and the operation can never start again:
//
//	if s.syncing {
//		return errBusy
//	}
//	s.syncing = true
//	if err := s.fetch(); err != nil {
//		return err // s.syncing is still true
//	}
//	s.syncing = false

// busyFlag is a field or a package variable that a function sets after it examined that the flag is not set.
type busyFlag struct {
	variable *types.Var
	set      ssa.Instruction
	block    *ssa.BasicBlock // where the code with the flag starts
	start    int             // the index in block
}

// checkStuckFlags reports a function that clears its flag after a success, but not after a failure.
func (c *checker) checkStuckFlags() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
				continue
			}
			for i, instr := range b.Instrs {
				if flag, ok := busyFlagAt(b, i, instr); ok && !c.clearsElsewhere(fn, flag.variable) {
					c.checkStuckFlag(fn, flag)
				}
			}
		}
	}
}

// busyFlagAt returns the flag that the function sets at instr.
func busyFlagAt(b *ssa.BasicBlock, i int, instr ssa.Instruction) (busyFlag, bool) {
	if call, ok := instr.(*ssa.Call); ok {
		if addr := atomicOperand(&call.Call, "CompareAndSwap"); addr != nil && isSet(call.Call.Args[len(call.Call.Args)-1]) {
			edges := boolEdges(call, true)
			if flag := flagVariable(addr); flag != nil && len(edges) == 1 {
				return busyFlag{flag, instr, edges[0][1], 0}, true
			}
			return busyFlag{}, false
		}
	}
	flag, value := flagWrite(instr)
	if flag == nil || !isSet(value) {
		return busyFlag{}, false
	}
	guarded := false
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		cond := branch.Cond
		if not, ok := cond.(*ssa.UnOp); ok && not.Op == token.NOT {
			cond, holds = not.X, !holds
		}
		guarded = guarded || !holds && flagRead(cond) == flag
	})
	return busyFlag{flag, instr, b, i + 1}, guarded
}

// isSet reports whether v is the constant true or 1.
func isSet(v ssa.Value) bool {
	k, ok := v.(*ssa.Const)
	return ok && k.Value != nil && (k.Value.Kind() == constant.Bool && constant.BoolVal(k.Value) || k.Value.ExactString() == "1")
}

// flagVariable returns the field or the package variable at addr, or nil.
func flagVariable(addr ssa.Value) *types.Var {
	switch x := addr.(type) {
	case *ssa.FieldAddr:
		if field, ok := engine.FieldVar(x); ok && !isLocal(x) {
			return field.Origin()
		}
	case *ssa.Global:
		v, _ := x.Object().(*types.Var)
		return v
	}
	return nil
}

// flagWrite returns the variable that instr sets, and its new value, if it is a bool or an atomic number. The value is
// nil if it is not known.
func flagWrite(instr ssa.Instruction) (*types.Var, ssa.Value) {
	switch x := instr.(type) {
	case *ssa.Store:
		if isBasic(x.Val.Type(), types.IsBoolean) {
			return flagVariable(x.Addr), x.Val
		}
	case ssa.CallInstruction:
		for _, op := range []string{"Store", "Swap", "CompareAndSwap", "Add"} {
			if addr := atomicOperand(x.Common(), op); addr != nil {
				return flagVariable(addr), x.Common().Args[len(x.Common().Args)-1]
			}
		}
	}
	return nil, nil
}

// flagRead returns the variable that v is loaded from, or nil. A comparison with 1 also reads the variable.
func flagRead(v ssa.Value) *types.Var {
	switch x := v.(type) {
	case *ssa.UnOp:
		if x.Op == token.MUL {
			return flagVariable(x.X)
		}
	case *ssa.Call:
		if addr := atomicOperand(&x.Call, "Load"); addr != nil {
			return flagVariable(addr)
		}
	case *ssa.BinOp:
		if x.Op == token.EQL && isSet(x.Y) {
			return flagRead(x.X)
		}
	}
	return nil
}

// clears reports whether instr can clear the flag, or calls or makes a function that can.
func clears(instr ssa.Instruction, flag *types.Var, depth int) bool {
	if written, value := flagWrite(instr); written == flag {
		return !isSet(value)
	}
	var called *ssa.Function
	switch x := instr.(type) {
	case *ssa.MakeClosure:
		called = x.Fn.(*ssa.Function)
	case ssa.CallInstruction:
		called = x.Common().StaticCallee()
		for _, arg := range x.Common().Args {
			if addr, ok := arg.(*ssa.FieldAddr); ok && flagVariable(addr) == flag {
				return atomicOperand(x.Common(), "Load") == nil
			}
		}
	}
	return called != nil && depth < 3 && slices.ContainsFunc(called.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(inner ssa.Instruction) bool { return clears(inner, flag, depth+1) })
	})
}

// clearsElsewhere reports whether a function that fn does not contain clears the flag. The flag then usually shows a
// state, such as an open connection.
func (c *checker) clearsElsewhere(fn *ssa.Function, flag *types.Var) bool {
	return slices.ContainsFunc(c.prog.Funcs, func(other *ssa.Function) bool {
		for f := other; f != nil; f = f.Parent() {
			if f == fn {
				return false
			}
		}
		return slices.ContainsFunc(other.Blocks, func(b *ssa.BasicBlock) bool {
			return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
				written, value := flagWrite(instr)
				return written == flag && !isSet(value)
			})
		})
	})
}

func (c *checker) checkStuckFlag(fn *ssa.Function, flag busyFlag) {
	a := acquisition{}
	var example ssa.Instruction // code that clears the flag after a success
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if ret, ok := instr.(*ssa.Return); ok {
				if !returnsFailure(ret) {
					a.addRelease(ret, nil)
				}
				continue
			}
			if instr == flag.set || !clears(instr, flag.variable, 0) {
				continue
			}
			a.addRelease(instr, nil)
			if example == nil && !isAfterFailure(b) && engine.Reaches(flag.set, instr, never, nil) {
				example = instr
			}
		}
	}
	if example == nil {
		return
	}
	stuck, _, _ := a.searchLeak(flag.block, flag.start, nil, nil, func(_, _ *ssa.BasicBlock) bool { return false })
	if stuck == nil || !stuck.pos.IsValid() {
		return
	}
	name := flag.variable.Name()
	c.emit(fn, report.RuleStuckFlag, stuck.pos, engine.Frame(fn).RelString(c.pass.Pkg),
		"the flag "+name+" stays set after a failure",
		"the function returns after a failure and does not clear "+name+", so the operation can never start again; clear the flag in a defer statement",
		[]report.Evidence{
			{Pos: flag.set.Pos(), Label: "the function sets the flag here", Kind: report.StepConflict},
			{Pos: example.Pos(), Label: "the function clears the flag here after a success"},
			{Pos: stuck.pos, Label: "this return does not clear the flag", Kind: report.StepConflict},
		})
}

// returnsFailure reports whether ret runs only after a failure.
func returnsFailure(ret *ssa.Return) bool {
	if n := len(ret.Results); n > 0 && isError(ret.Results[n-1].Type()) {
		err := engine.ReturnedValue(ret, n-1)
		return !isNilConst(err) && (isNewError(err) || errorGlobal(err) != nil || isAfterFailure(ret.Block()))
	}
	return isAfterFailure(ret.Block())
}

// isAfterFailure reports whether an error is not nil each time that block b runs.
func isAfterFailure(b *ssa.BasicBlock) bool {
	failed := false
	engine.Conditions(b.Instrs[0], func(branch *ssa.If, holds bool) {
		f, ok := factOf(branch.Cond, holds)
		failed = failed || ok && f.isNilCheck() && !f.holds && isError(f.x.Type())
	})
	return failed
}
