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
	clears := c.flagClears()
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
				continue
			}
			for i, instr := range b.Instrs {
				// If a different function also clears the flag, it usually shows a state, such as an open connection.
				if flag, ok := busyFlagAt(b, i, instr); ok && len(clears[flag.variable]) == 1 && clears[flag.variable][engine.Frame(fn)] {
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
		cond, other := branch.Cond, branch.Block().Succs[0]
		if holds {
			other = branch.Block().Succs[1]
		}
		if not, ok := cond.(*ssa.UnOp); ok && not.Op == token.NOT {
			cond, holds = not.X, !holds
		}
		guarded = guarded || !holds && flagRead(cond) == flag && refuses(other, b)
	})
	return busyFlag{flag, instr, b, i + 1}, guarded
}

// refuses reports whether the code at busy, which runs if the flag is already set, leaves the function without the code
// after start. Otherwise, the function also works with the flag, and the flag is a part of its state.
func refuses(busy, start *ssa.BasicBlock) bool {
	reached := func(from *ssa.BasicBlock) map[*ssa.BasicBlock]bool {
		seen := map[*ssa.BasicBlock]bool{from: true}
		for work := []*ssa.BasicBlock{from}; len(work) > 0; work = work[1:] {
			for _, succ := range work[0].Succs {
				if !seen[succ] {
					seen[succ] = true
					work = append(work, succ)
				}
			}
		}
		return seen
	}
	after := reached(start)
	for b := range reached(busy) {
		if after[b] && len(b.Succs) > 0 {
			return false
		}
	}
	return true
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

// flagWrite returns the variable that instr sets, and its new value, if it is a bool or an atomic number. It ignores Add, because a counter is
// not a flag. The value is
// nil if it is not known.
func flagWrite(instr ssa.Instruction) (*types.Var, ssa.Value) {
	switch x := instr.(type) {
	case *ssa.Store:
		if isBasic(x.Val.Type(), types.IsBoolean) {
			return flagVariable(x.Addr), x.Val
		}
	case ssa.CallInstruction:
		for _, op := range []string{"Store", "Swap", "CompareAndSwap"} {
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

// flagClearer finds the code that can clear a flag.
type flagClearer struct {
	flag *types.Var
	seen map[*ssa.Function]bool // whether a function clears the flag
}

// clears reports whether instr can clear the flag, or calls or makes a function that can.
func (c flagClearer) clears(instr ssa.Instruction) bool {
	if written, value := flagWrite(instr); written == c.flag {
		return !isSet(value)
	}
	switch x := instr.(type) {
	case *ssa.MakeClosure:
		return c.clearsIn(x.Fn.(*ssa.Function))
	case ssa.CallInstruction:
		for _, arg := range x.Common().Args {
			if addr, ok := arg.(*ssa.FieldAddr); ok && flagVariable(addr) == c.flag {
				return atomicOperand(x.Common(), "Load") == nil
			}
		}
		return c.clearsIn(x.Common().StaticCallee())
	}
	return false
}

func (c flagClearer) clearsIn(fn *ssa.Function) bool {
	if fn == nil {
		return false
	}
	result, ok := c.seen[fn]
	if !ok {
		c.seen[fn] = false // for a function that calls itself
		result = slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool { return slices.ContainsFunc(b.Instrs, c.clears) })
		c.seen[fn] = result
	}
	return result
}

// flagClears returns the functions that clear each flag. A function literal counts for the function around it.
func (c *checker) flagClears() map[*types.Var]map[*ssa.Function]bool {
	out := map[*types.Var]map[*ssa.Function]bool{}
	for _, fn := range c.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if flag, value := flagWrite(instr); flag != nil && !isSet(value) {
					if out[flag] == nil {
						out[flag] = map[*ssa.Function]bool{}
					}
					out[flag][engine.Frame(fn)] = true
				}
			}
		}
	}
	return out
}

func (c *checker) checkStuckFlag(fn *ssa.Function, flag busyFlag) {
	a := acquisition{}
	clearer := flagClearer{flag.variable, map[*ssa.Function]bool{}}
	var example ssa.Instruction // code that clears the flag after a success
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if ret, ok := instr.(*ssa.Return); ok {
				if !returnsFailure(ret) {
					a.addRelease(ret, nil)
				}
				continue
			}
			if instr == flag.set || !clearer.clears(instr) {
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
		return !engine.IsNilConst(err) && (isNewError(err) || errorGlobal(err) != nil || isAfterFailure(ret.Block()))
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
