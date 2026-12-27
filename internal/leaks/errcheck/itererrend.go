package errcheck

import (
	"go/types"
	"maps"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/outcome"
)

// This file tells what a function does after an early end of a loop over an iterator, if no code examines the error of the iterator. The
// caller does not see the failure if the function gives no error. An error at the end is not always sufficient:
//
//	for rows.Next() {
//		rows.Scan(&id)
//		l.ids = append(l.ids, id) // other code sees a part of the values
//	}
//	return errNotFound // code that compares this error continues as if the read had no failure

// ending is what a function does after an early end of a loop.
type ending struct {
	hides bool // the function gives no error, or other code possibly has a part of the values
	// ret gives the error that says something different from the failure. It is nil if there is no such statement.
	ret   *ssa.Return
	step  *outcome.Open // the step that can prevent a run to ret, or nil
	says  types.Object  // the package variable or the type of the error
	usage errorUsage
}

// endingOf examines each statement that a run can get to after an early end of the loop. If the query asks for only one row, an end after
// this row is not early.
func (it iteration) endingOf(c *inspect.Checker, fn *ssa.Function) (end ending) {
	if !it.blocks && it.useOf(c, fn, nil) == onlyLogged {
		return end
	}
	isSingle := it.asksForOne()
	if it.blocks || !isSingle && it.givesAway(c, fn) {
		return ending{hides: true}
	}
	body := it.next.Block().Succs[0]
	stops := func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && c.Prog.NeverReturns(call)
	}
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover {
			continue
		}
		step, found := c.Outcomes().WayPast(it.next, ret, stops, func(from, to *ssa.BasicBlock) bool { return from == it.next.Block() && to == body })
		if found && isSingle {
			_, found = c.Outcomes().WayTo(nil, ret, func(instr ssa.Instruction) bool { return instr == body.Instrs[0] || stops(instr) }, nil)
		}
		if !found {
			continue
		}
		if !returnsError(c, ret) {
			return ending{hides: true}
		}
		for _, says := range meaningsOf(engine.ReturnedValue(ret, len(ret.Results)-1), 0) {
			if usage := usageOf(c, says); usage.level > end.usage.level {
				end = ending{ret: ret, step: step, says: says, usage: usage}
			}
		}
	}
	return end
}

// givesAway reports whether other code possibly gets a value in the loop or after it. It does not examine if the value comes from the
// iterator.
func (it iteration) givesAway(c *inspect.Checker, fn *ssa.Function) bool {
	leaves := func(call *ssa.Call, _ int) bool { return !it.isOwnCall(&call.Call) && !keepsArguments(c, &call.Call) }
	isShared := func(v ssa.Value) bool {
		switch root := engine.ObjectRoot(v).(type) {
		case *ssa.Alloc, *ssa.MakeMap, *ssa.MakeSlice:
			return len(engine.CallEscapes(root, leaves)) > 0
		}
		return true
	}
	runs := maps.Clone(it.body)
	for work := it.next.Block().Succs[1:]; len(work) > 0; work = work[1:] {
		if b := work[0]; !runs[b] && b != it.from.Block() { // a new iterator
			runs[b], work = true, slices.Concat(work, b.Succs)
		}
	}
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if literal, ok := instr.(*ssa.MakeClosure); ok { // it can run later, and give the variables of the loop to other code
			return slices.ContainsFunc(literal.Bindings, it.changes)
		}
		if !runs[instr.Block()] {
			return false
		}
		switch x := instr.(type) {
		case *ssa.Store:
			return isShared(x.Addr)
		case *ssa.MapUpdate:
			return isShared(x.Map)
		case *ssa.MakeInterface: // an argument of Scan
			_, isAddress := x.X.Type().Underlying().(*types.Pointer)
			return isAddress && isShared(x.X)
		case *ssa.Send, *ssa.Select:
			return true
		case ssa.CallInstruction:
			return !keepsArguments(c, x.Common()) && !(it.isOwnCall(x.Common()) && getsOnlyLiterals(x))
		}
		return false
	})
}

// changes reports whether the loop possibly changes a variable that is not an error.
func (it iteration) changes(variable ssa.Value) bool {
	alloc, ok := variable.(*ssa.Alloc)
	return ok && !inspect.IsError(alloc.Type().Underlying().(*types.Pointer).Elem()) && slices.ContainsFunc(*alloc.Referrers(), func(ref ssa.Instruction) bool {
		return it.body[ref.Block()] && !engine.OnlyLoads(ref)
	})
}

// isOwnCall reports whether the call is a call of a method of the iterator, such as Scan.
func (it iteration) isOwnCall(call *ssa.CallCommon) bool {
	method, on := inspect.MethodCall(call)
	return method != "" && on != nil && iteratorFrom(on) == it.from
}

// getsOnlyLiterals reports whether each argument of a method is a part of the statement, so that givesAway examines it.
func getsOnlyLiterals(call ssa.CallInstruction) bool {
	args := call.Common().Args
	if !call.Common().IsInvoke() {
		args = args[1:]
	}
	return !slices.ContainsFunc(args, func(arg ssa.Value) bool {
		made, ok := arg.(ssa.Instruction)
		return !engine.IsNilConst(arg) && (!ok || made.Block() != call.Block())
	})
}

// keepsArguments reports whether the call does not give its arguments to other code. A message in a log is not data of the program.
func keepsArguments(c *inspect.Checker, call *ssa.CallCommon) bool {
	callee := engine.CalleeOf(call)
	isVariable := func(arg ssa.Value) bool { _, isConst := arg.(*ssa.Const); return !isConst }
	if _, ok := call.Value.(*ssa.Function); ok && !slices.ContainsFunc(call.Args, isVariable) {
		return true
	}
	return onlyComputes(call) || call.StaticCallee() != nil && c.Outcomes().IsPure(call.StaticCallee()) ||
		callee != nil && callee.Pkg() != nil && slices.Contains([]string{"log", "log/slog", "time"}, callee.Pkg().Path())
}

// returnsError reports whether the last result of ret is surely an error. A deferred function can change a named result.
func returnsError(c *inspect.Checker, ret *ssa.Return) bool {
	last := len(ret.Results) - 1
	if last < 0 || !inspect.IsError(ret.Results[last].Type()) || !c.Outcomes().NeverNil(engine.ReturnedValue(ret, last), ret) {
		return false
	}
	load, ok := ret.Results[last].(*ssa.UnOp)
	if !ok {
		return true
	}
	_, isLocal := load.X.(*ssa.Alloc)
	return !isLocal || literalsOnlyRead(load.X, true)
}
