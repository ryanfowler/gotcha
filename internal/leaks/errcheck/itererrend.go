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
		if len(ret.Results) > 0 && it.isCommitError(engine.ReturnedValue(ret, len(ret.Results)-1)) {
			continue
		}
		step, found := c.Outcomes().WayPast(it.next, ret, stops, func(from, to *ssa.BasicBlock) bool {
			check, ok := inspect.FactAfter(from, to)
			return from == it.next.Block() && to == body || ok && check.IsNilCheck() && check.Holds && it.isCommitError(engine.LastValue(check.X))
		})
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

// pgxTxs are the transactions of pgx.
var pgxTxs = []string{"github.com/jackc/pgx/v4.Tx", "github.com/jackc/pgx/v5.Tx", "github.com/jackc/pgx/v4/pgxpool.Tx", "github.com/jackc/pgx/v5/pgxpool.Tx"}

// abortedBy returns the transaction of pgx whose method Query gave the rows, or nil if its Commit can succeed after an early end of the loop.
// If Next gets an error, pgx closed the connection, or the server aborted the transaction. Commit then gives an error too:
//
//	for rows.Next() {
//		if err := rows.Scan(&id); err != nil {
//			return err
//		}
//		ids = append(ids, id)
//	}
//	if err := tx.Commit(ctx); err != nil {
//		return err
//	}
//
// This is not so for an error of Query or of Scan, for example about the type of a value: the server knows nothing about it. The code must thus
// examine these errors. A package such as database/sql leaves the answer to its drivers.
func (it iteration) abortedBy(c *inspect.Checker) ssa.Value {
	method, tx := inspect.MethodCall(&it.from.Call)
	if method != "Query" || !inspect.TypeIs(tx.Type(), pgxTxs...) || !nilSince(errorOf(it.from), it.next.Block()) {
		return nil
	}
	hidesOther := func(instr ssa.Instruction) bool {
		if !it.body[instr.Block()] {
			return false
		}
		switch x := instr.(type) {
		case *ssa.MakeClosure:
			return true
		case *ssa.DebugRef:
			return false
		case *ssa.Call:
			if it.isOwnCall(&x.Call) {
				return x != it.next && x.Call.Signature().Results().Len() > 0 && continuesAfter(c, x, it.next)
			}
		}
		return slices.ContainsFunc(instr.Operands(nil), func(v *ssa.Value) bool { // the code gives the rows to a function
			return *v != nil && !inspect.IsError((*v).Type()) && iteratorFrom(*v) == it.from
		})
	}
	if engine.AnyInstr(it.next.Parent(), hidesOther) {
		return nil
	}
	return engine.Origin(tx)
}

// continuesAfter reports whether a run possibly gets from call to the instruction next, or to a statement that gives no error, if call gives an
// error.
func continuesAfter(c *inspect.Checker, call, next *ssa.Call) bool {
	way := outcome.Way{Start: outcome.After(call), NotNil: []ssa.Value{errorOf(call)}}
	return outcome.Walk(c.Outcomes(), way, struct{}{}, outcome.Steps[struct{}]{Visit: func(instr ssa.Instruction, at struct{}) (struct{}, outcome.Verdict) {
		if ret, ok := instr.(*ssa.Return); instr == next || ok && !returnsError(c, ret) {
			return at, outcome.Occurs
		}
		return at, outcome.Continues
	}}) != nil
}

// isInTx reports whether the call is a method of the transaction tx. After an early end of the loop, the database keeps nothing of it.
func (it iteration) isInTx(call *ssa.CallCommon) bool {
	method, on := inspect.MethodCall(call)
	return it.tx != nil && method != "" && inspect.SameOrigin(engine.Origin(on), it.tx)
}

// isCommitError reports whether v is the error of a Commit of the transaction tx.
func (it iteration) isCommitError(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	return ok && it.isInTx(&call.Call) && engine.CalleeOf(&call.Call).Name() == "Commit"
}

// givesAway reports whether other code possibly gets a value in the loop or after it. It does not examine if the value comes from the
// iterator.
func (it iteration) givesAway(c *inspect.Checker, fn *ssa.Function) bool {
	leaves := func(call *ssa.Call, _ int) bool {
		return !it.isOwnCall(&call.Call) && !it.isInTx(&call.Call) && !keepsArguments(c, &call.Call)
	}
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
			return !keepsArguments(c, x.Common()) && !it.isInTx(x.Common()) && !(it.isOwnCall(x.Common()) && getsOnlyLiterals(x))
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

// returnsError reports whether the last result of ret is surely an error.
func returnsError(c *inspect.Checker, ret *ssa.Return) bool {
	last := len(ret.Results) - 1
	return last >= 0 && inspect.IsError(ret.Results[last].Type()) && c.Outcomes().NeverNil(engine.ReturnedValue(ret, last), ret) && isFinal(ret.Results[last])
}
