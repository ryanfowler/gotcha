package errcheck

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// The method Next of a result set gives false at the end of the rows. It also gives false if
// the connection fails, or if the context ends. Only the method Err tells the difference:
//
//	for rows.Next() {
//		rows.Scan(&name)
//		names = append(names, name)
//	}
//	return names, nil // possibly not all the names
//
// The rule knows each iterator with the methods Next and Err, such as those of database/sql,
// pgx, ClickHouse, MongoDB, and Redis.
//
// A bufio.Scanner also stops at a line that is longer than its limit, 64 KB by default. The
// rule knows a scanner that reads the output of a command, or the body of a response. A
// command then waits forever, because no code reads the rest of its output.

// iteration is a loop over all the values of an iterator.
type iteration struct {
	next *ssa.Call // the condition of the loop
	from *ssa.Call // the call that gave the iterator
	body map[*ssa.BasicBlock]bool
	// check is the name of the method that gives the error.
	check string
	// stops tells what else than the end of the values stops the loop.
	stops string
	// assumes is the assumption about stops, or "" for the assumption of the rule.
	assumes string
	// blocks reports that a command waits forever after an early end of the loop, whatever the function returns.
	blocks bool
}

// CheckIterations reports a loop over an iterator if no code examines the error of the
// iterator after the loop.
func CheckIterations(c *inspect.Checker) {
	c.EachInstr(func(fn *ssa.Function, instr ssa.Instruction) {
		if it, ok := iterationOf(instr); ok && !it.isChecked() && it.canHide(c, fn) {
			reportIteration(c, fn, it)
		}
	})
}

// iterationOf returns the loop that has instr as its condition. It returns false if instr is
// a different instruction, or if the function did not get the iterator from a call.
func iterationOf(instr ssa.Instruction) (it iteration, ok bool) {
	next, ok := instr.(*ssa.Call)
	if !ok {
		return it, false
	}
	method, iterator := inspect.MethodCall(&next.Call)
	if method != "Next" && method != "Scan" || !inspect.IsBasic(next.Type(), types.IsBoolean) {
		return it, false
	}
	it.next, it.check = next, errorMethod(iterator.Type())
	it.stops = "Next also gives false if the read fails or its context ends, and the function then uses only a part of the result"
	branch, ok := next.Block().Instrs[len(next.Block().Instrs)-1].(*ssa.If)
	if it.check == "" || !ok || branch.Cond != ssa.Value(next) {
		return it, false
	}
	var back []*ssa.BasicBlock
	it.body, back = engine.NaturalLoop(next.Block())
	if len(back) == 0 || it.body[next.Block().Succs[1]] {
		return it, false
	}
	it.from = iteratorFrom(iterator)
	if it.from == nil {
		return it, false
	}
	if method == "Scan" {
		it.stopsScanner()
	} else if failingRows.HasFunc(engine.CalleeOf(&next.Call)) {
		it.assumes = "The function needs all the rows."
	}
	return it, it.stops != ""
}

// stopsScanner sets what can stop a scanner before the end of its data. It sets "" if no call of bufio.NewScanner made the
// scanner, or if the scanner does not read the output of a command or the body of a response.
func (it *iteration) stopsScanner() {
	it.stops = ""
	made := it.from
	if callee := engine.CalleeOf(&made.Call); !engine.FuncIs(callee, "bufio.NewScanner") {
		return
	}
	reader := engine.Origin(made.Call.Args[0])
	if change, ok := reader.(*ssa.ChangeInterface); ok {
		reader = engine.Origin(change.X)
	}
	switch x := reader.(type) {
	case *ssa.Extract:
		pipe, ok := x.Tuple.(*ssa.Call)
		if !ok || !inspect.IsCmdMethod(&pipe.Call, "StdoutPipe", "StderrPipe") || !it.hasLimit() || it.readsLater(x, make(map[ssa.Value]bool)) {
			return
		}
		it.stops = "Scan also gives false for a line of more than 64 KB, and the command then waits forever because no code reads the rest of its output"
		it.assumes = "The command can write a line of more than 64 KB."
		it.blocks = true
	case *ssa.UnOp:
		field, ok := x.X.(*ssa.FieldAddr)
		if !ok || x.Op != token.MUL || !engine.PointsTo(field.X.Type(), "net/http.Response") {
			return
		}
		if v, ok := engine.FieldVar(field); !ok || v.Name() != "Body" {
			return
		}
		line := ""
		it.assumes = "The connection can fail while the loop reads the response."
		if it.hasLimit() {
			line = ", or for a line of more than 64 KB"
			it.assumes = "The connection can fail while the loop reads the response, or the response can have a line of more than 64 KB."
		}
		it.stops = "Scan also gives false if the connection fails" + line + ", and the function then uses only a part of the response"
	}
}

// hasLimit reports whether a line of more than 64 KB possibly stops the scanner of the loop. The code can change this limit, or can
// ask for parts that always have only some bytes.
func (it iteration) hasLimit() bool {
	return !slices.ContainsFunc(*it.from.Referrers(), func(ref ssa.Instruction) bool {
		call, ok := ref.(*ssa.Call)
		if !ok || !engine.Dominates(call, it.next) {
			return false
		}
		method, on := inspect.MethodCall(&call.Call)
		return on == ssa.Value(it.from) && (method == "Buffer" ||
			method == "Split" && engine.SSAFuncIs(engine.FuncValue(engine.Origin(call.Call.Args[1])), "bufio.ScanBytes", "bufio.ScanRunes"))
	})
}

// readsLater reports whether other code possibly reads the output pipe of a command after the loop, as
// io.Copy(io.Discard, pipe) does. The command then does not wait forever.
func (it iteration) readsLater(pipe ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[pipe] {
		return false
	}
	seen[pipe] = true
	return slices.ContainsFunc(*pipe.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case ssa.CallInstruction:
			if method, on := inspect.MethodCall(x.Common()); method == "Close" && on == pipe || x == ssa.CallInstruction(it.from) {
				return false
			}
			if _, deferred := x.(*ssa.Defer); deferred {
				return false // it runs after the wait for the command
			}
			_, isCall := x.(*ssa.Call)
			return !isCall || x.Parent() != it.next.Parent() || engine.MayPrecede(it.next, x, it.from)
		case *ssa.MakeClosure:
			for i, bound := range x.Bindings {
				if bound == pipe && it.readsLater(x.Fn.(*ssa.Function).FreeVars[i], seen) {
					return true
				}
			}
			return false
		case *ssa.Store:
			variable, ok := x.Addr.(*ssa.Alloc)
			return ok && x.Val == pipe && it.readsLater(variable, seen)
		case *ssa.UnOp, *ssa.Phi, *ssa.MakeInterface, *ssa.ChangeInterface:
			return it.readsLater(x.(ssa.Value), seen)
		}
		return false
	})
}

// errorMethod returns the name of the method that gives the error of an iterator, or "".
func errorMethod(t types.Type) string {
	for _, name := range []string{"Err", "Error"} {
		m, _, _ := types.LookupFieldOrMethod(t, true, nil, name)
		if fn, ok := m.(*types.Func); ok && fn.Signature().Params().Len() == 0 && fn.Signature().Results().Len() == 1 &&
			inspect.IsError(fn.Signature().Results().At(0).Type()) {
			return name
		}
	}
	return ""
}

// iteratorFrom returns the call that gave the value v, or the struct that embeds v. It returns nil
// if v comes from a parameter, a field, or more than one call.
func iteratorFrom(v ssa.Value) *ssa.Call {
	for range engine.MaxSteps {
		switch x := engine.Origin(v).(type) {
		case *ssa.Call:
			return x
		case *ssa.Extract:
			v = x.Tuple
		case *ssa.UnOp:
			field, ok := x.X.(*ssa.FieldAddr)
			if !ok || x.Op != token.MUL || !inspect.IsEmbedded(field) {
				return nil
			}
			v = field.X
		default:
			return nil
		}
	}
	return nil
}

// isChecked reports whether other code can examine the error after the loop.
func (it iteration) isChecked() bool {
	values := []ssa.Value{it.from}
	if it.from.Call.Signature().Results().Len() > 1 {
		values = values[:0]
		for _, ref := range *it.from.Referrers() {
			if x, ok := ref.(*ssa.Extract); ok && !inspect.IsError(x.Type()) && errorMethod(x.Type()) != "" {
				values = append(values, x)
			}
		}
	}
	seen := make(map[ssa.Value]bool)
	return slices.ContainsFunc(values, func(v ssa.Value) bool { return it.examines(v, seen) })
}

// examines reports whether code that uses v, which holds the iterator, can examine the error
// after the loop. A call before the loop, or in the loop, runs before the end of the values,
// and does not see it.
func (it iteration) examines(v ssa.Value, seen map[ssa.Value]bool) bool {
	if v == nil || v.Referrers() == nil || seen[v] {
		return false
	}
	seen[v] = true
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		if call, ok := ref.(*ssa.Call); ok && call.Parent() == it.next.Parent() &&
			(it.body[call.Block()] || !engine.MayPrecede(it.next, call, it.from)) {
			return false
		}
		switch x := ref.(type) {
		case ssa.CallInstruction:
			return it.examinesInCall(x.Common(), v, seen)
		case *ssa.MakeClosure:
			lit := x.Fn.(*ssa.Function)
			for i, bound := range x.Bindings {
				if bound == v && it.examines(lit.FreeVars[i], seen) {
					return true
				}
			}
			return false
		case *ssa.Store:
			if x.Val != v {
				return false
			}
			cell, ok := x.Addr.(*ssa.Alloc)
			return !ok || it.examines(cell, seen)
		case *ssa.UnOp, *ssa.FieldAddr, *ssa.Phi, *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.ChangeType:
			return it.examines(x.(ssa.Value), seen)
		case *ssa.BinOp, *ssa.DebugRef:
			return false
		}
		return true // the code gives the iterator away
	})
}

// examinesInCall reports whether a call that gets the iterator v can examine its error.
func (it iteration) examinesInCall(call *ssa.CallCommon, v ssa.Value, seen map[ssa.Value]bool) bool {
	if method, on := inspect.MethodCall(call); method != "" && on == v {
		return method == it.check
	}
	callee := call.StaticCallee()
	for i, arg := range call.Args {
		if arg != v || errorMethod(arg.Type()) == "" {
			continue
		}
		if callee == nil || i >= len(callee.Params) || len(callee.Blocks) == 0 || it.examines(callee.Params[i], seen) {
			return true
		}
	}
	return false
}

// canHide reports whether the caller possibly takes the result after an early end of the loop as a success. It does not if each run after
// this end returns an error, or stops:
//
//	for rows.Next() {
//		rows.Scan(&oldest)
//		found = true
//	}
//	if !found {
//		return 0, errNoRow // also after a failure of the read
//	}
//	return oldest, nil
//
// Here, an early end after the first row gives a success. But if the query asks for only one row, an end after this row is not early.
func (it iteration) canHide(c *inspect.Checker, fn *ssa.Function) bool {
	if it.blocks {
		return true
	}
	body := it.next.Block().Succs[0]
	stops := func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && c.Prog.NeverReturns(call)
	}
	isSingle := it.asksForOne()
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover || returnsError(c, ret) {
			return false
		}
		_, found := c.Outcomes().WayPast(it.next, ret, stops, func(from, to *ssa.BasicBlock) bool { return from == it.next.Block() && to == body })
		if found && isSingle {
			_, found = c.Outcomes().WayTo(nil, ret, func(instr ssa.Instruction) bool { return instr == body.Instrs[0] || stops(instr) }, nil)
		}
		return found
	})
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

// asksForOne reports whether the iterator has the rows of a query that asks for at most one row: its text ends with LIMIT 1. The method
// that runs the query must be of the package of the iterator, because a different function possibly changes the text.
func (it iteration) asksForOne() bool {
	next, query := engine.CalleeOf(&it.next.Call), engine.CalleeOf(&it.from.Call)
	if !failingRows.HasFunc(next) || query == nil || query.Pkg() != next.Pkg() {
		return false
	}
	return slices.ContainsFunc(it.from.Call.Args, func(arg ssa.Value) bool {
		text, ok := inspect.StringConst(arg)
		text = strings.TrimSuffix(strings.TrimSpace(text), ";")
		if !ok || strings.Contains(text, ";") || strings.Contains(text, "--") || strings.Contains(text, "#") || strings.Contains(text, "/*") {
			return false // more than one query, or a comment
		}
		words := strings.Fields(text)
		return len(words) > 2 && strings.EqualFold(words[len(words)-2], "LIMIT") && words[len(words)-1] == "1"
	})
}

func reportIteration(c *inspect.Checker, fn *ssa.Function, it iteration) {
	evidence := []report.Evidence{
		{Pos: it.from.Pos(), Label: "the function gets the iterator here"},
		{Pos: it.next.Pos(), Label: "an error also stops this loop", Kind: report.StepConflict},
	}
	hidden, open := it.hidesFailure(c, fn)
	if hidden != nil {
		evidence = append(evidence, report.Evidence{Pos: hidden.Pos(), Label: "the function gives no error here after the failure"})
	}
	f := c.Emit(fn, report.RuleIterationError, it.next.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the loop can end before the last value, and no code examines the error",
		fmt.Sprintf("%s; examine %s() after the loop", it.stops, it.check), evidence)
	switch {
	case f == nil:
	case hidden != nil:
		f.Confirm()
	case open != nil:
		f.Confirm(outcome.Doubt(c.Pass.Fset, open))
	case it.assumes != "":
		f.Confirm(it.assumes)
	}
}

// failingRows has the iterators whose method Next gives false if the connection fails. The error of a row is only in Err.
var failingRows = engine.NewFuncSet(map[string]string{
	"(*database/sql.Rows)": "Next",
	"(github.com/jackc/pgx/v4.Rows) (github.com/jackc/pgx/v5.Rows)": "Next",
})

// hidesFailure returns a return statement without an error, if a run surely gets there after a failure of the iterator. If
// possibly no run gets there, hidden is nil, and open is the step that can prevent this. Both are nil if there is no such
// statement, or if the package of the iterator does not tell how it fails.
func (it iteration) hidesFailure(c *inspect.Checker, fn *ssa.Function) (hidden *ssa.Return, open *outcome.Open) {
	last := fn.Signature.Results().Len() - 1
	if last < 0 || !inspect.IsError(fn.Signature.Results().At(last).Type()) || !failingRows.HasFunc(engine.CalleeOf(&it.next.Call)) {
		return nil, nil
	}
	body := it.next.Block().Succs[0]
	kept := it.keptErrors(fn)
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover || !returnsNil(ret, last) {
			continue
		}
		step, found := c.Outcomes().WayPast(it.next, ret, nil, func(from, to *ssa.BasicBlock) bool { return from == it.next.Block() && to == body })
		if found && step != nil {
			// A different run has no other failure, so the variables that keep an error stay nil.
			other, found := c.Outcomes().WayTo(it.next, ret, func(instr ssa.Instruction) bool {
				return instr == body.Instrs[0] || kept.assigns[instr]
			}, func(branch *ssa.If, holds bool) bool {
				return branch.Block() == it.next.Block() && !holds || kept.isNil(branch, holds)
			})
			if found && other == nil {
				step = nil
			}
		}
		if found && step == nil {
			return ret, nil
		}
		if open == nil {
			open = step
		}
	}
	return nil, open
}

// returnsNil reports whether ret surely gives nil as result i. A deferred function can change a named result.
func returnsNil(ret *ssa.Return, i int) bool {
	if !engine.IsNilConst(engine.ReturnedValue(ret, i)) {
		return false
	}
	load, ok := ret.Results[i].(*ssa.UnOp)
	return !ok || literalsOnlyRead(load.X, true)
}

// literalsOnlyRead reports whether the function literals that get the address of a variable only read it. The function that declares the
// variable can also assign it.
func literalsOnlyRead(variable ssa.Value, declares bool) bool {
	return !slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.UnOp, *ssa.DebugRef:
			return false
		case *ssa.Store:
			return !declares || x.Addr != variable
		case *ssa.MakeClosure:
			for i, bound := range x.Bindings {
				if bound == variable && !literalsOnlyRead(x.Fn.(*ssa.Function).FreeVars[i], false) {
					return true
				}
			}
			return false
		}
		return true
	})
}

// keptErrors has the variables that keep an error of the code after a loop, such as last here:
//
//	var last error
//	for _, name := range names {
//		if err := remove(name); err != nil {
//			last = err
//		}
//	}
//	if last != nil {
//		return last
//	}
//
// Such a variable is nil in a run that does not run the instructions assigns.
type keptErrors struct {
	assigns map[ssa.Instruction]bool // the last instructions of the blocks that assign an error
	whenNil map[*ssa.If]bool         // the result of a branch if its variable is nil
}

func (k keptErrors) isNil(branch *ssa.If, holds bool) bool {
	result, ok := k.whenNil[branch]
	return ok && result == holds
}

// keptErrors returns the variables that are nil when the loop starts.
func (it iteration) keptErrors(fn *ssa.Function) keptErrors {
	kept := keptErrors{make(map[ssa.Instruction]bool), make(map[*ssa.If]bool)}
	for _, b := range fn.Blocks {
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		cond, holds := engine.PeelNot(branch.Cond, true)
		test, ok := cond.(*ssa.BinOp)
		if !ok || test.Op != token.EQL && test.Op != token.NEQ || !engine.IsNilConst(test.Y) || !inspect.IsError(test.X.Type()) {
			continue
		}
		variable, ok := test.X.(*ssa.Phi)
		if !ok {
			continue
		}
		if assigns, ok := it.assignsLater(variable, make(map[*ssa.Phi]bool)); ok {
			kept.whenNil[branch] = holds == (test.Op == token.EQL)
			for _, instr := range assigns {
				kept.assigns[instr] = true
			}
		}
	}
	return kept
}

// assignsLater returns the last instruction of each block that gives variable a value that is possibly not nil. ok is false if such a
// block can run before the loop, or if it does more than this step.
func (it iteration) assignsLater(variable *ssa.Phi, seen map[*ssa.Phi]bool) (assigns []ssa.Instruction, ok bool) {
	if seen[variable] {
		return nil, true
	}
	seen[variable] = true
	for i, value := range variable.Edges {
		if engine.IsNilConst(value) {
			continue
		}
		if inner, isPhi := value.(*ssa.Phi); isPhi {
			more, ok := it.assignsLater(inner, seen)
			if !ok {
				return nil, false
			}
			assigns = append(assigns, more...)
			continue
		}
		from := variable.Block().Preds[i]
		jump, single := from.Instrs[len(from.Instrs)-1].(*ssa.Jump)
		if !single || engine.MayPrecede(jump, it.next, nil) {
			return nil, false
		}
		assigns = append(assigns, jump)
	}
	return assigns, true
}
