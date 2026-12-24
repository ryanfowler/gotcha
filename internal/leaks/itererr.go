package leaks

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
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
}

// checkIterations reports a loop over an iterator if no code examines the error of the
// iterator after the loop.
func (c *checker) checkIterations() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if it, ok := iterationOf(instr); ok && !it.isChecked() {
					c.reportIteration(fn, it)
				}
			}
		}
	}
}

// iterationOf returns the loop that has instr as its condition. It returns false if instr is
// a different instruction, or if the function did not get the iterator from a call.
func iterationOf(instr ssa.Instruction) (it iteration, ok bool) {
	next, ok := instr.(*ssa.Call)
	if !ok {
		return it, false
	}
	method, iterator := methodCall(&next.Call)
	if method != "Next" && method != "Scan" || !isBasic(next.Type(), types.IsBoolean) {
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
		it.stops = stopsScanner(it.from)
	}
	return it, it.stops != ""
}

// methodCall returns the name of the method that a call runs, and its receiver. It returns
// "" if the call runs something else.
func methodCall(call *ssa.CallCommon) (name string, on ssa.Value) {
	callee := calleeOf(call)
	if callee == nil || callee.Signature().Recv() == nil {
		return "", nil
	}
	return callee.Name(), receiverOf(call)
}

// stopsScanner tells what can stop the scanner that a call of bufio.NewScanner makes before
// the end of its data. It returns "" if the scanner does not read the output of a command or
// the body of a response.
func stopsScanner(made *ssa.Call) string {
	if callee := calleeOf(&made.Call); callee == nil || callee.FullName() != "bufio.NewScanner" {
		return ""
	}
	reader := engine.Origin(made.Call.Args[0])
	if change, ok := reader.(*ssa.ChangeInterface); ok {
		reader = engine.Origin(change.X)
	}
	switch x := reader.(type) {
	case *ssa.Extract:
		pipe, ok := x.Tuple.(*ssa.Call)
		if !ok || !isCmdMethod(&pipe.Call, "StdoutPipe", "StderrPipe") || setsBuffer(made) {
			return ""
		}
		return "Scan also gives false for a line of more than 64 KB, and the command then waits forever because no code reads the rest of its output"
	case *ssa.UnOp:
		field, ok := x.X.(*ssa.FieldAddr)
		if !ok || x.Op != token.MUL || pointee(field.X.Type()) != "net/http.Response" {
			return ""
		}
		if v, ok := engine.FieldVar(field); ok && v.Name() == "Body" {
			return "Scan also gives false if the connection fails, or for a line of more than 64 KB, and the function then uses only a part of the response"
		}
	}
	return ""
}

// setsBuffer reports whether the code changes the limit of a scanner.
func setsBuffer(scanner *ssa.Call) bool {
	return slices.ContainsFunc(*scanner.Referrers(), func(ref ssa.Instruction) bool {
		call, ok := ref.(*ssa.Call)
		if !ok {
			return false
		}
		method, on := methodCall(&call.Call)
		return method == "Buffer" && on == ssa.Value(scanner)
	})
}

// errorMethod returns the name of the method that gives the error of an iterator, or "".
func errorMethod(t types.Type) string {
	for _, name := range []string{"Err", "Error"} {
		m, _, _ := types.LookupFieldOrMethod(t, true, nil, name)
		if fn, ok := m.(*types.Func); ok && fn.Signature().Params().Len() == 0 && fn.Signature().Results().Len() == 1 &&
			isError(fn.Signature().Results().At(0).Type()) {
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
			if !ok || x.Op != token.MUL || !isEmbedded(field) {
				return nil
			}
			v = field.X
		default:
			return nil
		}
	}
	return nil
}

// isEmbedded reports whether an address is that of an embedded field.
func isEmbedded(field *ssa.FieldAddr) bool {
	v, ok := engine.FieldVar(field)
	return ok && v.Embedded()
}

// isChecked reports whether other code can examine the error after the loop.
func (it iteration) isChecked() bool {
	values := []ssa.Value{it.from}
	if it.from.Call.Signature().Results().Len() > 1 {
		values = values[:0]
		for _, ref := range *it.from.Referrers() {
			if x, ok := ref.(*ssa.Extract); ok && !isError(x.Type()) && errorMethod(x.Type()) != "" {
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
	if method, on := methodCall(call); method != "" && on == v {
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

func (c *checker) reportIteration(fn *ssa.Function, it iteration) {
	c.emit(fn, report.RuleIterationError, it.next.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the loop can end before the last value, and no code examines the error",
		fmt.Sprintf("%s; examine %s() after the loop", it.stops, it.check),
		[]report.Evidence{
			{Pos: it.from.Pos(), Label: "the function gets the iterator here"},
			{Pos: it.next.Pos(), Label: "an error also stops this loop", Kind: report.StepConflict},
		})
}
