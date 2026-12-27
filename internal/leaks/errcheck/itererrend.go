package errcheck

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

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
	// hides is true if the function gives no error, or if other code already has a part of the values.
	hides bool
	// ret gives the error that says something different from the failure. It is nil if there is no such statement.
	ret   *ssa.Return
	step  *outcome.Open // the step that can prevent a run to ret, or nil
	says  types.Object  // the package variable or the type of the error
	usage errorUsage
}

// endingOf examines each statement that a run can get to after an early end of the loop. If the query asks for only one row, an end after
// this row is not early.
func (it iteration) endingOf(c *inspect.Checker, fn *ssa.Function) ending {
	if it.blocks {
		return ending{hides: true}
	}
	body := it.next.Block().Succs[0]
	stops := func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && c.Prog.NeverReturns(call)
	}
	isSingle := it.asksForOne()
	var end ending
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover {
			continue
		}
		step, found := c.Outcomes().WayPast(it.next, ret, stops, func(from, to *ssa.BasicBlock) bool { return from == it.next.Block() && to == body })
		if found && isSingle {
			_, found = c.Outcomes().WayTo(nil, ret, func(instr ssa.Instruction) bool { return instr == body.Instrs[0] || stops(instr) }, nil)
		}
		switch {
		case !found:
		case !returnsError(c, ret):
			return ending{hides: true}
		default:
			for _, says := range meaningsOf(engine.ReturnedValue(ret, len(ret.Results)-1), 0) {
				if usage := usageOf(c, says); usage.level > end.usage.level {
					end = ending{ret: ret, step: step, says: says, usage: usage}
				}
			}
		}
	}
	if !isSingle && it.givesAway(c, fn) {
		return ending{hides: true}
	}
	return end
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

const maxMeaningDepth = 4 // errors that contain each other, and functions that make them

// meaningsOf returns the package variables and the types that code can use to find out what the error err is. An error that errors.New or
// fmt.Errorf makes in the function has none, except for the errors that it contains.
func meaningsOf(err ssa.Value, depth int) (meanings []types.Object) {
	if depth > maxMeaningDepth {
		return nil
	}
	add := func(values ...ssa.Value) {
		for _, v := range values {
			meanings = append(meanings, meaningsOf(v, depth+1)...)
		}
	}
	switch x := err.(type) {
	case *ssa.UnOp:
		switch from := x.X.(type) {
		case *ssa.Global:
			return []types.Object{from.Object()}
		case *ssa.Alloc:
			for _, ref := range *from.Referrers() {
				if store, ok := ref.(*ssa.Store); ok && store.Addr == from {
					add(store.Val)
				}
			}
		}
	case *ssa.MakeInterface:
		if load, ok := x.X.(*ssa.UnOp); ok {
			if global, ok := load.X.(*ssa.Global); ok {
				return []types.Object{global.Object()}
			}
		}
		if name := errorTypeName(x.X.Type()); name != nil {
			return []types.Object{name}
		}
	case *ssa.ChangeInterface:
		add(x.X)
	case *ssa.Phi:
		add(x.Edges...)
	case *ssa.Call:
		if engine.SSAFuncIs(x.Call.StaticCallee(), "fmt.Errorf") {
			if format, ok := inspect.StringConst(x.Call.Args[0]); ok && !strings.Contains(format, "%w") {
				return nil
			}
		}
		for _, arg := range inspect.ArgsOf(&x.Call) {
			if types.Implements(arg.Type(), errorInterface) {
				add(arg)
			}
		}
		if callee := x.Call.StaticCallee(); callee != nil && callee.Signature.Results().Len() == 1 {
			for _, b := range callee.Blocks {
				if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && b != callee.Recover {
					add(engine.ReturnedValue(ret, 0))
				}
			}
		}
	}
	return meanings
}

var errorInterface = types.Universe.Lookup("error").Type().Underlying().(*types.Interface)

// errorTypeName returns the name of the type t or *t if it is an error, or nil.
func errorTypeName(t types.Type) types.Object {
	if !types.Implements(t, errorInterface) {
		return nil
	}
	if pointer, ok := types.Unalias(t).(*types.Pointer); ok {
		t = pointer.Elem()
	}
	if named, ok := types.Unalias(t).(*types.Named); ok && !types.IsInterface(named) {
		return named.Origin().Obj()
	}
	return nil
}

// errorUsage tells if code does something different for an error.
type errorUsage struct {
	level usageLevel
	at    token.Pos // the comparison, or NoPos
}

type usageLevel int

const (
	neverCompared    usageLevel = iota
	possiblyCompared            // by a different package, or through a table
	compared
)

// errorUsages has the usage of each package variable and each type that the code of the package examines.
type errorUsages map[types.Object]errorUsage

func usageOf(c *inspect.Checker, says types.Object) errorUsage {
	usage := inspect.Memo(c, func() errorUsages { return findErrorUsages(c) })[says]
	isVisible := says.Exported() && (says.Pkg() != c.Pass.Pkg || says.Pkg().Name() != "main")
	if usage.level == neverCompared && isVisible {
		usage.level = possiblyCompared
	}
	return usage
}

// findErrorUsages examines all the code of the package apart from its tests, which do not continue after an error.
func findErrorUsages(c *inspect.Checker) errorUsages {
	usages := make(errorUsages)
	add := func(v ssa.Value, level usageLevel, at token.Pos) {
		for _, says := range meaningsOf(v, maxMeaningDepth) {
			if usages[says].level < level {
				usages[says] = errorUsage{level, at}
			}
		}
	}
	addType := func(t types.Type, at token.Pos) {
		if name := errorTypeName(t); name != nil {
			usages[name] = errorUsage{compared, at}
		}
	}
	for _, fn := range c.FuncsAndInit() {
		if c.Skip(fn.Pos()) {
			continue
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.BinOp:
				if x.Op == token.EQL || x.Op == token.NEQ {
					if !engine.IsNilConst(x.X) && !engine.IsNilConst(x.Y) {
						add(x.X, compared, x.Pos())
						add(x.Y, compared, x.Pos())
					}
				}
			case *ssa.TypeAssert:
				addType(x.AssertedType, x.Pos())
			case *ssa.Call:
				results := x.Call.Signature().Results()
				if results.Len() == 0 || !inspect.IsBasic(results.At(results.Len()-1).Type(), types.IsBoolean) {
					return false
				}
				// A question about an error, such as errors.Is(err, errNotFound), errors.As(err, &target), or a function of the package.
				for _, arg := range inspect.ArgsOf(&x.Call) {
					add(arg, compared, x.Pos())
					if target, ok := arg.Type().Underlying().(*types.Pointer); ok {
						addType(target.Elem(), x.Pos())
					}
				}
				if results.Len() == 2 { // errors.AsType[*notFoundError](err)
					addType(results.At(0).Type(), x.Pos())
				}
			case *ssa.MapUpdate:
				add(x.Key, possiblyCompared, token.NoPos)
				add(x.Value, possiblyCompared, token.NoPos)
			case *ssa.Store:
				if !isArgument(x.Addr) {
					add(x.Val, possiblyCompared, token.NoPos)
				}
			}
			return false
		})
	}
	return usages
}

// isArgument reports whether addr is the place of a result or of an argument, and not of a table or a field.
func isArgument(addr ssa.Value) bool {
	if element, ok := addr.(*ssa.IndexAddr); ok {
		array, ok := element.X.(*ssa.Alloc)
		return ok && array.Comment == "varargs"
	}
	_, isVariable := addr.(*ssa.Alloc)
	return isVariable
}

// givesAway reports whether other code possibly sees a value of the loop, also if the function then returns an error: the function stores
// it in a place that it did not make, sends it, or calls a function with it.
func (it iteration) givesAway(c *inspect.Checker, fn *ssa.Function) bool {
	after := it.blocksAfter()
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		inLoop := it.body[b]
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			if literal, ok := instr.(*ssa.MakeClosure); ok { // it can run later
				return slices.ContainsFunc(literal.Bindings, it.isFromLoop)
			}
			return (inLoop || after[b]) && it.givesAwayAt(c, instr)
		})
	})
}

// blocksAfter returns the blocks that a run can get to after the end of the loop, for the same iterator.
func (it iteration) blocksAfter() map[*ssa.BasicBlock]bool {
	after := make(map[*ssa.BasicBlock]bool)
	work := []*ssa.BasicBlock{it.next.Block().Succs[1]}
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if !after[b] && b != it.from.Block() {
			after[b] = true
			work = append(work, b.Succs...)
		}
	}
	return after
}

func (it iteration) givesAwayAt(c *inspect.Checker, instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Store:
		return it.isFromLoop(x.Val) && !it.isPrivate(c, x.Addr)
	case *ssa.MapUpdate:
		return (it.isFromLoop(x.Key) || it.isFromLoop(x.Value)) && !it.isPrivate(c, x.Map)
	case *ssa.Send:
		return it.isFromLoop(x.X)
	case *ssa.Select:
		return slices.ContainsFunc(x.States, func(s *ssa.SelectState) bool { return s.Send != nil && it.isFromLoop(s.Send) })
	case ssa.CallInstruction:
		call := x.Common()
		if it.isOwnCall(call) {
			return !it.fillsPrivate(c, call)
		}
		if builtin, ok := call.Value.(*ssa.Builtin); ok {
			changes := slices.Contains([]string{"copy", "delete", "clear"}, builtin.Name())
			return changes && slices.ContainsFunc(call.Args, it.isFromLoop) && !it.isPrivate(c, call.Args[0])
		}
		return !keepsArguments(c, call) && (it.isFromLoop(call.Value) || slices.ContainsFunc(call.Args, it.isFromLoop))
	}
	return false
}

// isOwnCall reports whether the call is a call of a method of the iterator, such as Scan.
func (it iteration) isOwnCall(call *ssa.CallCommon) bool {
	method, on := inspect.MethodCall(call)
	return method != "" && on != nil && iteratorFrom(on) == it.from
}

// fillsPrivate reports whether a method of the iterator gets only the addresses of variables that no other code sees.
func (it iteration) fillsPrivate(c *inspect.Checker, call *ssa.CallCommon) bool {
	args := inspect.ArgsOf(call)
	if call.Signature().Variadic() {
		list, ok := call.Args[len(call.Args)-1].(*ssa.Slice)
		if !ok || inspect.ElementsOf(list) == nil {
			return engine.IsNilConst(call.Args[len(call.Args)-1])
		}
	}
	return !slices.ContainsFunc(args, func(arg ssa.Value) bool {
		_, isAddress := arg.Type().Underlying().(*types.Pointer)
		return isAddress && arg != call.Args[0] && !it.isPrivate(c, arg)
	})
}

// keepsArguments reports whether the call does not give its arguments to other code. A message in a log is not data of the program.
func keepsArguments(c *inspect.Checker, call *ssa.CallCommon) bool {
	if onlyComputes(call) {
		return true
	}
	if callee := engine.CalleeOf(call); callee != nil && callee.Pkg() != nil {
		switch callee.Pkg().Path() {
		case "log", "log/slog", "time":
			return true
		}
	}
	return call.StaticCallee() != nil && c.Outcomes().IsPure(call.StaticCallee())
}

// isFromLoop reports whether v possibly depends on the values that the iterator gave. An error is not such a value.
func (it iteration) isFromLoop(v ssa.Value) bool {
	return it.dependsOnLoop(v, make(map[ssa.Value]bool))
}

func (it iteration) dependsOnLoop(v ssa.Value, seen map[ssa.Value]bool) bool {
	if v == nil || seen[v] || inspect.IsError(v.Type()) {
		return false
	}
	seen[v] = true
	if variable, ok := v.(*ssa.Alloc); ok {
		return it.getsLoopValue(variable, seen)
	}
	instr, ok := v.(ssa.Instruction)
	if !ok {
		return false
	}
	if _, isConst := v.(*ssa.Const); isConst {
		return false
	}
	if it.body[instr.Block()] {
		return !it.isConstant(v, make(map[ssa.Value]bool))
	}
	return slices.ContainsFunc(instr.Operands(nil), func(operand *ssa.Value) bool { return *operand != nil && it.dependsOnLoop(*operand, seen) })
}

// isConstant reports whether v, which the code calculates in the loop, is the address or a copy of a value from before the loop.
func (it iteration) isConstant(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return true
	}
	seen[v] = true
	switch x := v.(type) {
	case *ssa.Const, *ssa.Parameter, *ssa.Global, *ssa.Function, *ssa.Builtin:
		return true
	case *ssa.MakeInterface:
		return it.isConstant(x.X, seen)
	case *ssa.ChangeInterface:
		return it.isConstant(x.X, seen)
	}
	return false
}

// getsLoopValue reports whether the variable, or the object at addr, possibly gets a value in the loop. Code that gets its address can do
// this too.
func (it iteration) getsLoopValue(addr ssa.Value, seen map[ssa.Value]bool) bool {
	return slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.UnOp, *ssa.DebugRef:
			return false
		case *ssa.Store:
			return x.Val == addr || it.body[x.Block()] && !it.isConstant(x.Val, make(map[ssa.Value]bool)) || it.dependsOnLoop(x.Val, seen)
		case *ssa.FieldAddr:
			return it.getsLoopValue(x, seen)
		case *ssa.IndexAddr:
			return it.getsLoopValue(x, seen) || it.dependsOnLoop(x.Index, seen)
		case *ssa.Slice:
			return it.getsLoopValue(x, seen)
		case ssa.CallInstruction:
			return !onlyComputes(x.Common())
		}
		return true
	})
}

// isPrivate reports whether addr, a map, or a slice is in an object that the function made, and that only its results contain.
func (it iteration) isPrivate(c *inspect.Checker, v ssa.Value) bool {
	return it.madeHere(c, v, make(map[ssa.Value]bool))
}

func (it iteration) madeHere(c *inspect.Checker, v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return true
	}
	seen[v] = true
	switch x := v.(type) {
	case *ssa.Const:
		return true
	case *ssa.Alloc, *ssa.MakeMap, *ssa.MakeSlice:
		return !it.leavesFunction(c, x, make(map[ssa.Value]bool))
	case *ssa.FieldAddr:
		return it.madeHere(c, x.X, seen)
	case *ssa.IndexAddr:
		return it.madeHere(c, x.X, seen)
	case *ssa.Slice:
		return it.madeHere(c, x.X, seen)
	case *ssa.ChangeType:
		return it.madeHere(c, x.X, seen)
	case *ssa.Phi:
		return !slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return !it.madeHere(c, edge, seen) })
	case *ssa.Call:
		builtin, ok := x.Call.Value.(*ssa.Builtin)
		return ok && builtin.Name() == "append" && it.madeHere(c, x.Call.Args[0], seen)
	case *ssa.UnOp:
		variable, ok := x.X.(*ssa.Alloc)
		return ok && it.madeHere(c, variable, seen) && !slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			return ok && store.Addr == variable && !it.madeHere(c, store.Val, seen)
		})
	}
	return false
}

// leavesFunction reports whether code of a different function possibly gets the object v, except as a result.
func (it iteration) leavesFunction(c *inspect.Checker, v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return false
	}
	seen[v] = true
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.Return, *ssa.BinOp, *ssa.If, *ssa.Range, *ssa.Lookup:
			return false
		case *ssa.UnOp:
			_, isBasic := x.Type().Underlying().(*types.Basic)
			return !isBasic && !inspect.IsError(x.Type()) && it.leavesFunction(c, x, seen)
		case *ssa.Store:
			return x.Val == v && it.leavesThrough(c, x.Addr, seen)
		case *ssa.MapUpdate:
			return x.Map != v && it.leavesThrough(c, x.Map, seen)
		case ssa.CallInstruction:
			if builtin, ok := x.Common().Value.(*ssa.Builtin); ok {
				result, isValue := x.(ssa.Value)
				return isValue && builtin.Name() == "append" && it.leavesFunction(c, result, seen)
			}
			return !it.isOwnCall(x.Common()) && !keepsArguments(c, x.Common())
		case *ssa.FieldAddr, *ssa.IndexAddr, *ssa.Slice, *ssa.Phi, *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.ChangeType:
			return it.leavesFunction(c, x.(ssa.Value), seen)
		}
		return true
	})
}

// leavesThrough reports whether an object leaves the function because the code puts it into the object at addr.
func (it iteration) leavesThrough(c *inspect.Checker, addr ssa.Value, seen map[ssa.Value]bool) bool {
	for {
		switch x := addr.(type) {
		case *ssa.FieldAddr:
			addr = x.X
			continue
		case *ssa.IndexAddr:
			addr = x.X
			continue
		case *ssa.Alloc, *ssa.MakeMap, *ssa.MakeSlice:
			return it.leavesFunction(c, x, seen)
		}
		return true
	}
}
