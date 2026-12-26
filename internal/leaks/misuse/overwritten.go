package misuse

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds loops that keep a pointer to the same variable in each iteration, and then
// overwrite the variable:
//
//	var u user
//	for rows.Next() {
//		rows.Scan(&u.name)
//		users = append(users, &u) // all the elements show the last user
//	}

// keptValue is a value that a loop adds to a collection, or sends on a channel.
type keptValue struct {
	value ssa.Value
	at    ssa.Instruction
	how   string // such as "adds it to a slice"
}

// CheckOverwritten reports the values that a loop keeps although the next iteration overwrites them.
func CheckOverwritten(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, hdr := range fn.Blocks {
			body, backEdges := engine.NaturalLoop(hdr)
			if len(backEdges) == 0 || inspect.UnreachableBlock(hdr) {
				continue
			}
			for _, b := range fn.Blocks {
				if !body[b] {
					continue
				}
				for _, instr := range b.Instrs {
					kept, ok := keeps(instr, hdr, body)
					if !ok || !runsAgain(instr, hdr, body) {
						continue
					}
					if variable, write := reusedBy(c, kept.value, body); write != nil {
						reportOverwritten(c, fn, kept, variable, write, body)
					}
				}
			}
		}
	}
}

// runsAgain reports whether the loop can start its next iteration after instr.
func runsAgain(instr ssa.Instruction, hdr *ssa.BasicBlock, body map[*ssa.BasicBlock]bool) bool {
	return engine.Reaches(instr, hdr.Instrs[0], inspect.Never, func(_, to *ssa.BasicBlock) bool { return !body[to] })
}

// keeps returns the value that instr adds to a collection from outside of the loop. A channel does not
// count if the loop also waits for something: the receiver can then tell that it no longer uses the
// value.
func keeps(instr ssa.Instruction, hdr *ssa.BasicBlock, body map[*ssa.BasicBlock]bool) (keptValue, bool) {
	switch x := instr.(type) {
	case *ssa.Call:
		if !inspect.IsBuiltin(&x.Call, "append") || len(x.Call.Args) != 2 || !growsInLoop(x, hdr, body) {
			break
		}
		if elements, _ := inspect.VariadicArgs(&x.Call); len(elements) == 1 && x.Call.Args[1].(*ssa.Slice).X.(*ssa.Alloc).Comment == "varargs" {
			return keptValue{elements[0], x, "adds it to a slice"}, true
		}
	case *ssa.MapUpdate:
		if !madeIn(x.Map, body) {
			if keyChanges(x.Key, body, map[ssa.Value]bool{}) {
				return keptValue{x.Value, x, "stores it in a map"}, true
			}
		}
	case *ssa.Send:
		if !madeIn(x.Chan, body) && !waitsIn(body) {
			return keptValue{x.X, x, "sends it on a channel"}, true
		}
	}
	return keptValue{}, false
}

// keyChanges reports whether the key of a map can be different in each iteration. If not, the loop stores
// the same element again, as in all[packet.ID] = user for one packet.
func keyChanges(key ssa.Value, body map[*ssa.BasicBlock]bool, seen map[ssa.Value]bool) bool {
	instr, ok := key.(ssa.Instruction)
	if !ok || !body[instr.Block()] || seen[key] {
		return false
	}
	seen[key] = true
	switch x := key.(type) {
	case *ssa.Phi, *ssa.Next, *ssa.Call, *ssa.Select:
		return true
	case *ssa.UnOp:
		if x.Op == token.ARROW || x.Op == token.MUL && givesAddress(x.X, body) {
			return true
		}
	}
	return slices.ContainsFunc(instr.Operands(nil), func(operand *ssa.Value) bool {
		return *operand != nil && keyChanges(*operand, body, seen)
	})
}

// givesAddress reports whether the loop writes to addr, or gives other code the address of the variable or
// of the object that has it as a field. The other code can then write to it.
func givesAddress(addr ssa.Value, body map[*ssa.BasicBlock]bool) bool {
	paths := []string{inspect.PathOf(addr)}
	switch x := addr.(type) {
	case *ssa.FieldAddr:
		paths = append(paths, inspect.PathOf(x.X))
	case *ssa.IndexAddr:
		paths = append(paths, inspect.PathOf(x.X))
	}
	for b := range body {
		for _, instr := range b.Instrs {
			var given []ssa.Value
			switch x := instr.(type) {
			case *ssa.Call:
				given = x.Call.Args
			case *ssa.MakeInterface:
				given = []ssa.Value{x.X}
			case *ssa.Store:
				given = []ssa.Value{x.Addr}
				if element, ok := x.Addr.(*ssa.IndexAddr); ok {
					given = append(given, element.X)
				}
			}
			if slices.ContainsFunc(given, func(v ssa.Value) bool {
				return canWrite(v) && slices.Contains(paths, inspect.PathOf(v))
			}) {
				return true
			}
		}
	}
	return false
}

// canWrite reports whether code that has v can write to the memory that v refers to.
func canWrite(v ssa.Value) bool {
	switch v.Type().Underlying().(type) {
	case *types.Pointer, *types.Slice:
		return true
	}
	return false
}

// growsInLoop reports whether the result of an append goes to a variable that keeps its elements for
// the next iteration.
func growsInLoop(call *ssa.Call, hdr *ssa.BasicBlock, body map[*ssa.BasicBlock]bool) bool {
	list := call.Call.Args[0]
	if load, ok := list.(*ssa.UnOp); ok && load.Op == token.MUL {
		if madeIn(load.X, body) {
			return false // each iteration can have a different list
		}
		return slices.ContainsFunc(*call.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			return ok && (store.Addr == load.X || inspect.PathOf(store.Addr) == inspect.PathOf(load.X)) && !resets(store.Addr, body)
		})
	}
	for _, instr := range hdr.Instrs {
		variable, ok := instr.(*ssa.Phi)
		if !ok {
			break
		}
		if flowsTo(variable, list) && flowsTo(call, variable) {
			return true
		}
	}
	return false
}

// resets reports whether the loop also stores a value in addr that is not the result of append.
func resets(addr ssa.Value, body map[*ssa.BasicBlock]bool) bool {
	path := inspect.PathOf(addr)
	for b := range body {
		for _, instr := range b.Instrs {
			if store, ok := instr.(*ssa.Store); ok && (store.Addr == addr || inspect.PathOf(store.Addr) == path) {
				if call, ok := store.Val.(*ssa.Call); !ok || !inspect.IsBuiltin(&call.Call, "append") {
					return true
				}
			}
		}
	}
	return false
}

// waitsIn reports whether a loop receives from a channel, or calls a method such as Wait.
func waitsIn(body map[*ssa.BasicBlock]bool) bool {
	for b := range body {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.UnOp:
				if x.Op == token.ARROW {
					return true
				}
			case *ssa.Call:
				if callee := engine.CalleeOf(&x.Call); callee != nil && pauses.Matches(callee.Name()) {
					return true
				}
			}
		}
	}
	return false
}

var pauses = inspect.NameWords{Contains: inspect.Words("wait lock acquire")}

// reusedBy returns the variable that ref points to and the instruction that writes to it, if each iteration of the
// loop overwrites the variable. Struct literal fields are intentionally not inspected because structs often hold a
// pointer to a shared parent object.
func reusedBy(c *inspect.Checker, ref ssa.Value, body map[*ssa.BasicBlock]bool) (*ssa.Alloc, ssa.Instruction) {
	for boxed, ok := ref.(*ssa.MakeInterface); ok; boxed, ok = ref.(*ssa.MakeInterface) {
		ref = boxed.X
	}
	variable, ok := ref.(*ssa.Alloc)
	if !ok || body[variable.Block()] || isArray(variable) {
		return nil, nil
	}
	return variable, writesIn(c, variable, body)
}

// madeIn reports whether v, or the object that has v as a field, can be different in each iteration.
func madeIn(v ssa.Value, body map[*ssa.BasicBlock]bool) bool {
	for range engine.MaxSteps {
		v = engine.Origin(v)
		switch x := v.(type) {
		case *ssa.FieldAddr:
			v = x.X
			continue
		case *ssa.UnOp:
			if x.Op == token.MUL {
				v = x.X
				continue
			}
		}
		break
	}
	made, ok := v.(ssa.Instruction)
	return ok && body[made.Block()]
}

func isArray(v ssa.Value) bool {
	alloc, ok := v.(*ssa.Alloc)
	if !ok {
		return false
	}
	_, ok = alloc.Type().(*types.Pointer).Elem().Underlying().(*types.Array)
	return ok
}

// fills matches the names of functions that write their result to an argument.
var fills = inspect.NameWords{Starts: inspect.Words("scan decode unmarshal read recv receive bind structscan")}

// fillsReceiver reports whether a method overwrites its receiver in place (such as UnmarshalJSON or sql.Scanner.Scan).
func fillsReceiver(name string, sig *types.Signature) bool {
	n := sig.Params().Len()
	return n > 0 && (strings.HasPrefix(name, "Unmarshal") || name == "Scan" && n == 1 && !sig.Variadic())
}

// fillsIn returns a call in the loop that writes to v, or nil.
func fillsIn(c *inspect.Checker, v ssa.Value, body map[*ssa.BasicBlock]bool) ssa.Instruction {
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.Call:
			if callee := engine.CalleeOf(&x.Call); body[x.Block()] && callee != nil && (fills.Matches(callee.Name()) || writesArgument(c, x, v, body)) {
				sig := x.Call.Signature()
				args := x.Call.Args
				if x.Call.IsInvoke() {
					if x.Call.Value == v && fillsReceiver(callee.Name(), sig) {
						return x
					}
				} else if sig.Recv() != nil {
					if args[0] == v && fillsReceiver(callee.Name(), sig) {
						return x
					}
					args = args[1:]
				}
				if slices.Contains(args, v) {
					return x
				}
			}
		case *ssa.MakeInterface:
			if call := fillsIn(c, x, body); call != nil {
				return call
			}
		case *ssa.Slice:
			if call := fillsIn(c, x, body); x.X == v && call != nil {
				return call
			}
		case *ssa.Store:
			// one of many arguments, as in rows.Scan(&u.id, &u.name)
			if element, ok := x.Addr.(*ssa.IndexAddr); ok && x.Val == v {
				if array, ok := element.X.(*ssa.Alloc); ok && array.Comment == "varargs" {
					if call := fillsIn(c, array, body); call != nil {
						return call
					}
				}
			}
		}
	}
	return nil
}

// writesIn returns an instruction of the loop that writes a new value to variable or to one of its
// fields, or nil. A new value that comes from the old one, as in n++, does not count: the elements then
// share the variable on purpose.
func writesIn(c *inspect.Checker, variable *ssa.Alloc, body map[*ssa.BasicBlock]bool) ssa.Instruction {
	if call := fillsIn(c, variable, body); call != nil {
		return call
	}
	for _, ref := range *variable.Referrers() {
		addr := ssa.Value(variable)
		stores := []ssa.Instruction{ref}
		if field, ok := ref.(*ssa.FieldAddr); ok {
			if call := fillsIn(c, field, body); call != nil {
				return call
			}
			addr, stores = field, *field.Referrers()
		}
		for _, instr := range stores {
			store, ok := instr.(*ssa.Store)
			if !ok || store.Addr != addr || !body[store.Block()] || !changesWithLoop(store.Val, variable, body, map[ssa.Value]bool{}) {
				continue
			}
			return store
		}
	}
	return nil
}

// changesWithLoop reports whether v comes from a value that is new in each iteration, and not from
// variable.
func changesWithLoop(v ssa.Value, variable *ssa.Alloc, body map[*ssa.BasicBlock]bool, seen map[ssa.Value]bool) bool {
	instr, ok := v.(ssa.Instruction)
	if !ok || !body[instr.Block()] || seen[v] {
		return false
	}
	seen[v] = true
	switch v.(type) {
	case *ssa.Phi, *ssa.Next, *ssa.Call:
		return !usesVariable(v, variable)
	}
	return !usesVariable(v, variable) && slices.ContainsFunc(instr.Operands(nil), func(operand *ssa.Value) bool {
		return *operand != nil && changesWithLoop(*operand, variable, body, seen)
	})
}

// usesVariable reports whether the code computes v from variable.
func usesVariable(v ssa.Value, variable *ssa.Alloc) bool {
	return inspect.DependsOn(v, func(part ssa.Value) bool { return part == variable })
}

func reportOverwritten(c *inspect.Checker, fn *ssa.Function, kept keptValue, variable *ssa.Alloc, write ssa.Instruction, body map[*ssa.BasicBlock]bool) {
	pos := engine.PosOf(kept.at)
	f := c.Emit(fn, report.RuleOverwrittenElement, pos, engine.Frame(fn).RelString(c.Pass.Pkg),
		"the next iteration overwrites an element that the loop keeps",
		fmt.Sprintf("this code keeps a reference to the variable %s and %s, but the next iteration overwrites the same memory, so the earlier elements change; use new memory in each iteration, or keep a copy", variable.Comment, kept.how),
		[]report.Evidence{
			{Pos: engine.PosOf(write), Label: "each iteration writes to the variable " + variable.Comment + " here"},
			{Pos: pos, Label: "the loop keeps a reference to it here", Kind: report.StepConflict},
		})
	if call, ok := write.(*ssa.Call); ok {
		if callee := engine.CalleeOf(&call.Call); inspect.InKnownModule(c.Pass, callee.Pkg()) && !writesArgument(c, call, variable, body) {
			f.Guess(callee.Name())
		}
	}
}

// maxWriteCalls is the largest number of functions that writesTo follows.
const maxWriteCalls = 3

// writesArgument reports whether the code of the function that the loop calls writes a new value to the memory at addr, or
// to a different part of its object.
func writesArgument(c *inspect.Checker, call *ssa.Call, addr ssa.Value, body map[*ssa.BasicBlock]bool) bool {
	variable, ok := objectAt(addr).(*ssa.Alloc)
	return ok && writesTo(c, &call.Call, func(v ssa.Value) bool { return objectAt(v) == variable }, func(v ssa.Value) bool {
		return changesWithLoop(v, variable, body, map[ssa.Value]bool{})
	}, maxWriteCalls)
}

// objectAt returns the pointer to the object that has the memory at the address v as a part.
func objectAt(v ssa.Value) ssa.Value {
	for {
		v = inspect.MadeFrom(v)
		switch x := v.(type) {
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.IndexAddr:
			v = x.X
		case *ssa.Slice:
			v = x.X
		default:
			return v
		}
	}
}

// writesTo reports whether the function of call writes to the memory of an argument for which isTarget is true. The value
// must come from an argument for which isNew is true, or from a function of a different module whose name says that it
// writes its result to an argument.
func writesTo(c *inspect.Checker, call *ssa.CallCommon, isTarget, isNew func(ssa.Value) bool, depth int) bool {
	callee := call.StaticCallee()
	if callee == nil || len(callee.Blocks) == 0 || depth == 0 {
		return false
	}
	var targets, sources []ssa.Value // the parameters
	for i, arg := range call.Args {
		if isTarget(arg) {
			targets = append(targets, callee.Params[i])
		} else if isNew(arg) {
			sources = append(sources, callee.Params[i])
		}
	}
	if len(targets) == 0 {
		return false
	}
	isTarget = func(v ssa.Value) bool { return slices.Contains(targets, objectAt(v)) }
	// A value that also comes from the old one, as in s.sum += n, changes an object that the elements share on purpose.
	isNew = func(v ssa.Value) bool {
		comesFrom := func(params []ssa.Value) bool {
			return inspect.DependsOn(v, func(part ssa.Value) bool { return slices.Contains(params, part) })
		}
		return comesFrom(sources) && !comesFrom(targets)
	}
	return engine.AnyInstr(callee, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Store:
			return isTarget(x.Addr) && isNew(x.Val)
		case *ssa.Call:
			next := engine.CalleeOf(&x.Call)
			return next != nil && next.Pkg() != nil && !inspect.InKnownModule(c.Pass, next.Pkg()) && fills.Matches(next.Name()) && slices.ContainsFunc(inspect.ArgsOf(&x.Call), isTarget) ||
				writesTo(c, &x.Call, isTarget, isNew, depth-1)
		}
		return false
	})
}
