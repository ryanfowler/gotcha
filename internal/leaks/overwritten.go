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

// This file finds loops that keep a reference to the same memory in each iteration, and then
// overwrite the memory:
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

// reused is memory that each iteration of a loop uses again.
type reused struct {
	what  string          // such as "the variable u"
	write ssa.Instruction // the code that overwrites the memory
}

// checkOverwritten reports the values that a loop keeps although the next iteration overwrites them.
func (c *checker) checkOverwritten() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, hdr := range fn.Blocks {
			body, backEdges := engine.NaturalLoop(hdr)
			if len(backEdges) == 0 || unreachableBlock(hdr) {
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
					for i, ref := range references(kept.value, body) {
						if _, ok := ref.(*ssa.Alloc); ok && i > 0 {
							continue // a struct often has a pointer to an object that all of them share
						}
						if memory, ok := reusedBy(ref, body); ok {
							c.reportOverwritten(fn, kept, memory)
							break
						}
					}
				}
			}
		}
	}
}

// runsAgain reports whether the loop can start its next iteration after instr.
func runsAgain(instr ssa.Instruction, hdr *ssa.BasicBlock, body map[*ssa.BasicBlock]bool) bool {
	return engine.Reaches(instr, hdr.Instrs[0], never, func(_, to *ssa.BasicBlock) bool { return !body[to] })
}

// keeps returns the value that instr adds to a collection from outside of the loop. A channel does not
// count if the loop also waits for something: the receiver can then tell that it no longer uses the
// value.
func keeps(instr ssa.Instruction, hdr *ssa.BasicBlock, body map[*ssa.BasicBlock]bool) (keptValue, bool) {
	switch x := instr.(type) {
	case *ssa.Call:
		if !isBuiltin(&x.Call, "append") || len(x.Call.Args) != 2 || !growsInLoop(x, hdr, body) {
			break
		}
		if element := soleElement(x.Call.Args[1]); element != nil {
			return keptValue{element, x, "adds it to a slice"}, true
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
	paths := []string{pathOf(addr)}
	switch x := addr.(type) {
	case *ssa.FieldAddr:
		paths = append(paths, pathOf(x.X))
	case *ssa.IndexAddr:
		paths = append(paths, pathOf(x.X))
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
				return canWrite(v) && slices.Contains(paths, pathOf(v))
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
			return ok && (store.Addr == load.X || pathOf(store.Addr) == pathOf(load.X)) && !resets(store.Addr, body)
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
	path := pathOf(addr)
	for b := range body {
		for _, instr := range b.Instrs {
			if store, ok := instr.(*ssa.Store); ok && (store.Addr == addr || pathOf(store.Addr) == path) {
				if call, ok := store.Val.(*ssa.Call); !ok || !isBuiltin(&call.Call, "append") {
					return true
				}
			}
		}
	}
	return false
}

// soleElement returns the element of the slice that the compiler makes for append(list, element).
func soleElement(args ssa.Value) ssa.Value {
	slice, ok := args.(*ssa.Slice)
	if !ok {
		return nil
	}
	array, ok := slice.X.(*ssa.Alloc)
	if !ok || array.Comment != "varargs" {
		return nil
	}
	for _, ref := range *array.Referrers() {
		if element, ok := ref.(*ssa.IndexAddr); ok {
			for _, use := range *element.Referrers() {
				if store, ok := use.(*ssa.Store); ok && len(*array.Referrers()) == 2 {
					return store.Val
				}
			}
		}
	}
	return nil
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
				if callee := calleeOf(&x.Call); callee != nil && pauses.MatchString(callee.Name()) {
					return true
				}
			}
		}
	}
	return false
}

var pauses = regexp.MustCompile(`(?i)wait|lock|acquire`)

// references returns v and the values that a struct literal v contains.
func references(v ssa.Value, body map[*ssa.BasicBlock]bool) []ssa.Value {
	out := []ssa.Value{v}
	if boxed, ok := v.(*ssa.MakeInterface); ok {
		return references(boxed.X, body)
	}
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		v = load.X
	}
	literal, ok := v.(*ssa.Alloc)
	if !ok || !body[literal.Block()] && literal.Comment != "complit" {
		return out
	}
	for _, ref := range *literal.Referrers() {
		if field, ok := ref.(*ssa.FieldAddr); ok {
			for _, use := range *field.Referrers() {
				if store, ok := use.(*ssa.Store); ok && store.Addr == field && body[store.Block()] {
					out = append(out, store.Val)
				}
			}
		}
	}
	return out
}

// reusedBy returns the memory that ref refers to, if each iteration of the loop overwrites it.
func reusedBy(ref ssa.Value, body map[*ssa.BasicBlock]bool) (reused, bool) {
	switch x := ref.(type) {
	case *ssa.Call:
		callee := calleeOf(&x.Call)
		if callee != nil && body[x.Block()] && callee.FullName() == "(*bufio.Scanner).Bytes" && !madeIn(x.Call.Args[0], body) {
			return reused{"the buffer of the scanner", x}, true
		}
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok && x.Index == 0 && body[call.Block()] {
			if callee := calleeOf(&call.Call); callee != nil && (callee.FullName() == "(*bufio.Reader).ReadSlice" || callee.FullName() == "(*bufio.Reader).ReadLine") && !madeIn(call.Call.Args[0], body) {
				return reused{"the buffer of the reader", call}, true
			}
		}
	case *ssa.Slice:
		buffer := engine.Origin(x.X)
		if whole, ok := buffer.(*ssa.Slice); ok && !body[whole.Block()] {
			buffer = whole.X // make with a constant length gives a slice of an array
		}
		made, ok := buffer.(ssa.Instruction)
		if _, isMake := buffer.(*ssa.MakeSlice); !ok || !isMake && !isArray(buffer) || body[made.Block()] {
			break
		}
		if write := fillsIn(x.X, body); write != nil {
			return reused{"the buffer that the loop fills again", write}, true
		}
	case *ssa.Alloc:
		if body[x.Block()] || isArray(x) {
			break
		}
		if write := writesIn(x, body); write != nil {
			return reused{"the variable " + x.Comment, write}, true
		}
	}
	return reused{}, false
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
var fills = regexp.MustCompile(`(?i)^(scan|decode|unmarshal|read|recv|receive|bind|structscan)`)

// fillsIn returns a call in the loop that writes to v, or nil.
func fillsIn(v ssa.Value, body map[*ssa.BasicBlock]bool) ssa.Instruction {
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.Call:
			if callee := calleeOf(&x.Call); body[x.Block()] && callee != nil && fills.MatchString(callee.Name()) && slices.Contains(x.Call.Args, v) {
				return x
			}
		case *ssa.MakeInterface:
			if call := fillsIn(x, body); call != nil {
				return call
			}
		case *ssa.Slice:
			if call := fillsIn(x, body); x.X == v && call != nil {
				return call
			}
		case *ssa.Store:
			// one of many arguments, as in rows.Scan(&u.id, &u.name)
			if element, ok := x.Addr.(*ssa.IndexAddr); ok && x.Val == v {
				if array, ok := element.X.(*ssa.Alloc); ok && array.Comment == "varargs" {
					if call := fillsIn(array, body); call != nil {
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
func writesIn(variable *ssa.Alloc, body map[*ssa.BasicBlock]bool) ssa.Instruction {
	if call := fillsIn(variable, body); call != nil {
		return call
	}
	for _, ref := range *variable.Referrers() {
		addr := ssa.Value(variable)
		stores := []ssa.Instruction{ref}
		if field, ok := ref.(*ssa.FieldAddr); ok {
			if call := fillsIn(field, body); call != nil {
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
		return !usesVariable(v, variable, map[ssa.Value]bool{})
	}
	return !usesVariable(v, variable, map[ssa.Value]bool{}) && slices.ContainsFunc(instr.Operands(nil), func(operand *ssa.Value) bool {
		return *operand != nil && changesWithLoop(*operand, variable, body, seen)
	})
}

// usesVariable reports whether the code computes v from variable.
func usesVariable(v ssa.Value, variable *ssa.Alloc, seen map[ssa.Value]bool) bool {
	if v == variable {
		return true
	}
	instr, ok := v.(ssa.Instruction)
	if !ok || seen[v] {
		return false
	}
	seen[v] = true
	return slices.ContainsFunc(instr.Operands(nil), func(operand *ssa.Value) bool {
		return *operand != nil && usesVariable(*operand, variable, seen)
	})
}

func (c *checker) reportOverwritten(fn *ssa.Function, kept keptValue, memory reused) {
	pos := engine.PosOf(kept.at)
	c.emit(fn, report.RuleOverwrittenElement, pos, engine.Frame(fn).RelString(c.pass.Pkg),
		"the next iteration overwrites an element that the loop keeps",
		fmt.Sprintf("this code keeps a reference to %s and %s, but the next iteration overwrites the same memory, so the earlier elements change; use new memory in each iteration, or keep a copy", memory.what, kept.how),
		[]report.Evidence{
			{Pos: engine.PosOf(memory.write), Label: "each iteration writes to " + memory.what + " here"},
			{Pos: pos, Label: "the loop keeps a reference to it here", Kind: report.StepConflict},
		})
}
