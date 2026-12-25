package misuse

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A removal moves each later element of a slice one place to the front. A loop that continues with
// the next index thus does not examine the element after the removed one:
//
//	for i, s := range sessions {
//		if s.expired() {
//			sessions = append(sessions[:i], sessions[i+1:]...)
//		}
//	}
//
// The range statement also computes the length only one time, so the next removal near the end
// panics.

// indexLoop is a loop that goes through a slice from its start.
type indexLoop struct {
	header *ssa.BasicBlock
	body   map[*ssa.BasicBlock]bool
	list   ssa.Value // the slice whose length ends the loop
	// ranges is true if the loop computes the length one time, before its first iteration.
	ranges bool
}

// CheckRemovals reports the loops that remove the current element of their slice and then continue
// with the next index.
func CheckRemovals(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || inspect.UnreachableBlock(b) {
					continue
				}
				list, index := removed(&call.Call)
				if list == nil {
					continue
				}
				loop := loopOf(index)
				if loop != nil && loop.body[b] && loop.replaces(call, list) && runsAgain(call, loop.header, loop.body) && !loop.looksForOne(call) {
					reportRemoval(c, fn, call, loop)
				}
			}
		}
	}
}

// removed returns the slice and the index if call gives the slice without the element at the index.
func removed(call *ssa.CallCommon) (list, index ssa.Value) {
	next := func(v, index ssa.Value) bool {
		add, ok := v.(*ssa.BinOp)
		if !ok || add.Op != token.ADD || add.X != index {
			return false
		}
		n, ok := engine.ConstantLen(add.Y)
		return ok && n == 1
	}
	if inspect.IsBuiltin(call, "append") && len(call.Args) == 2 {
		before, ok := call.Args[0].(*ssa.Slice)
		after, ok2 := call.Args[1].(*ssa.Slice)
		if ok && ok2 && before.Low == nil && before.High != nil && after.High == nil && next(after.Low, before.High) &&
			(before.X == after.X || inspect.PathOf(before.X) == inspect.PathOf(after.X)) {
			return before.X, before.High
		}
	}
	if callee := inspect.CalleeOf(call); engine.FuncIs(callee, "slices.Delete") && next(call.Args[2], call.Args[1]) {
		return call.Args[0], call.Args[1]
	}
	return nil, nil
}

// loopOf returns the loop in which index goes from the start of a slice to its end in steps of one,
// or nil.
func loopOf(index ssa.Value) *indexLoop {
	phi, _ := index.(*ssa.Phi)
	if next, ok := index.(*ssa.BinOp); ok {
		phi, _ = next.X.(*ssa.Phi)
	}
	if phi == nil {
		return nil
	}
	loop := &indexLoop{header: phi.Block()}
	loop.body, _ = engine.NaturalLoop(loop.header)
	if _, step, ok := engine.Counter(index, loop.header, loop.body); !ok || step != 1 || slices.Contains(phi.Edges, ssa.Value(phi)) {
		return nil // some iterations do not change the index
	}
	branch, ok := loop.header.Instrs[len(loop.header.Instrs)-1].(*ssa.If)
	if !ok {
		return nil
	}
	compare, ok := branch.Cond.(*ssa.BinOp)
	if !ok || compare.Op != token.LSS || compare.X != index {
		return nil
	}
	length, ok := compare.Y.(*ssa.Call)
	if !ok || !inspect.IsBuiltin(&length.Call, "len") {
		return nil
	}
	loop.list = length.Call.Args[0]
	loop.ranges = !loop.body[length.Block()]
	return loop
}

// replaces reports whether the code assigns the result of removal to the variable that holds both
// list and the slice of the loop.
func (l *indexLoop) replaces(removal *ssa.Call, list ssa.Value) bool {
	for _, instr := range l.header.Instrs {
		variable, ok := instr.(*ssa.Phi)
		if !ok {
			break
		}
		if (l.list == variable || slices.Contains(variable.Edges, l.list)) && flowsTo(variable, list) && flowsTo(removal, variable) {
			return true
		}
	}
	load, ok := list.(*ssa.UnOp)
	if !ok || load.Op != token.MUL || inspect.PathOf(l.list) != inspect.PathOf(list) {
		return false
	}
	return slices.ContainsFunc(*removal.Referrers(), func(ref ssa.Instruction) bool {
		store, ok := ref.(*ssa.Store)
		return ok && (store.Addr == load.X || inspect.PathOf(store.Addr) == inspect.PathOf(load.X))
	})
}

// flowsTo reports whether variable can have the value v, directly or through other phis.
func flowsTo(v, variable ssa.Value) bool {
	reached := []ssa.Value{v}
	for i := 0; i < len(reached); i++ {
		if reached[i] == variable {
			return true
		}
		for _, ref := range *reached[i].Referrers() {
			if phi, ok := ref.(*ssa.Phi); ok && !slices.Contains(reached, ssa.Value(phi)) {
				reached = append(reached, phi)
			}
		}
	}
	return false
}

// comparesValues matches the names of functions that compare two values.
var comparesValues = inspect.NameWords{Contains: inspect.Words("equal same match compare")}

// looksForOne reports whether the loop does the removal only for an element that is equal to a
// value from outside of the loop, such as a name. Usually, only one element has this value, so the
// loop removes only one. A constant is different, because many elements can have the same state,
// except if it is a name.
func (l *indexLoop) looksForOne(removal *ssa.Call) bool {
	found := false
	engine.Conditions(removal, func(branch *ssa.If, holds bool) {
		if !l.body[branch.Block()] || branch.Block() == l.header {
			return
		}
		var compared []ssa.Value
		switch cond := branch.Cond.(type) {
		case *ssa.BinOp:
			if cond.Op == token.EQL && holds || cond.Op == token.NEQ && !holds {
				compared = []ssa.Value{cond.X, cond.Y}
			}
		case *ssa.Call:
			if callee := inspect.CalleeOf(&cond.Call); holds && callee != nil && comparesValues.Matches(callee.Name()) {
				compared = cond.Call.Args
				if cond.Call.IsInvoke() {
					compared = append(compared[:len(compared):len(compared)], cond.Call.Value)
				}
			}
		}
		varies := func(v ssa.Value) bool { return l.varies(v, map[ssa.Value]bool{}) }
		found = found || slices.ContainsFunc(compared, varies) && slices.ContainsFunc(compared, func(v ssa.Value) bool {
			if want, ok := v.(*ssa.Const); ok {
				return isText(want) && !slices.ContainsFunc(compared, isState)
			}
			return !varies(v)
		})
	})
	return found
}

// isText reports whether v is a text that is not empty.
func isText(v *ssa.Const) bool {
	return v.Value != nil && v.Value.Kind() == constant.String && constant.StringVal(v.Value) != ""
}

// identifies matches the names of fields that have a different value in each element.
var identifies = inspect.NameWords{Ends: inspect.Words("name id key path url uri title address")}

// isState reports whether v is a field that can have the same value in many elements.
func isState(v ssa.Value) bool {
	var field *types.Var
	switch x := v.(type) {
	case *ssa.UnOp:
		if addr, ok := x.X.(*ssa.FieldAddr); ok {
			field, _ = engine.FieldVar(addr)
		}
	case *ssa.Field:
		field = x.X.Type().Underlying().(*types.Struct).Field(x.Field)
	}
	return field != nil && !identifies.Matches(field.Name())
}

// varies reports whether v can have a different value in each iteration.
func (l *indexLoop) varies(v ssa.Value, seen map[ssa.Value]bool) bool {
	if variable, ok := v.(*ssa.Alloc); ok {
		return slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			return ok && store.Addr == variable && l.body[store.Block()]
		})
	}
	instr, ok := v.(ssa.Instruction)
	if !ok || !l.body[instr.Block()] || seen[v] {
		return false
	}
	seen[v] = true
	switch v.(type) {
	case *ssa.Phi, *ssa.Next:
		return true
	}
	return slices.ContainsFunc(instr.Operands(nil), func(operand *ssa.Value) bool {
		return *operand != nil && l.varies(*operand, seen)
	})
}

func reportRemoval(c *inspect.Checker, fn *ssa.Function, removal *ssa.Call, loop *indexLoop) {
	header := loop.header.Instrs[len(loop.header.Instrs)-1].(*ssa.If).Cond.Pos()
	effect := "the loop continues with the next index, so it does not examine the element after the removed one"
	if loop.ranges {
		effect += "; the loop also uses the length from before the removal, so a later removal can panic"
	}
	evidence := []report.Evidence{{Pos: removal.Pos(), Label: "the code removes the current element, and the loop continues", Kind: report.StepConflict}}
	if header.IsValid() {
		evidence = slices.Insert(evidence, 0, report.Evidence{Pos: header, Label: "the loop goes through the slice here"})
	}
	c.Emit(fn, report.RuleRemovalInLoop, removal.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"a loop removes elements from the slice that it reads",
		fmt.Sprintf("this code removes an element from the slice that the loop reads, and %s; use slices.DeleteFunc, or make a new slice with the elements to keep", effect), evidence)
}
