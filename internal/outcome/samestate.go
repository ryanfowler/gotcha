package outcome

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"strconv"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file compares the conditions of two branches of one run. They have the same result only if nothing changes their state between them:
//
//	if verbose {
//		h.log = print
//	}
//	...
//	if verbose {
//		h.log() // not nil, if verbose did not change
//	}

// excludedBefore returns a function that reports whether a branch cannot have the result holds in a run to the instruction end, because this run has
// a different result of the same condition. This applies to the part of the run after the instruction made, until the run comes to made again.
func excludedBefore(end, made ssa.Instruction) func(branch *ssa.If, holds bool) bool {
	known := make(map[string][]calculation) // the conditions around end
	engine.Conditions(end, func(branch *ssa.If, holds bool) {
		c := calculationOf(branch, holds)
		known[c.text] = append(known[c.text], c)
	})
	// group has the conditions around end with the same text.
	type group struct {
		history *history
		results map[string][]bool // the results for each state
	}
	groups := make(map[string]group)
	excluded := make(map[*ssa.If][]bool) // the results that each branch cannot have
	return func(branch *ssa.If, holds bool) bool {
		results, ok := excluded[branch]
		if !ok {
			c := calculationOf(branch, false)
			g, ok := groups[c.text]
			if !ok && len(known[c.text]) > 0 {
				g = group{historyOf(c, made), make(map[string][]bool)}
				for _, other := range known[c.text] {
					if state, ok := g.history.stateOf(other); ok && !slices.Contains(g.results[state], other.holds) {
						g.results[state] = append(g.results[state], other.holds)
					}
				}
				groups[c.text] = g
			}
			if g.history != nil {
				if state, ok := g.history.stateOf(c); ok {
					for _, needed := range g.results[state] {
						results = append(results, needed == c.holds) // c has the result false of the branch
					}
				}
			}
			excluded[branch] = results
		}
		return slices.Contains(results, holds)
	}
}

// isComparedWithNil reports whether the conditions around the instruction at tell that the part with the path of the object is not nil.
func isComparedWithNil(object ssa.Value, path []int, at ssa.Instruction) bool {
	isPart := func(v ssa.Value) bool {
		load, ok := v.(*ssa.UnOp)
		if !ok || load.Op != token.MUL {
			return false
		}
		from, inObject := objectAt(load.X, nil)
		return from == object && slices.Equal(inObject, path)
	}
	found := false
	engine.Conditions(at, func(branch *ssa.If, holds bool) {
		v, holds := engine.PeelNot(branch.Cond, holds)
		if test, ok := v.(*ssa.BinOp); ok && (test.Op == token.NEQ && holds || test.Op == token.EQL && !holds) {
			found = found || engine.IsNilConst(test.Y) && isPart(test.X) || engine.IsNilConst(test.X) && isPart(test.Y)
		}
	})
	return found
}

// calculation tells how the code calculates the condition of a branch.
type calculation struct {
	branch *ssa.If
	holds  bool // the result
	// text has the operators and the start values. Conditions with the same text have the same result if they use the same state.
	text   string
	starts []ssa.Value       // the values at which the calculation starts, such as a parameter or the result of a call
	places []ssa.Value       // the addresses of the variables that it loads
	uses   []ssa.Instruction // the instructions that use a start value or load a variable, in the order of the text
}

// maxCalculation is the largest number of parts of a calculation. The number can double with each line, as in n += n.
const maxCalculation = 32

// calculationOf returns the calculation of a branch with the result holds.
func calculationOf(branch *ssa.If, holds bool) calculation {
	cond, holds := engine.PeelNot(branch.Cond, holds)
	c := calculation{branch: branch, holds: holds}
	parts := 0
	var add func(v ssa.Value, user ssa.Instruction)
	add = func(v ssa.Value, user ssa.Instruction) {
		parts++
		if k, ok := v.(*ssa.Const); ok {
			c.text += strconv.Quote(k.String())
			return
		}
		name, operands := operatorOf(v)
		if name == "!=" && v == cond {
			name, c.holds = "==", !holds
		}
		if name == "" || parts > maxCalculation {
			c.text += fmt.Sprintf("%p ", v)
			c.starts, c.uses = append(c.starts, v), append(c.uses, user)
			return
		}
		c.text += name + " "
		if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
			c.places, c.uses = append(c.places, load.X), append(c.uses, load)
		}
		for _, operand := range operands {
			add(operand, v.(ssa.Instruction))
		}
	}
	add(cond, branch)
	return c
}

// operatorOf returns a name for what the instruction v does with its operands. Two instructions with the same name and the same operands have the
// same result, if they do not load a variable. The name is empty if this is not sure.
func operatorOf(v ssa.Value) (name string, operands []ssa.Value) {
	switch x := v.(type) {
	case *ssa.BinOp:
		return x.Op.String(), []ssa.Value{x.X, x.Y}
	case *ssa.UnOp:
		if x.Op != token.ARROW {
			return "unary" + x.Op.String(), []ssa.Value{x.X}
		}
	case *ssa.FieldAddr:
		return "&." + strconv.Itoa(x.Field), []ssa.Value{x.X}
	case *ssa.Field:
		return "." + strconv.Itoa(x.Field), []ssa.Value{x.X}
	case *ssa.Extract:
		return "#" + strconv.Itoa(x.Index), []ssa.Value{x.Tuple}
	case *ssa.ChangeType: // the underlying type decides the result, and two local types can have the same name
		return x.Type().Underlying().String(), []ssa.Value{x.X}
	case *ssa.Convert:
		_, fromBasic := x.X.Type().Underlying().(*types.Basic) // the elements of a list can change
		_, toBasic := x.Type().Underlying().(*types.Basic)
		if fromBasic && toBasic {
			return x.Type().Underlying().String(), []ssa.Value{x.X}
		}
	case *ssa.Call:
		if builtin, ok := x.Call.Value.(*ssa.Builtin); ok && builtin.Name() == "len" {
			switch x.Call.Args[0].Type().Underlying().(type) {
			case *types.Basic, *types.Slice: // the length of a map can change
				return "len", x.Call.Args
			}
		}
	}
	return "", nil
}

// history tells which instruction was the last one that possibly changed the state of a calculation, for each place of the function. Two places
// with the same last change have the same state, so a comparison needs no search.
type history struct {
	made    ssa.Instruction
	changes map[*ssa.BasicBlock][]ssa.Instruction // in the order of the block
	// before is the last change before each block: an instruction, or the first block with this state if more than one change is possible. It is
	// nil if there is no change.
	before  map[*ssa.BasicBlock]any
	returns map[any]map[*ssa.BasicBlock]bool // the results of returnsTo
}

// historyOf returns the history for the calculations with the text of c. It applies to runs after the instruction made.
func historyOf(c calculation, made ssa.Instruction) *history {
	h := &history{made, make(map[*ssa.BasicBlock][]ssa.Instruction), make(map[*ssa.BasicBlock]any), make(map[any]map[*ssa.BasicBlock]bool)}
	var changes []func(ssa.Instruction) bool
	for _, place := range c.places {
		changes = append(changes, changesAt(place))
	}
	fn := made.Parent()
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		v, _ := instr.(ssa.Value) // a loop can calculate a start value again
		if v != nil && slices.Contains(c.starts, v) || slices.ContainsFunc(changes, func(is func(ssa.Instruction) bool) bool { return is(instr) }) {
			h.changes[instr.Block()] = append(h.changes[instr.Block()], instr)
		}
		return false
	})
	if len(h.changes) == 0 {
		return h
	}
	seen := make([]bool, len(fn.Blocks)) // the blocks with a known state
	for _, b := range fn.Blocks {
		seen[b.Index] = len(b.Preds) == 0
	}
	engine.Repeat([]*ssa.Function{fn}, func(*ssa.Function) (changed bool) {
		for _, b := range fn.Blocks {
			for _, pred := range b.Preds {
				if !seen[pred.Index] || h.before[b] == any(b) {
					continue
				}
				last := h.lastBefore(pred, len(pred.Instrs))
				if seen[b.Index] && last != h.before[b] {
					last = b
				}
				changed = changed || !seen[b.Index] || last != h.before[b]
				seen[b.Index], h.before[b] = true, last
			}
		}
		return changed
	})
	return h
}

// lastBefore returns the last change before the instruction with the index i of the block.
func (h *history) lastBefore(b *ssa.BasicBlock, i int) any {
	for _, instr := range slices.Backward(h.changes[b]) {
		if i == len(b.Instrs) || slices.Index(b.Instrs, instr) < i {
			return instr
		}
	}
	return h.before[b]
}

// stateOf returns a text that is the same for two calculations if they always have the same result in one run after the instruction made. ok is false
// if the state of c can change before the run comes to c again.
func (h *history) stateOf(c calculation) (state string, ok bool) {
	for _, use := range c.uses {
		last := h.before[use.Block()]
		if len(h.changes[use.Block()]) > 0 {
			last = h.lastBefore(use.Block(), slices.Index(use.Block().Instrs, use))
		}
		if last == nil {
			state += "- "
			continue
		}
		if h.returnsTo(last)[c.branch.Block()] {
			return "", false
		}
		state += fmt.Sprintf("%p ", last)
	}
	return state, true
}

// returnsTo returns the blocks from whose end a run can come to the change again, as in a loop. The run does not make the object again. If the
// change is always before the object, there are no such blocks.
func (h *history) returnsTo(change any) map[*ssa.BasicBlock]bool {
	blocks, ok := h.returns[change]
	if ok {
		return blocks
	}
	blocks = make(map[*ssa.BasicBlock]bool)
	h.returns[change] = blocks
	first, isBlock := change.(*ssa.BasicBlock)
	if !isBlock {
		first = change.(ssa.Instruction).Block()
	}
	if isBlock && first.Dominates(h.made.Block()) || !isBlock && (change == h.made || engine.Dominates(change.(ssa.Instruction), h.made)) {
		return blocks
	}
	work := slices.Clone(first.Preds)
	if first == h.made.Block() && !isBlock {
		work = nil // the run makes the object before the change
	}
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if !blocks[b] {
			blocks[b] = true
			if b != h.made.Block() {
				work = append(work, b.Preds...)
			}
		}
	}
	return blocks
}

// changesAt is engine.ChangesOf, but also knows the stores to a field, and to the structs around it. If the function shows all stores to the
// object, only these change it.
func changesAt(addr ssa.Value) func(ssa.Instruction) bool {
	if object, path := objectAt(addr, nil); object != nil {
		if stores, known := storesOf(object, path, 0); known {
			return func(instr ssa.Instruction) bool {
				return slices.ContainsFunc(stores, func(s storeTo) bool { return s.at == instr })
			}
		}
	}
	changes := engine.ChangesOf(addr)
	return func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		if !ok {
			return changes(instr)
		}
		for part := addr; ; {
			if possiblyAlias(store.Addr, part) {
				return true
			}
			field, ok := part.(*ssa.FieldAddr)
			if !ok {
				return false
			}
			part = field.X
		}
	}
}

// possiblyAlias reports whether two addresses are possibly the same.
func possiblyAlias(a, b ssa.Value) bool {
	if a == b || !types.Identical(a.Type(), b.Type()) {
		return a == b
	}
	x, isFieldA := a.(*ssa.FieldAddr)
	y, isFieldB := b.(*ssa.FieldAddr)
	if isFieldA && isFieldB {
		return x.Field == y.Field && types.Identical(x.X.Type(), y.X.Type())
	}
	return !(isFieldA || isVariable(a)) || !(isFieldB || isVariable(b))
}

// isVariable reports whether v is the address of a variable, and not of a part of it.
func isVariable(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.Alloc, *ssa.Global:
		return true
	}
	return false
}
