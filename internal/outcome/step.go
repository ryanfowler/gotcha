package outcome

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file tells how the knowledge of a way changes: at an instruction, and at a step from one block to the next.

// ending tells how a way that knows something at the start of a block can continue at the end of the block.
type ending struct {
	isOpen bool // the way does not know the result of the branch
	// at is what the way knows before the step, and question is that of the branch.
	at       *draft
	question question
	kind     Kind // see kindOf
	first    int
	hasKind  bool
	// The other fields have an element for each next block. sides has what the way knows before the step, and known what it knows
	// after the step, or nil if this is not calculated.
	possible [2]bool
	sides    [2]*draft
	known    [2]*Known
}

type endingKey struct {
	known *Known
	block int
}

// maxEndings limits the memory for the endings of a function.
const maxEndings = 1 << 14

// endingOf returns the ending of the block b for a way that knows k at its start. It does not depend on the end that a search looks
// for. Thus the searches in one function use the same endings.
func (m *memory) endingOf(k *Known, b *ssa.BasicBlock) *ending {
	key := endingKey{k, b.Index}
	if e, ok := m.endings[key]; ok {
		return e
	}
	e := m.newEnding(k, b)
	if len(m.endings) < maxEndings {
		m.endings[key] = e
	}
	return e
}

func (m *memory) newEnding(k *Known, b *ssa.BasicBlock) *ending {
	e := &ending{possible: [2]bool{true, true}}
	d := m.atEnd(k, b)
	branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
	if !ok || b.Succs[0] == b.Succs[1] {
		e.sides = [2]*draft{d, d}
		if m.isQuiet(b) {
			e.known = [2]*Known{k, k}
		}
		return e
	}
	q := d.question(branch.Cond)
	e.isOpen = d.answer(q) == unknown
	_, isLoop := m.outcomes.loopStep(branch)
	for i := range e.sides {
		side := d.clone()
		if e.possible[i] = side.learn(q, i == 0); e.possible[i] {
			if !isLoop {
				side.mark(q)
			}
			e.sides[i] = side
		}
	}
	e.at, e.question = d, q
	return e
}

// kindOf is Results.kindOf for the branch of the ending. It does not run before the facts about failures are complete.
func (e *ending) kindOf(r *Results, branch *ssa.If) (kind Kind, first int) {
	if !e.hasKind {
		e.kind, e.first = r.kindOf(e.at, branch, e.question)
		e.hasKind = true
	}
	return e.kind, e.first
}

// isQuiet reports whether a way knows the same at the start of from and at the start of its only next block.
func (m *memory) isQuiet(from *ssa.BasicBlock) bool {
	if len(from.Succs) != 1 {
		return false
	}
	to := from.Succs[0]
	before, after := &m.blocks[from.Index], &m.blocks[to.Index]
	_, asks := to.Instrs[len(to.Instrs)-1].(*ssa.If)
	return !asks && len(before.events) == 0 && len(after.defines) == 0 && slices.Equal(before.live, after.live)
}

// enter returns what the way knows after the step from the block from to its next block with the index i.
func (e *ending) enter(from *ssa.BasicBlock, i int) *Known {
	if e.known[i] == nil {
		d := e.sides[i].clone()
		d.enter(from, from.Succs[i])
		e.known[i] = d.finish()
	}
	return e.known[i]
}

// atEnd returns what a way that knows k at the start of b knows at the end of b.
func (m *memory) atEnd(k *Known, b *ssa.BasicBlock) *draft {
	d := m.draftOf(k)
	for _, e := range m.blocks[b.Index].events {
		switch {
		case e.load >= 0:
			d.holds.set(e.load, d.content(e.variable))
			continue
		case e.zero:
			d.renew([]int{e.variable})
			d.holds.set(e.variable, d.zeroOf(m.values[e.variable].(*ssa.Alloc)))
		case e.stored != nil:
			t := d.term(e.stored)
			f, own := d.valueOf(t), slices.Contains(d.terms[t].leaves, e.variable)
			d.renew([]int{e.variable})
			if own {
				d.keep(e.variable, f)
			} else {
				d.holds.set(e.variable, t)
			}
		default:
			d.renew([]int{e.variable})
		}
	}
	return d
}

func (m *memory) zeroOf(variable *ssa.Alloc) int {
	if basic, ok := variable.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Basic); ok {
		switch {
		case basic.Info()&types.IsBoolean != 0:
			return m.constTerm(constant.MakeBool(false), "")
		case basic.Info()&types.IsString != 0:
			return m.constTerm(constant.MakeString(""), "")
		case basic.Info()&types.IsInteger != 0:
			return m.number(0)
		case basic.Info()&types.IsNumeric != 0:
			return m.termOf(termKey{op: opField, v: variable, s: "zero"}, nil)
		}
	}
	return m.constTerm(nil, "")
}

// valueOf returns what the way knows about the value of t, in a form that does not need other terms.
func (d *draft) valueOf(t int) (f fact) {
	f = d.get(t)
	key := d.terms[t].key
	if key.op == opConst || key.op == opError {
		if value := d.terms[t].value; value != nil && value.Kind() == constant.Bool {
			return fact{truth: answerOf(constant.BoolVal(value))}
		}
		return fact{truth: d.isNil(t)}
	}
	if key.op != opValue {
		return f
	}
	defer func() {
		// The new name of the value does not tell from which values it comes.
		f.marked = f.marked || f.truth == unknown && d.isExamined(t, false)
	}()
	if isBool(key.v.Type()) {
		if a := d.answer(d.question(key.v)); a != unknown {
			f.truth = a
		}
		return f
	}
	if a := d.isNil(t); a != unknown {
		f.truth = a
	}
	if empty := d.constTerm(constant.MakeString(""), ""); f.text == 0 && isString(key.v.Type()) && !slices.Contains(f.not, empty) && d.isEqual(t, empty) == no {
		f.not = append(slices.Clone(f.not), empty)
		slices.Sort(f.not) // finish needs one order
	}
	if isError(key.v.Type()) && f.truth == unknown && !f.outside && d.outcomes != nil && d.outcomes.failures.isComplete() {
		if d.isFree(question{ask: asksNil, about: t}) {
			fails, other := d.outcomes.sidesOf(d, errorTest{err: key.v, isNil: true, op: token.EQL})
			f.outside = fails && other
		}
	}
	return f
}

// keep notes that the phi or the variable value has a new value about which the way knows f.
func (d *draft) keep(value int, f fact) {
	d.holds.delete(value)
	own := d.own(value)
	d.facts.delete(own)
	if !f.empty() {
		d.facts.set(own, f)
	}
}

// renew removes what the way knows about the old values of the given values. A phi or a variable that holds such an old value keeps
// what the way knows about it.
func (d *draft) renew(values []int) {
	isOld := make(map[int]bool)
	old := func(t int) bool {
		is, ok := isOld[t]
		if !ok {
			is = slices.ContainsFunc(d.terms[t].leaves, func(leaf int) bool { return slices.Contains(values, leaf) })
			isOld[t] = is
		}
		return is
	}
	kept := make(map[int]fact)
	for value, t := range d.holds.all() {
		if slices.Contains(values, value) {
			d.holds.delete(value)
		} else if old(t) {
			kept[value] = d.valueOf(t)
		}
	}
	d.facts.deleteFunc(func(t int, _ fact) bool { return old(t) })
	for value, f := range kept {
		d.keep(value, f)
	}
}

// enter changes d, which is at the end of from, to the start of to.
func (d *draft) enter(from, to *ssa.BasicBlock) {
	at := &d.blocks[to.Index]
	type incoming struct {
		value, term int
		fact        fact
		old         bool
	}
	var phis []incoming
	edge := slices.Index(to.Preds, from)
	if edge < 0 || slices.Index(to.Preds[edge+1:], from) < 0 { // if not, the step does not tell the edge
		for _, phi := range at.phis {
			i := d.index[phi]
			if !at.live.has(i) {
				continue
			}
			t := d.term(phi.Edges[edge])
			in := incoming{value: i, term: t, fact: d.valueOf(t)}
			in.old = slices.ContainsFunc(d.terms[t].leaves, func(leaf int) bool { return slices.Contains(at.defines, leaf) }) ||
				isCounted(phi, phi.Edges[edge]) && !d.isLimited(phi, t)
			phis = append(phis, in)
		}
	}
	d.renew(at.defines)
	for _, in := range phis {
		if in.old {
			d.keep(in.value, in.fact)
		} else {
			d.holds.set(in.value, in.term)
		}
	}
	d.forget(at.live)
	d.startLoop(from, to)
}

// maxCount is the largest counter of a loop that a way knows. A loop with more iterations always has a next one here.
const maxCount = 4

// isCounted reports whether edge is phi with a number that the code adds.
func isCounted(phi *ssa.Phi, edge ssa.Value) bool {
	change, ok := edge.(*ssa.BinOp)
	return ok && (change.Op == token.ADD || change.Op == token.SUB) && change.X == phi
}

// isLimited reports whether the code compares the counter phi, which now has the value of the term t, with a number that the way
// knows. The way then counts the first iterations.
func (d *draft) isLimited(phi *ssa.Phi, t int) bool {
	n, exact := constant.Int64Val(d.integer(t))
	if !exact || n < -maxCount || n > maxCount {
		return false
	}
	compares := func(v ssa.Value) bool {
		return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
			test, ok := ref.(*ssa.BinOp)
			if !ok {
				return false
			}
			switch test.Op {
			case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
				limit := test.X
				if limit == v {
					limit = test.Y
				}
				_, known := d.numbers(d.term(limit)).one()
				return known
			}
			return false
		})
	}
	return compares(phi) || slices.ContainsFunc(*phi.Referrers(), func(ref ssa.Instruction) bool {
		change, ok := ref.(*ssa.BinOp)
		return ok && isCounted(phi, change) && compares(change)
	})
}

// startLoop notes that a loop over a map that surely has an entry has an iteration, if the step from from to to starts the loop.
func (d *draft) startLoop(from, to *ssa.BasicBlock) {
	branch, ok := to.Instrs[len(to.Instrs)-1].(*ssa.If)
	if !ok || to.Dominates(from) {
		return
	}
	if result, ok := branch.Cond.(*ssa.Extract); ok && result.Index == 0 {
		if next, ok := result.Tuple.(*ssa.Next); ok {
			if source, ok := next.Iter.(*ssa.Range); ok && engine.HasEntry(source) {
				d.facts.set(d.termOf(termKey{op: opValue, v: result}, nil), fact{truth: yes})
			}
		}
	}
}

// forget removes what no later branch needs. live has the values that they need.
func (d *draft) forget(live bitset) {
	holders := make(map[int]int) // the number of the live values that hold a term
	dropped := make(map[int]int) // the holdings of the other values
	var values []int
	for value, t := range d.holds.all() {
		if !live.has(value) {
			dropped[value] = t
			continue
		}
		holders[t]++
		values = append(values, value)
	}
	slices.Sort(values)
	for _, value := range values {
		// A phi with a value that nothing else has is the only name of the value. Ways with different values that know the same
		// about them are then the same.
		t, _ := d.holds.get(value)
		if op := d.terms[t].key.op; op == opConst || op == opError || holders[t] > 1 || d.isNeeded(t, live) {
			continue
		}
		f := d.valueOf(t)
		d.keep(value, f)
		own := d.own(value)
		for other, about := range d.facts.all() {
			if key := d.terms[other].key; key.a == t && key.v == nil {
				key.a = own
				if key.op == opEqual && key.b != 0 && d.terms[key.b].key.op != opError {
					continue // the order of the operands can be different
				}
				d.facts.set(d.termOf(key, nil), about)
			}
		}
		delete(holders, t)
		holders[own]++
	}
	d.holds.deleteFunc(func(value, _ int) bool { return !live.has(value) })
	// A later branch also needs the values from which the code calculates the terms that are left.
	needed := slices.Clone(live)
	need := func(t int) {
		for _, leaf := range d.terms[t].leaves {
			needed.set(leaf)
		}
	}
	for t := range holders {
		need(t)
	}
	for changed := true; changed; {
		changed = false
		for value, t := range dropped {
			if needed.has(value) {
				d.holds.set(value, t)
				holders[t]++
				need(t)
				delete(dropped, value)
				changed = true
			}
		}
	}
	d.facts.deleteFunc(func(t int, f fact) bool { return f.empty() || holders[t] == 0 && !d.isFactNeeded(t, needed) })
}

// isNeeded reports whether a branch that needs the values in live needs the term t.
func (d *draft) isNeeded(t int, live bitset) bool {
	key := d.terms[t].key
	if key.op != opValue && key.op != opContent && key.op != opField && key.op != opAnswer {
		return key.a != 0 && d.isNeeded(key.a, live) || key.b != 0 && d.isNeeded(key.b, live)
	}
	if i, ok := d.index[key.v]; ok && live.has(i) {
		return true
	}
	return (key.op == opAnswer || isCalculated(key.v)) && slices.ContainsFunc(d.terms[t].leaves, func(leaf int) bool {
		if isCalculated(d.values[leaf]) {
			return false
		}
		if live.has(leaf) {
			return true
		}
		// A live phi or variable can hold this value.
		for value, held := range d.holds.all() {
			if live.has(value) && slices.Contains(d.terms[held].leaves, leaf) && held != t {
				return true
			}
		}
		return false
	})
}

// isFactNeeded is isNeeded for a fact about t. A result of an operator tells nothing about its operands that the way does not know in
// a different form.
func (d *draft) isFactNeeded(t int, live bitset) bool {
	key := d.terms[t].key
	if _, ok := key.v.(*ssa.BinOp); ok && key.op == opValue {
		i, ok := d.index[key.v]
		return ok && live.has(i)
	}
	return d.isNeeded(t, live)
}

func isString(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsString != 0
}

// isCalculated reports whether a way that knows about the operands of v also knows about v, or the reverse.
func isCalculated(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.BinOp:
		return true
	case *ssa.UnOp:
		return x.Op == token.NOT
	case *ssa.Call:
		if _, ok := x.Call.Value.(*ssa.Builtin); ok {
			return true
		}
		callee := x.Call.StaticCallee()
		return callee != nil && (engine.SSAFuncIs(callee, "errors.Is", "errors.As", "os.IsNotExist", "os.IsExist", "os.IsPermission", "os.IsTimeout") ||
			len(callee.Blocks) > 0 && slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool {
				basic, ok := arg.Type().Underlying().(*types.Basic)
				return ok && basic.Info()&(types.IsString|types.IsInteger|types.IsBoolean) != 0
			}))
	}
	return false
}
