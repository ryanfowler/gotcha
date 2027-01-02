package outcome

import (
	"go/constant"
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file compares the values that the conditions of one way need. One condition can decide the value that a different condition reads.
// Each of the two values can then occur, but not both of them in one run:
//
//	ready := false
//	if s.on {
//		ready = s.isReady
//	}
//	if !s.on && ready { // no run gets here
//		s.count++
//	}
//
// Thus the source of a value has premises: conditions that are true if the value comes from it. They must agree with the conditions around the place
// to which the way leads.

// premise is the value of v in a run: it fulfills the tests. Without a test, v is a condition with the result holds that compares two
// variables, or a value about which nothing is known.
type premise struct {
	v     ssa.Value
	want  []test
	holds bool
	// with is a call of a function of the package that gives no error in the same run, or nil.
	with *ssa.Call
}

func premiseOf(cond ssa.Value, holds bool) premise {
	cond, holds = engine.PeelNot(cond, holds)
	if v, want, ok := testOf(cond, holds); ok {
		return premise{v: v, want: want}
	}
	if size, more, ok := iterations(cond); ok && holds {
		return premise{v: size, want: []test{{op: token.GTR, value: more}}}
	}
	return premise{v: cond, holds: holds}
}

// around returns the premises of each run that gets to instr.
func (r *Results) around(instr ssa.Instruction) []premise {
	b := instr.Block()
	if known, ok := r.premises.Load(b); ok {
		return known.([]premise)
	}
	var premises []premise
	engine.Conditions(instr, func(branch *ssa.If, holds bool) { premises = append(premises, premiseOf(branch.Cond, holds)) })
	r.premises.Store(b, premises)
	return premises
}

// chosen returns the premises of a run in which x gets the value of its edge with the index i. The conditions around x are the last ones.
func (r *Results) chosen(x *ssa.Phi, i int) []premise {
	pred := x.Block().Preds[i]
	end := pred.Instrs[len(pred.Instrs)-1]
	around := r.around(end)
	if branch, ok := end.(*ssa.If); ok && pred.Succs[0] != pred.Succs[1] {
		return append([]premise{premiseOf(branch.Cond, pred.Succs[0] == x.Block())}, around...)
	}
	return around
}

// selected returns the conditions that select the object to which v points.
func (r *Results) selected(v ssa.Value) []premise {
	x, ok := v.(*ssa.Phi)
	if !ok {
		return nil
	}
	aroundX := len(r.around(x))
	var premises []premise
	for i, pred := range x.Block().Preds {
		if x.Block().Dominates(pred) {
			continue // the object of an earlier iteration
		}
		chosen := r.chosen(x, i)
		for _, f := range chosen[:len(chosen)-aroundX] { // without the conditions around x, which select no edge
			premises = append(premises, premise{v: f.v})
		}
	}
	return premises
}

// given is valueOfHeld for a value that a different place gives to the one that a condition reads.
func (s *sources) given(h held, want []test) source {
	found := s.valueOfHeld(h, want)
	if _, isConst := h.v.(*ssa.Const); found.can == Possible && !isConst {
		own := premise{v: h.v, want: want}
		if isBool(h.v.Type()) && len(want) == 1 {
			own = premiseOf(h.v, fits(constant.MakeBool(true), want) == Possible) // the value that a comparison examines
		}
		own.with = s.successAround(h.v, h.at)
		found.premises = append(slices.Clip(found.premises), own)
	}
	return found
}

// under returns the answer for a value that occurs only if the premises are true.
func (s *sources) under(value source, premises []premise) source {
	if value.can != Possible {
		return value
	}
	if !s.agree(value.premises, premises) {
		return give(Unclear)
	}
	value.premises = slices.Concat(value.premises, premises)
	return value
}

// agree reports whether the premises a and b are possibly true in one run.
func (s *sources) agree(a, b []premise) bool {
	return every(a, func(a premise) bool {
		return every(b, func(b premise) bool {
			if s.isWithSuccess(a, b) || s.isWithSuccess(b, a) {
				return true
			}
			// A parameter of a called function can have the object of the caller, and its name does not show this.
			same := sameExpression(a.v, b.v) || a.v.Parent() != b.v.Parent() && possiblySame(a.v, b.v)
			if !same || (a.want == nil) != (b.want == nil) {
				return !share(s.originsOf(a.v), s.originsOf(b.v))
			}
			if a.want == nil {
				return a.holds == b.holds
			}
			if testsText(a.want) == testsText(b.want) {
				return true
			}
			return anyOf(a.v.Type(), slices.Concat(a.want, b.want)).can == Possible
		})
	})
}

// isWithSuccess reports whether success tells that a call gave no error, and one run gives this and the value. For a result of a function of
// another package, a zero value can be a sign for an error. Such a function can also succeed after a different one, and if the value of an
// argument is only different from a constant.
func (s *sources) isWithSuccess(value, success premise) bool {
	if !isError(success.v.Type()) || len(success.want) == 0 || fits(nil, success.want) != Possible || len(value.want) == 0 {
		return false
	}
	call := callOf(engine.LastValue(success.v))
	if call == nil || value.with == call {
		return call != nil
	}
	if !s.isFreeSuccess(call) {
		return false
	}
	if isError(value.v.Type()) {
		return fits(nil, value.want) == Possible && s.isFreeSuccess(callOf(engine.LastValue(value.v)))
	}
	if from, _ := resultOf(value.v); from == call {
		return fits(zeroConstant(value.v.Type()), value.want) == Impossible
	}
	return every(value.want, func(t test) bool { return t.op == token.NEQ })
}

// iterations returns the number that the condition of a loop such as for i := 0; i < size; i++, or for range list, compares with the
// counter. The first iteration needs a size that is more than the start value.
func iterations(cond ssa.Value) (size ssa.Value, start constant.Value, ok bool) {
	x, ok := cond.(*ssa.BinOp)
	if !ok || x.Op != token.LSS {
		return nil, nil, false
	}
	counter, before := x.X, constant.MakeInt64(0)
	if next, isNext := counter.(*ssa.BinOp); isNext && next.Op == token.ADD {
		step, isConst := next.Y.(*ssa.Const)
		if !isConst || step.Value == nil || step.Value.Kind() != constant.Int {
			return nil, nil, false
		}
		counter, before = next.X, step.Value // for range list adds 1 before the comparison
	}
	phi, ok := counter.(*ssa.Phi)
	if !ok {
		return nil, nil, false
	}
	first, ok := firstValue(phi).(*ssa.Const)
	if !ok || first.Value == nil || first.Value.Kind() != constant.Int {
		return nil, nil, false
	}
	return x.Y, constant.BinaryOp(first.Value, token.ADD, before), true
}

// Exclude reports whether the conditions around the instructions of the way a, and those of the way b, possibly exclude each other: they
// examine one variable, and it is not clear that one value fulfills both. isShared tells if both read the same variable, or the same
// parameter. A condition of both ways does not count, because each of the ways already has it.
func (r *Results) Exclude(a, b []ssa.Instruction, isShared func(variable ssa.Value) bool) bool {
	s := r.newSources()
	conditions := func(way []ssa.Instruction) (out []premise) {
		for _, instr := range way {
			out = append(out, r.around(instr)...)
		}
		return out
	}
	first, second := conditions(a), conditions(b)
	return slices.ContainsFunc(without(first, second), func(a premise) bool {
		return slices.ContainsFunc(without(second, first), func(b premise) bool {
			other := s.originsOf(b.v)
			relates := slices.ContainsFunc(s.originsOf(a.v), func(origin any) bool {
				variable, ok := origin.(ssa.Value)
				return ok && isShared(variable) && slices.Contains(other, origin)
			})
			return relates && !s.agree([]premise{a}, []premise{b})
		})
	})
}

// MayExclude reports whether two results of the conditions a and b possibly exclude each other: the conditions read one state, and it is not
// clear that one value of it gives both results.
func (r *Results) MayExclude(a ssa.Value, holdsA bool, b ssa.Value, holdsB bool) bool {
	return !r.newSources().agree([]premise{premiseOf(a, holdsA)}, []premise{premiseOf(b, holdsB)})
}

// contradict reports whether the conditions a and b read one expression, and it is not clear that one value of it gives both
// results. A run with both results then needs a change between the two reads.
func contradict(a, b premise) bool {
	if !possiblySame(a.v, b.v) || (a.want == nil) != (b.want == nil) {
		return false
	}
	if a.want == nil {
		return a.holds != b.holds
	}
	return anyOf(a.v.Type(), slices.Concat(a.want, b.want)).can != Possible
}

// without returns the premises that others does not have.
func without(premises, others []premise) []premise {
	return slices.DeleteFunc(slices.Clone(premises), func(p premise) bool {
		return slices.ContainsFunc(others, func(other premise) bool {
			return p.v == other.v && p.holds == other.holds && testsText(p.want) == testsText(other.want)
		})
	})
}

// disagreement returns a condition around the block to whose value has only a source that does not agree with a different condition. Only the
// conditions for which about is true count; about can be nil.
func (s *sources) disagreement(to *ssa.BasicBlock, about func(cond ssa.Value) bool) *Open {
	type condition struct {
		open    Open
		premise premise
		source  []premise
	}
	var all []condition
	engine.Conditions(to.Instrs[0], func(branch *ssa.If, holds bool) {
		if about != nil && !about(branch.Cond) {
			return
		}
		all = append(all, condition{Open{Branch: branch, Holds: holds}, premiseOf(branch.Cond, holds), s.condition(&relations{}, branch.Cond, holds, "").premises})
	})
	for i, a := range all {
		for _, b := range all[:i] {
			if share(s.originsOf(a.premise.v), s.originsOf(b.premise.v)) {
				continue // see relations
			}
			own, other := []premise{a.premise}, []premise{b.premise}
			if !s.fitOneObject(a.premise, b.premise) || !s.agree(a.source, other) || !s.agree(own, b.source) || !s.agree(a.source, b.source) {
				return &b.open // the later one
			}
		}
	}
	return nil
}

// fitOneObject reports whether one object possibly has the values a and b in two of its fields. If only the code that makes the objects sets
// these fields, the two values must come from one such object:
//
//	reader := &file{name: name}
//	writer := &file{isOpen: true} // no file has both fields
func (s *sources) fitOneObject(a, b premise) bool {
	first, key, ok := s.madeField(a.v)
	second, otherKey, ok2 := s.madeField(b.v)
	if !ok || !ok2 || !possiblySame(first.X, second.X) {
		return true
	}
	objects, known := s.r.uses().allocsOf(key)
	return !known || slices.ContainsFunc(objects, func(object *ssa.Alloc) bool {
		own, other := s.madeWith(object, key, a), s.madeWith(object, otherKey, b)
		return own.can == Possible && other.can == Possible && s.agree(own.premises, other.premises)
	})
}

// madeField returns the field that v loads, if only the functions that make an object set it.
func (s *sources) madeField(v ssa.Value) (addr *ssa.FieldAddr, key engine.FieldKey, ok bool) {
	load, isLoad := v.(*ssa.UnOp)
	if !isLoad || load.Op != token.MUL {
		return nil, key, false
	}
	if addr, ok = load.X.(*ssa.FieldAddr); !ok {
		return nil, key, false
	}
	if key, ok = engine.ResolveFieldKey(addr); !ok {
		return nil, key, false
	}
	u := s.r.uses()
	if u.given[key] || u.isDecoded(key) || s.setsOutside(key, load) || s.isCopied(key) {
		return nil, key, false
	}
	if _, known := s.r.prog.ValuesOf(load); !known {
		return nil, key, false
	}
	return addr, key, every(u.stores[key], func(store *ssa.Store) bool {
		_, isMade := store.Addr.(*ssa.FieldAddr).X.(*ssa.Alloc)
		return isMade
	})
}

// madeWith tells if the function that makes the object gives its field with the key the value.
func (s *sources) madeWith(object *ssa.Alloc, key engine.FieldKey, value premise) source {
	found := give(Impossible)
	for _, store := range s.r.uses().stores[key] {
		if store.Addr.(*ssa.FieldAddr).X == ssa.Value(object) {
			v := s.given(held{store.Val, store, s.startOf(store.Parent())}, value.want)
			if v.can == Possible {
				v = s.under(v, s.r.around(store))
			}
			found = found.or(v)
		}
	}
	if zero := zeroValue(value.v.Type()); zero != nil && !setsNext(object, key) {
		found = found.or(give(fits(zero.Value, value.want)))
	}
	return found
}
