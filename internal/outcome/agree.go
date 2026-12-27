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

// premise is the value of v in a run: it fulfills the tests. Without a test, nothing is known about the value.
type premise struct {
	v    ssa.Value
	want []test
}

func premiseOf(cond ssa.Value, holds bool) premise {
	if v, want, ok := testOf(cond, holds); ok {
		return premise{v, want}
	}
	return premise{v: cond}
}

// around returns the premises of each run that gets to instr.
func around(instr ssa.Instruction) []premise {
	var premises []premise
	engine.Conditions(instr, func(branch *ssa.If, holds bool) { premises = append(premises, premiseOf(branch.Cond, holds)) })
	return premises
}

// chosen returns the premises of a run in which x gets the value of its edge with the index i. The conditions around x are the last ones.
func chosen(x *ssa.Phi, i int) []premise {
	pred := x.Block().Preds[i]
	end := pred.Instrs[len(pred.Instrs)-1]
	var last []premise
	if branch, ok := end.(*ssa.If); ok && pred.Succs[0] != pred.Succs[1] {
		last = append(last, premiseOf(branch.Cond, pred.Succs[0] == x.Block()))
	}
	return append(last, around(end)...)
}

// selected returns the conditions that select the object to which v points.
func selected(v ssa.Value) []premise {
	x, ok := v.(*ssa.Phi)
	if !ok {
		return nil
	}
	var premises []premise
	for i, pred := range x.Block().Preds {
		if x.Block().Dominates(pred) {
			continue // the object of an earlier iteration
		}
		chosen := chosen(x, i)
		for _, f := range chosen[:len(chosen)-len(around(x))] { // without the conditions around x, which select no edge
			premises = append(premises, premise{v: f.v})
		}
	}
	return premises
}

// given is valueOfHeld for a value that a different place gives to the one that a condition reads.
func (s *sources) given(h held, want []test) source {
	found := s.valueOfHeld(h, want)
	if _, isConst := h.v.(*ssa.Const); found.can == Possible && !isConst {
		own := premise{h.v, want}
		if isBool(h.v.Type()) && len(want) == 1 {
			own = premiseOf(h.v, fits(constant.MakeBool(true), want) == Possible) // the value that a comparison examines
		}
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
			if a.want == nil || b.want == nil || !sameExpression(a.v, b.v) {
				return !share(s.originsOf(a.v), s.originsOf(b.v))
			}
			if testsText(a.want) == testsText(b.want) {
				return true
			}
			return anyOf(a.v.Type(), slices.Concat(a.want, b.want)).can == Possible
		})
	})
}

// disagreement returns a condition around the block to whose value has only a source that does not agree with a different condition.
func (s *sources) disagreement(to *ssa.BasicBlock) *Open {
	type condition struct {
		open    Open
		premise premise
		source  []premise
	}
	var all []condition
	engine.Conditions(to.Instrs[0], func(branch *ssa.If, holds bool) {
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
	if !ok || !ok2 || !sameExpression(first.X, second.X) {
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
			found = found.or(s.under(s.given(held{store.Val, store, s.startOf(store.Parent())}, value.want), around(store)))
		}
	}
	if zero := zeroValue(value.v.Type()); zero != nil && !setsNext(object, key) {
		found = found.or(give(fits(zero.Value, value.want)))
	}
	return found
}
