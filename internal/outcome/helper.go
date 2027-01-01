package outcome

import (
	"go/constant"
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// condition is the result of a branch.
type condition struct {
	Value ssa.Value
	Holds bool
}

// wanted is a result of a helper function: a bool, or an error that is nil or not nil.
type wanted struct {
	isBool bool
	value  bool // the bool, or true for the error nil
}

// comparison tells if a value is equal to a constant. to is nil for the constant nil.
type comparison struct {
	v     ssa.Value
	to    constant.Value
	equal bool
}

func comparisonOf(c condition) (comparison, bool) {
	cond, holds := engine.PeelNot(c.Value, c.Holds)
	test, ok := cond.(*ssa.BinOp)
	if !ok || test.Op != token.EQL && test.Op != token.NEQ {
		return comparison{}, false
	}
	v, other := test.X, test.Y
	if _, ok := v.(*ssa.Const); ok {
		v, other = other, v
	}
	k, ok := other.(*ssa.Const)
	if !ok || k.Value == nil && !k.IsNil() {
		return comparison{}, false
	}
	return comparison{v, k.Value, holds == (test.Op == token.EQL)}, true
}

// canGive reports whether fn possibly has the result want if known is true for its parameters. For example, valid(mode) is true only
// for some modes, and the conditions of a way can exclude all of them:
//
//	func valid(mode string) bool { return mode == "read" || mode == "write" }
func canGive(fn *ssa.Function, want wanted, known map[ssa.Value][]comparison) bool {
	// decide returns the bool v, if known tells it.
	decide := func(v ssa.Value) (value, ok bool) {
		v, positive := engine.PeelNot(v, true)
		if k, isConst := v.(*ssa.Const); isConst && k.Value != nil && k.Value.Kind() == constant.Bool {
			return constant.BoolVal(k.Value) == positive, true
		}
		test, isTest := comparisonOf(condition{v, true})
		if !isTest {
			return false, false
		}
		for _, k := range known[test.v] {
			same := k.to == nil && test.to == nil || k.to != nil && test.to != nil && constant.Compare(k.to, token.EQL, test.to)
			if k.equal || same {
				return ((k.equal && same) == test.equal) == positive, true
			}
		}
		return false, false
	}
	type step struct{ from, to *ssa.BasicBlock }
	seen := make(map[step]bool)
	work := []step{{nil, fn.Blocks[0]}}
	for len(work) > 0 {
		s := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[s] {
			continue
		}
		seen[s] = true
		// at returns the value of v on this step.
		at := func(v ssa.Value) ssa.Value {
			if phi, ok := v.(*ssa.Phi); ok && phi.Block() == s.to && s.from != nil {
				return phi.Edges[slices.Index(s.to.Preds, s.from)]
			}
			return v
		}
		switch last := s.to.Instrs[len(s.to.Instrs)-1].(type) {
		case *ssa.Return:
			if len(last.Results) == 0 {
				return true
			}
			result := at(last.Results[len(last.Results)-1])
			if want.isBool {
				if value, ok := decide(result); !ok || value == want.value {
					return true
				}
			} else if isNil := engine.IsNilConst(result); isNil == want.value || !isNil && !newError(result) {
				return true
			}
		case *ssa.If:
			if value, ok := decide(at(last.Cond)); ok {
				next := s.to.Succs[1]
				if value {
					next = s.to.Succs[0]
				}
				work = append(work, step{s.to, next})
				continue
			}
			work = append(work, step{s.to, s.to.Succs[0]}, step{s.to, s.to.Succs[1]})
		default:
			for _, succ := range s.to.Succs {
				work = append(work, step{s.to, succ})
			}
		}
	}
	return false
}

// comparesWithNil reports whether the code of a function compares its parameter p with nil.
func comparesWithNil(p *ssa.Parameter) bool {
	return slices.ContainsFunc(*p.Referrers(), func(ref ssa.Instruction) bool {
		test, ok := ref.(*ssa.BinOp)
		return ok && (engine.IsNilConst(test.X) || engine.IsNilConst(test.Y))
	})
}

// newError reports whether err is surely not nil: the code makes it.
func newError(err ssa.Value) bool {
	switch x := err.(type) {
	case *ssa.MakeInterface:
		return true
	case *ssa.Call:
		return engine.SSAFuncIs(x.Call.StaticCallee(), "errors.New", "fmt.Errorf")
	}
	return false
}
