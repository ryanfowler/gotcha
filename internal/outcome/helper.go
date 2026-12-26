package outcome

import (
	"go/constant"
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// Condition is the result of a branch.
type Condition struct {
	Value ssa.Value
	Holds bool
}

// Contradict reports whether no run has all the results of conditions, because the code of a helper function excludes
// this. For example, valid(mode) is true only for some modes, and the other conditions exclude all of them:
//
//	func valid(mode string) bool { return mode == "read" || mode == "write" }
//
// The conditions are from one path of one function.
func (r *Results) Contradict(conditions []Condition) bool {
	return slices.ContainsFunc(conditions, func(c Condition) bool {
		call, want, ok := helperResult(c)
		if !ok {
			return false
		}
		fn := call.Call.StaticCallee()
		known := make(map[ssa.Value][]comparison) // about the parameters of fn
		for i, arg := range call.Call.Args {
			if i >= len(fn.Params) || !r.oneValue(arg) {
				continue
			}
			for _, other := range conditions {
				if about, ok := comparisonOf(other); ok && about.v == arg {
					known[fn.Params[i]] = append(known[fn.Params[i]], about)
				}
			}
		}
		return len(known) > 0 && !canGive(fn, want, known)
	})
}

// oneValue reports whether v has only one value during a run of its function.
func (r *Results) oneValue(v ssa.Value) bool {
	instr, ok := v.(ssa.Instruction)
	if !ok {
		_, ok := v.(*ssa.Parameter)
		return ok
	}
	return !r.prog.LoopBlocks(instr.Parent())[instr.Block()]
}

// wanted is a result of a helper function: a bool, or an error that is nil or not nil.
type wanted struct {
	isBool bool
	value  bool // the bool, or true for the error nil
}

// helperResult returns the call of a function with source whose only result c examines.
func helperResult(c Condition) (call *ssa.Call, want wanted, ok bool) {
	cond, holds := engine.PeelNot(c.Value, c.Holds)
	want = wanted{isBool: true, value: holds}
	if test, isTest := cond.(*ssa.BinOp); isTest {
		if !engine.IsNilConst(test.Y) || !isError(test.X.Type()) || test.Op != token.EQL && test.Op != token.NEQ {
			return nil, want, false
		}
		cond, want = test.X, wanted{value: holds == (test.Op == token.EQL)}
	}
	call, ok = cond.(*ssa.Call)
	if !ok || call.Call.StaticCallee() == nil || len(call.Call.StaticCallee().Blocks) == 0 {
		return nil, want, false
	}
	return call, want, call.Call.StaticCallee().Recover == nil
}

// comparison tells if a value is equal to a constant.
type comparison struct {
	v     ssa.Value
	to    constant.Value
	equal bool
}

func comparisonOf(c Condition) (comparison, bool) {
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
	if !ok || k.Value == nil {
		return comparison{}, false
	}
	return comparison{v, k.Value, holds == (test.Op == token.EQL)}, true
}

// implies reports whether c is true in each run in which known is true. The value of known is always the same in one run.
func (r *Results) implies(known, c Condition) bool {
	a, aHolds := engine.PeelNot(known.Value, known.Holds)
	b, bHolds := engine.PeelNot(c.Value, c.Holds)
	if a == b {
		return aHolds == bHolds
	}
	x, ok := comparisonOf(known)
	y, ok2 := comparisonOf(c)
	if !ok || !ok2 || x.v != y.v || !r.oneValue(x.v) {
		return false
	}
	same := constant.Compare(x.to, token.EQL, y.to)
	return x.equal && same == y.equal || !x.equal && !y.equal && same
}

// canGive reports whether fn possibly has the result want if known is true for its parameters.
func canGive(fn *ssa.Function, want wanted, known map[ssa.Value][]comparison) bool {
	// decide returns the bool v, if known tells it.
	decide := func(v ssa.Value) (value, ok bool) {
		v, positive := engine.PeelNot(v, true)
		if k, isConst := v.(*ssa.Const); isConst && k.Value != nil && k.Value.Kind() == constant.Bool {
			return constant.BoolVal(k.Value) == positive, true
		}
		test, isTest := comparisonOf(Condition{v, true})
		if !isTest {
			return false, false
		}
		for _, k := range known[test.v] {
			same := constant.Compare(k.to, token.EQL, test.to)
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
