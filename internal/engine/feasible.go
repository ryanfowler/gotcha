package engine

import (
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"
)

// MutuallyExclusive reports whether dominating branch conditions of a and b
// (within the same SSA function) are contradictory, so no single execution path
// can reach both instructions.
//
// It correlates boolean flags (including negated forms via PeelNot), nil checks,
// relational comparisons on the same pair of SSA values, and constant equality
// or ordered-interval comparisons on the same SSA value. Ordered comparisons on
// floating-point values are treated conservatively to remain sound under NaN.
func MutuallyExclusive(a, b ssa.Instruction) bool {
	if a == nil || b == nil || a == b || a.Parent() == nil || a.Parent() != b.Parent() {
		return false
	}
	var factsA []pathFact
	VisitConditions(a, func(branch *ssa.If, holds bool) bool {
		factsA = append(factsA, extractPathFact(branch, holds))
		return true
	})
	if len(factsA) == 0 {
		return false
	}
	exclusive := false
	VisitConditions(b, func(branch *ssa.If, holds bool) bool {
		fb := extractPathFact(branch, holds)
		for _, fa := range factsA {
			if factsContradict(fa, fb) {
				exclusive = true
				return false
			}
		}
		return true
	})
	return exclusive
}

type pathFact struct {
	boolVal   ssa.Value
	boolHolds bool

	hasCmp bool
	op     token.Token
	lhs    ssa.Value
	rhs    ssa.Value
	float  bool
}

func extractPathFact(branch *ssa.If, holds bool) pathFact {
	cond, holds := PeelNot(branch.Cond, holds)
	f := pathFact{
		boolVal:   cond,
		boolHolds: holds,
	}
	bin, ok := cond.(*ssa.BinOp)
	if !ok || !isComparisonOp(bin.Op) {
		return f
	}
	float := isFloatType(bin.X.Type()) || isFloatType(bin.Y.Type())
	op := bin.Op
	if !holds {
		op, ok = negateCmpOp(op, float)
		if !ok {
			return f
		}
	}
	lhs, rhs := bin.X, bin.Y
	if _, lConst := lhs.(*ssa.Const); lConst {
		if _, rConst := rhs.(*ssa.Const); !rConst {
			lhs, rhs = rhs, lhs
			op = flipCmpOp(op)
		}
	}
	f.hasCmp = true
	f.op = op
	f.lhs = lhs
	f.rhs = rhs
	f.float = float
	return f
}

func factsContradict(a, b pathFact) bool {
	if a.boolVal == b.boolVal && a.boolHolds != b.boolHolds {
		return true
	}
	if !a.hasCmp || !b.hasCmp {
		return false
	}
	float := a.float || b.float
	if a.lhs == b.lhs && a.rhs == b.rhs {
		if opsContradict(a.op, b.op, float) {
			return true
		}
	}
	if a.lhs == b.rhs && a.rhs == b.lhs {
		if opsContradict(a.op, flipCmpOp(b.op), float) {
			return true
		}
	}
	if a.lhs == b.lhs {
		c1, ok1 := a.rhs.(*ssa.Const)
		c2, ok2 := b.rhs.(*ssa.Const)
		if ok1 && ok2 {
			if c1.IsNil() && c2.IsNil() {
				return opsContradict(a.op, b.op, false)
			}
			if !float && c1.Value != nil && c2.Value != nil && c1.Value.Kind() == c2.Value.Kind() {
				return constFactsContradict(a.op, c1.Value, b.op, c2.Value)
			}
		}
	}
	return false
}

func opsContradict(op1, op2 token.Token, float bool) bool {
	if (op1 == token.EQL && op2 == token.NEQ) || (op1 == token.NEQ && op2 == token.EQL) {
		return true
	}
	if float {
		return false
	}
	switch op1 {
	case token.EQL:
		return op2 == token.LSS || op2 == token.GTR
	case token.LSS:
		return op2 == token.EQL || op2 == token.GEQ || op2 == token.GTR
	case token.LEQ:
		return op2 == token.GTR
	case token.GTR:
		return op2 == token.EQL || op2 == token.LEQ || op2 == token.LSS
	case token.GEQ:
		return op2 == token.LSS
	}
	return false
}

func constFactsContradict(op1 token.Token, v1 constant.Value, op2 token.Token, v2 constant.Value) bool {
	if v1.Kind() == constant.Unknown || v2.Kind() == constant.Unknown {
		return false
	}
	ordered := isOrderedConstKind(v1.Kind())
	if op1 == token.EQL {
		if !ordered && op2 != token.EQL && op2 != token.NEQ {
			return false
		}
		return !constant.Compare(v1, op2, v2)
	}
	if op2 == token.EQL {
		if !ordered && op1 != token.EQL && op1 != token.NEQ {
			return false
		}
		return !constant.Compare(v2, op1, v1)
	}
	if !ordered {
		return false
	}
	return orderedIntervalsDisjoint(op1, v1, op2, v2) || orderedIntervalsDisjoint(op2, v2, op1, v1)
}

// orderedIntervalsDisjoint reports whether an upper bound (op1, v1) and a lower
// bound (op2, v2) on the same value have no overlap.
func orderedIntervalsDisjoint(upperOp token.Token, upperVal constant.Value, lowerOp token.Token, lowerVal constant.Value) bool {
	switch {
	case upperOp == token.LSS && (lowerOp == token.GTR || lowerOp == token.GEQ):
		return constant.Compare(upperVal, token.LEQ, lowerVal)
	case upperOp == token.LEQ && lowerOp == token.GTR:
		return constant.Compare(upperVal, token.LEQ, lowerVal)
	case upperOp == token.LEQ && lowerOp == token.GEQ:
		return constant.Compare(upperVal, token.LSS, lowerVal)
	default:
		return false
	}
}

func isComparisonOp(op token.Token) bool {
	switch op {
	case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
		return true
	}
	return false
}

func negateCmpOp(op token.Token, float bool) (token.Token, bool) {
	switch op {
	case token.EQL:
		return token.NEQ, true
	case token.NEQ:
		return token.EQL, true
	}
	if float {
		return 0, false
	}
	switch op {
	case token.LSS:
		return token.GEQ, true
	case token.LEQ:
		return token.GTR, true
	case token.GTR:
		return token.LEQ, true
	case token.GEQ:
		return token.LSS, true
	}
	return 0, false
}

func flipCmpOp(op token.Token) token.Token {
	switch op {
	case token.LSS:
		return token.GTR
	case token.LEQ:
		return token.GEQ
	case token.GTR:
		return token.LSS
	case token.GEQ:
		return token.LEQ
	default:
		return op
	}
}

func isFloatType(t types.Type) bool {
	if t == nil {
		return false
	}
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&types.IsFloat != 0
}

func isOrderedConstKind(k constant.Kind) bool {
	return k == constant.Int || k == constant.Float || k == constant.String
}
