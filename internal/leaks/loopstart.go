package leaks

import (
	"go/constant"
	"go/token"
	"go/types"
	"math"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// A loop over a value that always has an element has an iteration:
//
//	for id, name := range map[int]string{web: "web", push: "push"} {
//		loggers[id] = newLogger(file, name)
//	}
//
// A path that goes from the code before the loop directly to the code after it does
// not exist.

// decidedStep returns the block that comes after to on a path that gets there from
// block from. It returns nil if the step to block to does not decide the branch at the
// end of the block.
func decidedStep(from, to *ssa.BasicBlock) *ssa.BasicBlock {
	// If the two sides of a branch go to the block, the step does not tell the edge.
	if len(to.Instrs) == 0 || len(from.Succs) == 2 && from.Succs[0] == from.Succs[1] {
		return nil
	}
	branch, ok := to.Instrs[len(to.Instrs)-1].(*ssa.If)
	if !ok {
		return nil
	}
	switch v := valueAfter(branch.Cond, from, to); {
	case v == nil || v.Kind() != constant.Bool:
		return nil
	case constant.BoolVal(v):
		return to.Succs[0]
	}
	return to.Succs[1]
}

// valueAfter returns the constant that v, an operand of the branch at the end of block
// to, has after a step from block from to block to. It returns nil if v is not known.
func valueAfter(v ssa.Value, from, to *ssa.BasicBlock) constant.Value {
	switch x := v.(type) {
	case *ssa.Const:
		return x.Value
	case *ssa.Call:
		if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "len" {
			return literalLength(x.Call.Args[0])
		}
	}
	// A value from a different block can be from an earlier iteration.
	if instr, ok := v.(ssa.Instruction); !ok || instr.Block() != to {
		return nil
	}
	switch x := v.(type) {
	case *ssa.Phi:
		if k, ok := x.Edges[slices.Index(to.Preds, from)].(*ssa.Const); ok {
			return k.Value
		}
	case *ssa.UnOp:
		if x.Op != token.NOT {
			return nil
		}
		if operand := valueAfter(x.X, from, to); operand != nil {
			return constant.UnaryOp(token.NOT, operand, 0)
		}
	case *ssa.BinOp:
		isText := isBasic(x.X.Type(), types.IsString) && (x.Op == token.EQL || x.Op == token.NEQ)
		if !isText && !isBasic(x.X.Type(), types.IsInteger) {
			return nil
		}
		a, b := valueAfter(x.X, from, to), valueAfter(x.Y, from, to)
		if a == nil || b == nil {
			return nil
		}
		switch x.Op {
		case token.ADD:
			// Each integer type can hold these sums. A different sum can overflow.
			sum, exact := constant.Int64Val(constant.BinaryOp(a, token.ADD, b))
			if exact && 0 <= sum && sum <= math.MaxInt8 {
				return constant.MakeInt64(sum)
			}
		case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
			return constant.MakeBool(constant.Compare(a, x.Op, b))
		}
	case *ssa.Extract:
		next, ok := x.Tuple.(*ssa.Next)
		if !ok || x.Index != 0 || to.Dominates(from) {
			return nil
		}
		if rng, ok := next.Iter.(*ssa.Range); ok && hasEntry(rng) {
			return constant.MakeBool(true)
		}
	}
	return nil
}

// literalLength returns the length of v if v is a slice of a complete array, for example
// a slice literal. If not, it returns nil.
func literalLength(v ssa.Value) constant.Value {
	s, ok := v.(*ssa.Slice)
	if !ok || s.Low != nil || s.High != nil {
		return nil
	}
	p, ok := s.X.Type().Underlying().(*types.Pointer)
	if !ok {
		return nil
	}
	array, ok := p.Elem().Underlying().(*types.Array)
	if !ok {
		return nil
	}
	return constant.MakeInt64(array.Len())
}

// hasEntry reports whether the map of rng always has an entry when the loop starts: the
// function makes the map, adds an entry, and gives the map to no code that can remove it.
func hasEntry(rng *ssa.Range) bool {
	m, ok := rng.X.(*ssa.MakeMap)
	if !ok {
		return false
	}
	added := false
	for _, use := range *m.Referrers() {
		switch x := use.(type) {
		case *ssa.DebugRef, *ssa.Lookup, *ssa.Range:
		case *ssa.MapUpdate:
			if x.Map != m || x.Value == m {
				return false
			}
			added = added || engine.Dominates(x, rng)
		case *ssa.Call:
			if b, ok := x.Call.Value.(*ssa.Builtin); !ok || b.Name() != "len" {
				return false
			}
		default:
			return false
		}
	}
	return added
}
