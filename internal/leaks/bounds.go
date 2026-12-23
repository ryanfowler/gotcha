package leaks

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkIndexes reports a constant index that is not less than the length which the code examined before:
//
//	if len(args) < 2 {
//		return errUsage
//	}
//	open(args[1], args[2]) // panics for two arguments
func (c *checker) checkIndexes() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				list, index := constantIndex(instr)
				if list == nil {
					continue
				}
				if check, least := c.leastLength(instr, list); check != nil && least <= index {
					c.reportIndex(fn, instr, check, least, index)
				}
			}
		}
	}
}

// constantIndex returns the slice or the string from which instr takes an element at a constant index.
func constantIndex(instr ssa.Instruction) (list ssa.Value, index int64) {
	var at ssa.Value
	switch x := instr.(type) {
	case *ssa.IndexAddr:
		list, at = x.X, x.Index
	case *ssa.Index:
		list, at = x.X, x.Index
	case *ssa.Lookup:
		list, at = x.X, x.Index
	default:
		return nil, 0
	}
	switch t := list.Type().Underlying().(type) {
	case *types.Slice:
	case *types.Basic:
		if t.Info()&types.IsString == 0 {
			return nil, 0
		}
	default:
		return nil, 0
	}
	k, ok := at.(*ssa.Const)
	if !ok || k.Value == nil || k.Value.Kind() != constant.Int {
		return nil, 0
	}
	return list, k.Int64()
}

// leastLength returns the smallest length that list can have at instr, and the condition that shows it. It
// returns nil if no condition gives a length of at least 1, or if a condition examines the list in a way that
// gotcha does not know.
func (c *checker) leastLength(instr ssa.Instruction, list ssa.Value) (check *ssa.If, least int64) {
	unknown := false
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		n, ok, uses := lengthBound(branch.Cond, holds, list)
		if ok && n > least {
			check, least = branch, n
		}
		unknown = unknown || uses && !ok
	})
	if unknown {
		return nil, 0
	}
	return check, least
}

// lengthBound returns the smallest length of list if the condition has the given result. uses reports that the
// condition depends on the list.
func lengthBound(cond ssa.Value, holds bool, list ssa.Value) (n int64, ok, uses bool) {
	x, isBinary := cond.(*ssa.BinOp)
	if !isBinary {
		return 0, false, dependsOn(cond, list, 0)
	}
	op, limit := x.Op, x.Y
	length := x.X
	if _, isConst := length.(*ssa.Const); isConst {
		length, limit = limit, length
		op = mirrored(op)
	}
	k, isConst := limit.(*ssa.Const)
	if !isConst || k.Value == nil || k.Value.Kind() != constant.Int || !isLengthOf(length, list) {
		return 0, false, dependsOn(cond, list, 0)
	}
	if !holds {
		op = negated(op)
	}
	switch op {
	case token.GEQ, token.EQL:
		return k.Int64(), true, true
	case token.GTR:
		return k.Int64() + 1, true, true
	case token.NEQ:
		if k.Int64() == 0 {
			return 1, true, true
		}
	}
	return 0, true, true // an upper limit
}

func isLengthOf(v, list ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	return ok && isBuiltin(&call.Call, "len") && sameList(call.Call.Args[0], list)
}

func mirrored(op token.Token) token.Token {
	switch op {
	case token.LSS:
		return token.GTR
	case token.LEQ:
		return token.GEQ
	case token.GTR:
		return token.LSS
	case token.GEQ:
		return token.LEQ
	}
	return op
}

func negated(op token.Token) token.Token {
	switch op {
	case token.LSS:
		return token.GEQ
	case token.LEQ:
		return token.GTR
	case token.GTR:
		return token.LEQ
	case token.GEQ:
		return token.LSS
	case token.EQL:
		return token.NEQ
	case token.NEQ:
		return token.EQL
	}
	return op
}

// maxConditionDepth is the number of steps that dependsOn follows.
const maxConditionDepth = 6

// dependsOn reports whether v comes from the list as a whole, or from its length. One element of the list does
// not count.
func dependsOn(v, list ssa.Value, depth int) bool {
	if sameList(v, list) {
		return true
	}
	instr, ok := v.(ssa.Instruction)
	if !ok {
		return false
	}
	if depth == maxConditionDepth {
		return true
	}
	if element, _ := constantIndex(instr); element != nil {
		return false
	}
	for _, operand := range instr.Operands(nil) {
		if *operand != nil && dependsOn(*operand, list, depth+1) {
			return true
		}
	}
	return false
}

func (c *checker) reportIndex(fn *ssa.Function, use ssa.Instruction, check *ssa.If, least, index int64) {
	c.emit(fn, report.RuleIndexPastCheck, engine.PosOf(use), engine.Frame(fn).RelString(c.pass.Pkg),
		"an index is not less than the examined length",
		fmt.Sprintf("the check at %s shows only that the length is at least %d, so the index %d can be out of range, and the code then panics; examine if the length is at least %d",
			c.at(check.Cond.Pos()), least, index, index+1),
		[]report.Evidence{
			{Pos: check.Cond.Pos(), Label: fmt.Sprintf("the code continues if the length is at least %d", least)},
			{Pos: engine.PosOf(use), Label: fmt.Sprintf("the index %d needs a length of at least %d", index, index+1), Kind: report.StepConflict},
		})
}
