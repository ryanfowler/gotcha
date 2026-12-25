package misuse

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckIndexes reports a constant index that is not less than the length which the code examined before:
//
//	if len(args) < 2 {
//		return errUsage
//	}
//	open(args[1], args[2]) // panics for two arguments
//
// It also reports a variable index that can be equal to the length:
//
//	if i > len(names) {
//		return ""
//	}
//	return names[i]
//
// It reports only the first such index of each list.
func CheckIndexes(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		var reported []ssa.Value
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if check := inclusiveCheck(instr); check != nil {
					reportInclusive(c, fn, instr, check)
				}
				list, index := constantIndex(instr)
				if list == nil || losesElements(list) || slices.ContainsFunc(reported, func(v ssa.Value) bool { return sameList(v, list) }) {
					continue
				}
				if check, least := leastLength(instr, list); check != nil && least <= index {
					reported = append(reported, list)
					reportIndex(c, fn, instr, check, least, index)
				}
			}
		}
	}
}

// indexed returns the slice or the string from which instr takes an element, and the index.
func indexed(instr ssa.Instruction) (list, index ssa.Value) {
	switch x := instr.(type) {
	case *ssa.IndexAddr:
		list, index = x.X, x.Index
	case *ssa.Index:
		list, index = x.X, x.Index
	case *ssa.Lookup:
		list, index = x.X, x.Index
	default:
		return nil, nil
	}
	switch t := list.Type().Underlying().(type) {
	case *types.Slice:
		return list, index
	case *types.Basic:
		if t.Info()&types.IsString != 0 {
			return list, index
		}
	}
	return nil, nil
}

// constantIndex is like indexed, but returns nil if the index is not a constant.
func constantIndex(instr ssa.Instruction) (list ssa.Value, index int64) {
	list, at := indexed(instr)
	k, ok := at.(*ssa.Const)
	if !ok || k.Value == nil || k.Value.Kind() != constant.Int {
		return nil, 0
	}
	return list, k.Int64()
}

// inclusiveCheck returns the condition that lets the index of instr be equal to the length of its list. It
// returns nil if there is no such condition, or if a different condition also examines the index and the list.
func inclusiveCheck(instr ssa.Instruction) *ssa.If {
	list, index := indexed(instr)
	if list == nil {
		return nil
	}
	if _, isConst := index.(*ssa.Const); isConst {
		return nil
	}
	var check *ssa.If
	known := map[*ssa.If]bool{}
	other := false
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		known[branch] = true
		x, ok := branch.Cond.(*ssa.BinOp)
		if ok {
			op, left, right := x.Op, x.X, x.Y
			if _, isConst := left.(*ssa.Const); isConst || isLengthOf(left, list) {
				op, left, right = mirrored(op), right, left
			}
			if !holds {
				op = negated(op)
			}
			if op == token.LEQ && left == index && isLengthOf(right, list) {
				check = branch
				return
			}
			if _, isConst := right.(*ssa.Const); isConst && left == index && (op == token.GEQ || op == token.GTR || op == token.NEQ) {
				return // a lower limit, or one other index
			}
		}
		other = other || dependsOn(branch.Cond, index, 0) || dependsOn(branch.Cond, list, 0)
	})
	if check == nil || other || listChanges(list, check, instr) || examinedElsewhere(instr, index, known) || examinedElsewhere(instr, list, known) {
		return nil
	}
	return check
}

// losesElements reports whether a loop removes elements from list. The number of the elements that it removes
// at a time can show the length, as in `for len(b) > 0 { use(b[0], b[1]); b = b[2:] }`.
func losesElements(list ssa.Value) bool {
	phi, ok := list.(*ssa.Phi)
	return ok && slices.ContainsFunc(phi.Edges, func(v ssa.Value) bool {
		part, ok := v.(*ssa.Slice)
		return ok && part.X == list
	})
}

// leastLength returns the smallest length that list can have at instr, and the condition that shows it. It
// returns nil if no condition gives a length of at least 1, or if a condition examines the list in a way that
// gotcha does not know.
func leastLength(instr ssa.Instruction, list ssa.Value) (check *ssa.If, least int64) {
	known := map[*ssa.If]bool{}
	excluded := map[int64]*ssa.If{}
	exact, unknown := false, false
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		known[branch] = true
		op, n, ok := lengthCondition(branch.Cond, holds, list)
		if !ok {
			unknown = unknown || dependsOn(branch.Cond, list, 0)
			return
		}
		switch op {
		case token.NEQ:
			excluded[n] = branch
			return
		case token.GTR:
			n++
		case token.LSS, token.LEQ: // an upper limit
			return
		}
		exact = exact || op == token.EQL
		if n > least {
			check, least = branch, n
		}
	})
	for excluded[least] != nil {
		check = excluded[least]
		least++
	}
	if check == nil || unknown || !exact && isSubmatch(list) || listChanges(list, check, instr) || examinedElsewhere(instr, list, known) {
		return nil, 0
	}
	return check, least
}

// examinedElsewhere reports whether a condition before instr depends on the list, but has no known result at
// instr. Such a condition is part of a larger check, or of a switch statement whose cases continue at one place.
func examinedElsewhere(instr ssa.Instruction, list ssa.Value, known map[*ssa.If]bool) bool {
	for b := instr.Block().Idom(); b != nil; b = b.Idom() {
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if ok && !known[branch] && dependsOn(branch.Cond, list, 0) {
			return true
		}
	}
	return false
}

// isSubmatch reports whether list is the result of a regular expression, of the standard library or of a similar
// package. Its length is always the same if there is a match, so a check that it is not empty is sufficient.
func isSubmatch(list ssa.Value) bool {
	call, ok := list.(*ssa.Call)
	if !ok {
		return false
	}
	callee := call.Call.StaticCallee()
	return callee != nil && strings.Contains(callee.Name(), "Submatch")
}

// lengthCondition returns the comparison of the length of list with n that is true if cond has the given result.
func lengthCondition(cond ssa.Value, holds bool, list ssa.Value) (op token.Token, n int64, ok bool) {
	x, isBinary := cond.(*ssa.BinOp)
	if !isBinary {
		return 0, 0, false
	}
	op, limit, length := x.Op, x.Y, x.X
	if _, isConst := length.(*ssa.Const); isConst {
		length, limit = limit, length
		op = mirrored(op)
	}
	k, isConst := limit.(*ssa.Const)
	if !isConst || k.Value == nil || k.Value.Kind() != constant.Int || !isLengthOf(length, list) {
		return 0, 0, false
	}
	if !holds {
		op = negated(op)
	}
	return op, k.Int64(), true
}

// sameObjectList reports whether a and b are one value, or read the same variable or the same field of one object.
func sameObjectList(a, b ssa.Value) bool {
	if a == b {
		return true
	}
	switch x := a.(type) {
	case *ssa.UnOp:
		y, ok := b.(*ssa.UnOp)
		return ok && x.Op == token.MUL && y.Op == token.MUL && sameObjectList(x.X, y.X)
	case *ssa.FieldAddr:
		y, ok := b.(*ssa.FieldAddr)
		return ok && x.Field == y.Field && sameObjectList(x.X, y.X)
	}
	return false
}

// listChanges reports whether a variable or a field through which the code reads the list can change. This is so if
// the function stores to it, or calls a function between from and to that possibly does.
func listChanges(list ssa.Value, from, to ssa.Instruction) bool {
	switch x := list.(type) {
	case *ssa.FieldAddr:
		return listChanges(x.X, from, to)
	case *ssa.UnOp:
		if alloc, ok := x.X.(*ssa.Alloc); ok {
			return inspect.AllocMutatedBetween(alloc, from, to)
		}
		if global, ok := x.X.(*ssa.Global); ok && global.Pkg == to.Parent().Pkg {
			return true // any function of the package can change it
		}
		stores := 0
		for _, b := range to.Parent().Blocks {
			for _, instr := range b.Instrs {
				if store, ok := instr.(*ssa.Store); ok && inspect.SameStorage(store.Addr, x.X) {
					stores++
				}
			}
		}
		return stores > 0 || inspect.ReplacedBetween(x, from, to) || listChanges(x.X, from, to)
	}
	return false
}

func isLengthOf(v, list ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	return ok && inspect.IsBuiltin(&call.Call, "len") && sameObjectList(call.Call.Args[0], list)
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

func reportIndex(c *inspect.Checker, fn *ssa.Function, use ssa.Instruction, check *ssa.If, least, index int64) {
	c.Emit(fn, report.RuleIndexPastCheck, engine.PosOf(use), engine.Frame(fn).RelString(c.Pass.Pkg),
		"an index is not less than the examined length",
		fmt.Sprintf("the check at %s shows only that the length is at least %d, so the index %d can be out of range, and the code then panics; examine if the length is at least %d",
			c.At(check.Cond.Pos()), least, index, index+1),
		[]report.Evidence{
			{Pos: check.Cond.Pos(), Label: fmt.Sprintf("the code continues if the length is at least %d", least)},
			{Pos: engine.PosOf(use), Label: fmt.Sprintf("the index %d needs a length of at least %d", index, index+1), Kind: report.StepConflict},
		})
}

func reportInclusive(c *inspect.Checker, fn *ssa.Function, use ssa.Instruction, check *ssa.If) {
	c.Emit(fn, report.RuleIndexPastCheck, engine.PosOf(use), engine.Frame(fn).RelString(c.Pass.Pkg),
		"an index can be equal to the length",
		fmt.Sprintf("the check at %s lets the index be equal to the length, but the last element is at the length minus one, so the code panics; compare with < and not with <=, or with >= and not with >",
			c.At(check.Cond.Pos())),
		[]report.Evidence{
			{Pos: check.Cond.Pos(), Label: "the code continues if the index is equal to the length"},
			{Pos: engine.PosOf(use), Label: "no element has this index", Kind: report.StepConflict},
		})
}
