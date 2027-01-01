package misuse

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"math"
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
// A constant limit of a slice expression, as in args[3:], is such an index too, and so is a number that encoding/binary reads.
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
				use := usedPart(instr)
				if use.list == nil || losesElements(use.list) || slices.ContainsFunc(reported, func(v ssa.Value) bool { return sameList(v, use.list) }) {
					continue
				}
				if check, least := leastLength(instr, use.list); check != nil && least < use.length && !(least == 1 && use.ofValue) && !isLargeEnough(c, instr, use) {
					reported = append(reported, use.list)
					reportUse(c, fn, instr, check, least, use)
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
	index, ok := constantInt(at)
	if !ok {
		return nil, 0
	}
	return list, index
}

// A listUse is code that panics if a list does not have a minimum length.
type listUse struct {
	list   ssa.Value
	length int64 // the minimum length
	room   int64 // the capacity that is sufficient, also for a shorter list, or 0 if only the length counts
	// anyRoom tells that the code needs a capacity which is not constant, as in list[:3:n]. No known size is then sufficient.
	anyRoom bool
	what    string // the part of the list, as in "the index 2"
	// ofValue tells that the list has the bytes of a value. A check that it is not empty then only asks if there is a value, and
	// the size comes from the code that wrote it.
	ofValue bool
}

// numberSizes has the number of bytes that the functions of encoding/binary read.
var numberSizes = map[string]int64{"Uint16": 2, "Uint32": 4, "Uint64": 8}

// usedPart returns the use of a constant part of a list in instr, or a use without a list.
func usedPart(instr ssa.Instruction) listUse {
	if list, index := constantIndex(instr); list != nil {
		return listUse{list: list, length: index + 1, what: fmt.Sprintf("the index %d", index)}
	}
	switch x := instr.(type) {
	case *ssa.Slice:
		return slicedPart(x)
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		if callee == nil || callee.Pkg() == nil || callee.Pkg().Path() != "encoding/binary" || numberSizes[callee.Name()] == 0 {
			break
		}
		args := x.Call.Args
		list, start, size := args[len(args)-1], int64(0), numberSizes[callee.Name()]
		if part, ok := list.(*ssa.Slice); ok && part.High == nil && part.Low != nil {
			low, isConst := constantInt(part.Low)
			if !isConst {
				break
			}
			list, start = part.X, low
		}
		return listUse{list: list, length: start + size, what: fmt.Sprintf("the number of %d bytes at %d", size, start), ofValue: true}
	}
	return listUse{}
}

// slicedPart returns the use of a list in a slice expression with constant limits.
func slicedPart(x *ssa.Slice) listUse {
	ofValue, isSlice := false, false
	switch t := x.X.Type().Underlying().(type) {
	case *types.Slice:
		isSlice = true
		ofValue = types.Identical(t.Elem().Underlying(), types.Typ[types.Byte])
		if x.High != nil && hasSpareCapacity(x.X) {
			return listUse{}
		}
	case *types.Basic:
		if t.Info()&types.IsString == 0 {
			return listUse{}
		}
	default:
		return listUse{}
	}
	limit := x.High
	if limit == nil {
		limit = x.Low
	}
	n, ok := constantInt(limit)
	if !ok || n <= 0 {
		return listUse{}
	}
	use := listUse{list: x.X, length: n, what: fmt.Sprintf("the limit %d of the slice expression", n), ofValue: ofValue}
	switch {
	case !isSlice || x.High == nil:
	case x.Max == nil:
		use.room = n
	default:
		use.room, ok = constantInt(x.Max)
		use.anyRoom = !ok
	}
	return use
}

// isLargeEnough reports whether the list surely has the size that the use needs, for a reason that is not in the conditions of the
// function: a function that makes the list, or one that examines it, shows the size.
func isLargeEnough(c *inspect.Checker, instr ssa.Instruction, use listUse) bool {
	if use.anyRoom {
		return false
	}
	size := c.LeastSize(use.list, instr)
	if use.room > 0 {
		return size.Cap >= use.room
	}
	return size.Len >= use.length
}

// hasSpareCapacity reports whether the capacity of the list is possibly larger than its length on purpose. The upper limit of a
// slice expression can then be larger than the length.
func hasSpareCapacity(list ssa.Value) bool {
	switch x := list.(type) {
	case *ssa.MakeSlice, *ssa.Slice, *ssa.Phi:
		return true
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		return callee == nil || callee.Name() == "Bytes"
	}
	return false
}

// constantInt returns the value of v if it is a constant integer.
func constantInt(v ssa.Value) (int64, bool) {
	k, ok := v.(*ssa.Const)
	if !ok || k.Value == nil || k.Value.Kind() != constant.Int {
		return 0, false
	}
	return k.Int64(), true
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
				op, left, right = inspect.Mirrored(op), right, left
			}
			if !holds {
				op = inspect.Negated(op)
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
		for v != list {
			part, ok := v.(*ssa.Slice) // possibly in more than one step
			if !ok {
				return false
			}
			v = part.X
		}
		return true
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
			if n == math.MaxInt64 {
				return // never true
			}
			n++
		case token.LSS, token.LEQ: // an upper limit
			return
		}
		exact = exact || op == token.EQL
		if n > least {
			check, least = branch, n
		}
	})
	for least < math.MaxInt64 && excluded[least] != nil {
		check = excluded[least]
		least++
	}
	if check == nil || unknown || !exact && isMatch(list) || listChanges(list, check, instr) || examinedElsewhere(instr, list, known) {
		return nil, 0
	}
	return check, least
}

// examinedElsewhere reports whether a condition before instr depends on the list, but has no known result at
// instr. Such a condition is part of a larger check, or of a switch statement whose cases continue at one place:
//
//	if name == "" && len(args) < 2 {
//		return errUsage
//	} else if name == "" {
//		name = args[1]
//	}
func examinedElsewhere(instr ssa.Instruction, list ssa.Value, known map[*ssa.If]bool) bool {
	return slices.ContainsFunc(instr.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		return ok && !known[branch] && dependsOn(branch.Cond, list, 0) && !engine.Dominates(instr, branch) && engine.MayPrecede(branch, instr, nil)
	})
}

// isMatch reports whether list is the result of a regular expression, of the standard library or of a similar
// package. Its length is always the same if there is a match, so a check that it is not empty is sufficient.
// The list can also come from the first of some expressions that matches.
func isMatch(list ssa.Value) bool {
	results := []ssa.Value{list}
	if phi, ok := list.(*ssa.Phi); ok {
		results = phi.Edges
	}
	return !slices.ContainsFunc(results, func(result ssa.Value) bool {
		call, ok := result.(*ssa.Call)
		if !ok {
			return !engine.IsNilConst(result)
		}
		callee := call.Call.StaticCallee()
		return callee == nil || !strings.Contains(callee.Name(), "Submatch") &&
			!engine.SSAFuncIs(callee, "(*regexp.Regexp).FindIndex", "(*regexp.Regexp).FindStringIndex")
	})
}

// lengthCondition returns the comparison of the length of list with n that is true if cond has the given result.
func lengthCondition(cond ssa.Value, holds bool, list ssa.Value) (op token.Token, n int64, ok bool) {
	size, op, n, ok := inspect.SizeTest(cond, holds)
	return op, n, ok && isLengthOf(size, list)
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
		return engine.AnyInstr(to.Parent(), func(instr ssa.Instruction) bool {
			store, ok := instr.(*ssa.Store)
			return ok && inspect.SameStorage(store.Addr, x.X)
		}) || inspect.ReplacedBetween(x, from, to) || listChanges(x.X, from, to)
	}
	return false
}

func isLengthOf(v, list ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	return ok && inspect.IsBuiltin(&call.Call, "len") && engine.SameAddress(call.Call.Args[0], list)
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

func reportUse(c *inspect.Checker, fn *ssa.Function, instr ssa.Instruction, check *ssa.If, least int64, use listUse) {
	c.Emit(fn, report.RuleIndexPastCheck, engine.PosOf(instr), engine.Frame(fn).RelString(c.Pass.Pkg),
		"an index is not less than the examined length",
		fmt.Sprintf("the check at %s shows only that the length is at least %d, so %s can be out of range, and the code then panics; examine if the length is at least %d",
			c.At(check.Cond.Pos()), least, use.what, use.length),
		[]report.Evidence{
			{Pos: check.Cond.Pos(), Label: fmt.Sprintf("the code continues if the length is at least %d", least)},
			{Pos: engine.PosOf(instr), Label: fmt.Sprintf("%s needs a length of at least %d", use.what, use.length), Kind: report.StepConflict},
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
