package engine

import (
	"go/constant"
	"go/token"
	"go/types"
	"math"
	"slices"

	"golang.org/x/tools/go/ssa"
)

// Unlimited is the result of Iterations if the number has no known limit.
const Unlimited = 1 << 20

// manyRuns is a number of runs that no small loop has.
const manyRuns = 100

// RunsMany reports whether the loops of a function run instr many times: they have no known limit, or a large one.
func RunsMany(instr ssa.Instruction) bool { return Iterations(instr, nil) >= manyRuns }

// Iterations returns how many times the loops of a function run instr, or Unlimited if that is not known. A loop for
// whose body the function skip returns true does not count; skip can be nil.
func Iterations(instr ssa.Instruction, skip func(body map[*ssa.BasicBlock]bool) bool) int {
	return iterations(instr, skip, func(limit ssa.Value, _ token.Token) (int64, bool) { return ConstantLen(limit) })
}

// AtMostOnce reports whether the loops of a function run instr one time or never.
func (p *Program) AtMostOnce(instr ssa.Instruction) bool {
	return iterations(instr, nil, func(limit ssa.Value, op token.Token) (int64, bool) {
		n, ok := ConstantLen(limit)
		if ok || op != token.LSS && op != token.LEQ {
			return n, ok
		}
		if call, ok := limit.(*ssa.Call); ok {
			if builtin, ok := call.Call.Value.(*ssa.Builtin); ok && builtin.Name() == "min" {
				for _, arg := range call.Call.Args {
					if n, ok := ConstantLen(arg); ok {
						return n, true
					}
				}
			}
			return 0, false
		}
		values, _ := p.ValuesOf(limit)
		known := len(values) > 0 && p.KnowsValues(limit)
		for _, value := range values {
			given, ok := ConstantLen(value)
			n, known = max(n, given), known && ok
		}
		return n, known
	}) <= 1
}

// iterations is Iterations with a function that gives the limit, or a larger number, for a comparison of a counter.
func iterations(instr ssa.Instruction, skip func(body map[*ssa.BasicBlock]bool) bool, most func(limit ssa.Value, op token.Token) (int64, bool)) int {
	n := 1
	for hdr := instr.Block(); hdr != nil; hdr = hdr.Idom() {
		if !slices.ContainsFunc(hdr.Preds, func(p *ssa.BasicBlock) bool { return hdr.Dominates(p) }) {
			continue
		}
		body, backEdges := NaturalLoop(hdr)
		if !body[instr.Block()] || skip != nil && skip(body) {
			continue
		}
		runs := Unlimited
		for b := range body {
			if !slices.ContainsFunc(backEdges, func(end *ssa.BasicBlock) bool { return !b.Dominates(end) }) {
				runs = min(runs, limitOf(b, instr, hdr, body, most))
			}
		}
		n = min(n*runs, Unlimited)
	}
	return n
}

// limitOf returns how many times a loop runs instr before the branch at the end of the block test
// ends the loop. It returns Unlimited if the loop does not count from one constant to another
// with a known constant step in the direction of the limit.
func limitOf(test *ssa.BasicBlock, instr ssa.Instruction, hdr *ssa.BasicBlock, body map[*ssa.BasicBlock]bool, most func(ssa.Value, token.Token) (int64, bool)) int {
	branch, ok := lastInstr(test).(*ssa.If)
	if !ok || !body[test.Succs[0]] || body[test.Succs[1]] {
		return Unlimited
	}
	if next, ok := branch.Cond.(*ssa.Extract); ok {
		return entriesOf(next)
	}
	compare, ok := branch.Cond.(*ssa.BinOp)
	if !ok {
		return Unlimited
	}
	limit, ok := most(compare.Y, compare.Op)
	if !ok {
		return Unlimited
	}
	first, step, ok := Counter(compare.X, hdr, body)
	if !ok || step == 0 {
		return Unlimited
	}
	var n int64
	switch {
	case step > 0 && compare.Op == token.LSS:
		if first < limit {
			q := (uint64(limit) - uint64(first) - 1) / uint64(step)
			if q >= Unlimited {
				return Unlimited
			}
			n = int64(q + 1)
		}
	case step > 0 && compare.Op == token.LEQ:
		if first <= limit {
			q := (uint64(limit) - uint64(first)) / uint64(step)
			if q >= Unlimited {
				return Unlimited
			}
			n = int64(q + 1)
		}
	case step == 1 && compare.Op == token.NEQ:
		if first > limit {
			return Unlimited
		}
		diff := uint64(limit) - uint64(first)
		if diff >= Unlimited {
			return Unlimited
		}
		n = int64(diff)
	case step < 0 && compare.Op == token.GTR:
		if first > limit {
			q := (uint64(first) - uint64(limit) - 1) / (uint64(0) - uint64(step))
			if q >= Unlimited {
				return Unlimited
			}
			n = int64(q + 1)
		}
	case step < 0 && compare.Op == token.GEQ:
		if first >= limit {
			q := (uint64(first) - uint64(limit)) / (uint64(0) - uint64(step))
			if q >= Unlimited {
				return Unlimited
			}
			n = int64(q + 1)
		}
	case step == -1 && compare.Op == token.NEQ:
		if first < limit {
			return Unlimited
		}
		diff := uint64(first) - uint64(limit)
		if diff >= Unlimited {
			return Unlimited
		}
		n = int64(diff)
	default:
		return Unlimited
	}
	// The counter must stay in its type: 250 + 10 is 4 for a uint8, and the loop continues.
	lowest, highest := limitsOf(compare.X.Type())
	if first < lowest || first > highest ||
		step > 0 && uint64(n) > (uint64(highest)-uint64(first))/uint64(step) ||
		step < 0 && uint64(n) > (uint64(first)-uint64(lowest))/(uint64(0)-uint64(step)) {
		return Unlimited
	}
	if instr.Block().Dominates(test) {
		n++ // instr runs before the first test
	}
	return int(min(n, Unlimited))
}

// smallSizes has the sizes of a computer on which int, uint, and uintptr have 32 bits.
var smallSizes = types.SizesFor("gc", "386")

// limitsOf returns the smallest and the largest value of an integer type that an int64 can contain. The program can run on a computer
// with 32 bits. For another type, there is no value: lowest is larger than highest.
func limitsOf(t types.Type) (lowest, highest int64) {
	basic, ok := t.Underlying().(*types.Basic)
	if !ok || basic.Info()&types.IsInteger == 0 {
		return 0, -1
	}
	bits := 8 * smallSizes.Sizeof(basic)
	if basic.Info()&types.IsUnsigned != 0 {
		return 0, math.MaxInt64 >> max(63-bits, 0)
	}
	highest = math.MaxInt64 >> (64 - bits)
	return -highest - 1, highest
}

// entriesOf returns the number of entries of the map literal that a range statement reads, or
// Unlimited.
func entriesOf(next *ssa.Extract) int {
	step, ok := next.Tuple.(*ssa.Next)
	if !ok {
		return Unlimited
	}
	made, ok := step.Iter.(*ssa.Range).X.(*ssa.MakeMap)
	if !ok {
		return Unlimited
	}
	n := 0
	for _, ref := range *made.Referrers() {
		switch x := ref.(type) {
		case *ssa.MapUpdate:
			if x.Block() != made.Block() {
				return Unlimited
			}
			n++
		case *ssa.Range, *ssa.DebugRef:
		default:
			return Unlimited
		}
	}
	return n
}

// Counter returns the first value of the loop variable v, and the constant change after each
// iteration. The loop can change the variable before it examines it, as in a loop with range.
// ok is false if the first value or step is not a single known non-zero constant across all edges.
func Counter(v ssa.Value, hdr *ssa.BasicBlock, body map[*ssa.BasicBlock]bool) (first, step int64, ok bool) {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		return capturedCounter(load.X, hdr, body)
	}
	phi, _ := v.(*ssa.Phi)
	next, before := v.(*ssa.BinOp)
	if before {
		phi, _ = next.X.(*ssa.Phi)
	}
	if phi == nil || phi.Block() != hdr {
		return 0, 0, false
	}
	var hasFirst, hasStep bool
	for i, edge := range phi.Edges {
		if !body[hdr.Preds[i]] {
			c, cOk := ConstantLen(edge)
			if !cOk || (hasFirst && c != first) {
				return 0, 0, false
			}
			first, hasFirst = c, true
		} else {
			change, isChange := edge.(*ssa.BinOp)
			if !isChange || change.X != phi {
				return 0, 0, false
			}
			s := stepOf(change)
			if s == 0 || (hasStep && s != step) {
				return 0, 0, false
			}
			step, hasStep = s, true
		}
	}
	if !hasFirst || !hasStep {
		return 0, 0, false
	}
	if before {
		if stepOf(next) != step {
			return 0, 0, false
		}
		if (step > 0 && first > math.MaxInt64-step) || (step < 0 && first < math.MinInt64-step) {
			return 0, 0, false
		}
		first += step
	}
	return first, step, true
}

// stepOf returns the constant that change adds to a variable, or 0.
func stepOf(change *ssa.BinOp) int64 {
	by, ok := ConstantLen(change.Y)
	switch {
	case ok && change.Op == token.ADD:
		return by
	case ok && change.Op == token.SUB:
		return -by
	}
	return 0
}

// capturedCounter is like Counter, for a loop variable that a function literal captures. Each
// iteration then has its own variable, and the last statement of the iteration copies it. The body
// of the loop must not change the variable, as in if retry { i-- }.
func capturedCounter(v ssa.Value, hdr *ssa.BasicBlock, body map[*ssa.BasicBlock]bool) (first, step int64, ok bool) {
	phi, isPhi := v.(*ssa.Phi)
	if !isPhi || phi.Block() != hdr || !isOnlyRead(phi) {
		return 0, 0, false
	}
	var hasFirst, hasStep bool
	for i, edge := range phi.Edges {
		variable, isAlloc := edge.(*ssa.Alloc)
		if !isAlloc {
			return 0, 0, false
		}
		var last ssa.Value
		for _, instr := range variable.Block().Instrs {
			if store, isStore := instr.(*ssa.Store); isStore && store.Addr == variable {
				last = store.Val
			}
		}
		if !body[hdr.Preds[i]] {
			c, cOk := ConstantLen(last)
			if !cOk || (hasFirst && c != first) {
				return 0, 0, false
			}
			first, hasFirst = c, true
		} else {
			change, isChange := last.(*ssa.BinOp)
			if !isChange {
				return 0, 0, false
			}
			load, isLoad := change.X.(*ssa.UnOp)
			if !isLoad || load.Op != token.MUL || load.X != variable {
				return 0, 0, false
			}
			s := stepOf(change)
			if s == 0 || (hasStep && s != step) {
				return 0, 0, false
			}
			step, hasStep = s, true
		}
	}
	if !hasFirst || !hasStep {
		return 0, 0, false
	}
	return first, step, true
}

// ConstantLen returns the value of v if it is a constant, or the length of a slice literal or of a
// slice that make gives.
func ConstantLen(v ssa.Value) (int64, bool) {
	switch x := v.(type) {
	case *ssa.Const:
		if x.Value != nil && x.Value.Kind() == constant.Int {
			return constant.Int64Val(x.Value)
		}
	case *ssa.Call:
		if builtin, ok := x.Call.Value.(*ssa.Builtin); ok && builtin.Name() == "len" {
			if part, ok := Origin(x.Call.Args[0]).(*ssa.Slice); ok && part.Low == nil {
				if part.High != nil {
					return ConstantLen(part.High)
				}
				if array, ok := types.Unalias(part.X.Type()).Underlying().(*types.Pointer); ok {
					if array, ok := array.Elem().Underlying().(*types.Array); ok {
						return array.Len(), true
					}
				}
			}
		}
	}
	return 0, false
}
