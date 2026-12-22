package leaks

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// fact is what the code knows after it takes one side of a branch. If op is
// token.EQL or token.LSS, the fact is about the comparison "x op y". If not, it
// is about the bool x.
type fact struct {
	op    token.Token
	x, y  ssa.Value // y is nil if the fact is about a bool
	holds bool
}

// factAfter returns the fact that is true after a step from one block to the
// next. It returns false if the step is not one side of a branch, or if the
// branch compares floating-point numbers, which can be unordered.
func factAfter(from, to *ssa.BasicBlock) (fact, bool) {
	if len(from.Instrs) == 0 || len(from.Succs) != 2 || from.Succs[0] == from.Succs[1] {
		return fact{}, false
	}
	branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
	if !ok {
		return fact{}, false
	}
	return factOf(branch.Cond, to == from.Succs[0])
}

// factOf returns the fact that the bool cond has the value holds.
func factOf(cond ssa.Value, holds bool) (fact, bool) {
	for {
		not, ok := cond.(*ssa.UnOp)
		if !ok || not.Op != token.NOT {
			break
		}
		cond, holds = not.X, !holds
	}
	if cmp, ok := cond.(*ssa.BinOp); ok && !isFloat(cmp.X.Type()) && !isFloat(cmp.Y.Type()) {
		switch cmp.Op {
		case token.EQL:
			return fact{token.EQL, cmp.X, cmp.Y, holds}, true
		case token.NEQ:
			return fact{token.EQL, cmp.X, cmp.Y, !holds}, true
		case token.LSS:
			return fact{token.LSS, cmp.X, cmp.Y, holds}, true
		case token.GEQ:
			return fact{token.LSS, cmp.X, cmp.Y, !holds}, true
		case token.GTR:
			return fact{token.LSS, cmp.Y, cmp.X, holds}, true
		case token.LEQ:
			return fact{token.LSS, cmp.Y, cmp.X, !holds}, true
		}
	}
	return fact{x: cond, holds: holds}, true
}

func isFloat(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&types.IsFloat != 0
}

// contradicts reports whether f and g cannot both be true.
func (f fact) contradicts(g fact) bool {
	if f.op != g.op || f.holds == g.holds {
		return false
	}
	if f.y == nil || g.y == nil {
		return f.y == g.y && sameValue(f.x, g.x)
	}
	return sameValue(f.x, g.x) && sameValue(f.y, g.y) ||
		f.op == token.EQL && sameValue(f.x, g.y) && sameValue(f.y, g.x)
}

// implied returns a fact about the last operand of "a || b" or "a && b", if f
// tells its value:
//
//	either := a || b
//	if !either { ... } // b is false
func (f fact) implied() (fact, bool) {
	phi, ok := f.x.(*ssa.Phi)
	if !ok || f.y != nil {
		return fact{}, false
	}
	// The other operands end the evaluation with a constant.
	var last ssa.Value
	for _, v := range phi.Edges {
		if known, ok := boolConstVal(v); ok {
			if known == f.holds {
				return fact{}, false
			}
		} else if last != nil {
			return fact{}, false
		} else {
			last = v
		}
	}
	if last == nil {
		return fact{}, false
	}
	return factOf(last, f.holds)
}

// operands returns the values that decide the fact. For a call that only
// examines its arguments, these are the arguments.
func (f fact) operands() []ssa.Value {
	var out []ssa.Value
	for _, v := range []ssa.Value{f.x, f.y} {
		if call, ok := v.(*ssa.Call); ok && examinesArguments(call) {
			out = append(out, call.Call.Args...)
		} else if v != nil {
			out = append(out, v)
		}
	}
	return out
}

// newIn reports whether b gives a new value to an operand of the fact.
func (f fact) newIn(b *ssa.BasicBlock) bool {
	for _, v := range f.operands() {
		if def, ok := v.(ssa.Instruction); ok && def.Block() == b {
			return true
		}
	}
	return false
}

// fixed reports whether the operands of the fact keep one value while the
// function runs. An operand that a loop calculates again does not.
func (f fact) fixed() bool {
	never := func(ssa.Instruction) bool { return false }
	for _, v := range f.operands() {
		if def, ok := v.(ssa.Instruction); ok && engine.Reaches(def, def, never, nil) {
			return false
		}
	}
	return true
}

// sameValue reports whether a and b are always equal: the same value, equal
// constants, or two calls that examine the same arguments.
func sameValue(a, b ssa.Value) bool {
	if a == b {
		return true
	}
	switch a := a.(type) {
	case *ssa.Const:
		b, ok := b.(*ssa.Const)
		if !ok || !types.Identical(a.Type(), b.Type()) {
			return false
		}
		if a.Value == nil || b.Value == nil {
			return a.Value == nil && b.Value == nil
		}
		return constant.Compare(a.Value, token.EQL, b.Value)
	case *ssa.Call:
		b, ok := b.(*ssa.Call)
		if !ok || !examinesArguments(a) || a.Call.StaticCallee() != b.Call.StaticCallee() {
			return false
		}
		for i, arg := range a.Call.Args {
			if _, nested := arg.(*ssa.Call); arg != b.Call.Args[i] && (nested || !sameValue(arg, b.Call.Args[i])) {
				return false
			}
		}
		return true
	}
	return false
}

// examinesArguments reports whether a call is a question about its arguments,
// such as isArchive(path): a function that gets only strings, numbers, and
// bools, and returns a bool. Such a function is taken to give the same answer
// each time.
func examinesArguments(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if callee == nil || len(call.Call.Args) == 0 || len(callee.FreeVars) > 0 || !isBasic(call.Type(), types.IsBoolean) {
		return false
	}
	for _, arg := range call.Call.Args {
		if !isBasic(arg.Type(), types.IsBoolean|types.IsNumeric|types.IsString) {
			return false
		}
	}
	return true
}

func isBasic(t types.Type, info types.BasicInfo) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&info != 0
}

// factsBefore returns the facts after each side of each branch that instr can
// come after.
func factsBefore(instr ssa.Instruction) []fact {
	var out []fact
	seen := map[*ssa.BasicBlock]bool{}
	for work := slices.Clone(instr.Block().Preds); len(work) > 0; {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[b] {
			continue
		}
		seen[b] = true
		work = append(work, b.Preds...)
		for _, succ := range b.Succs {
			for f, ok := factAfter(b, succ); ok; f, ok = f.implied() {
				out = append(out, f)
			}
		}
	}
	return out
}

// possibleBefore reports whether the function can get to instr if the facts are
// true. The operands of each fact must be fixed.
func possibleBefore(instr ssa.Instruction, facts []fact) bool {
	entry := instr.Parent().Blocks[0]
	seen := map[*ssa.BasicBlock]bool{entry: true}
	for work := []*ssa.BasicBlock{entry}; len(work) > 0; {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if b == instr.Block() {
			return true
		}
	next:
		for _, succ := range b.Succs {
			if seen[succ] {
				continue
			}
			for after, ok := factAfter(b, succ); ok; after, ok = after.implied() {
				for _, f := range facts {
					if f.contradicts(after) {
						continue next
					}
				}
			}
			seen[succ] = true
			work = append(work, succ)
		}
	}
	return false
}

// loopsThatStart returns the headers of the loops that execute instr in each
// iteration and that do not contain outside. A loop that starts goroutines, one
// for each worker, is written to have an iteration.
func loopsThatStart(instr, outside ssa.Instruction) []*ssa.BasicBlock {
	var headers []*ssa.BasicBlock
	for h := instr.Block(); h != nil; h = h.Idom() {
		if h.Dominates(outside.Block()) {
			break
		}
		for _, p := range h.Preds {
			if instr.Block().Dominates(p) {
				headers = append(headers, h)
				break
			}
		}
	}
	return headers
}
