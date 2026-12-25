package misuse

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds mistakes with the length of a new slice.

// newSlice returns the instruction that makes the slice v, and the length of the slice, if v is the result of
// make. The compiler changes a make with constant sizes to a part of a new array.
func newSlice(v ssa.Value) (made ssa.Instruction, length ssa.Value) {
	switch x := v.(type) {
	case *ssa.MakeSlice:
		return x, x.Len
	case *ssa.Slice:
		if array, ok := x.X.(*ssa.Alloc); ok && array.Comment == "makeslice" && x.Low == nil {
			return x, x.High
		}
	}
	return nil, nil
}

// CheckAppendAfterZeros reports the loops that append to a slice which already has empty elements:
//
//	names := make([]string, len(users))
//	for _, u := range users {
//		names = append(names, u.Name) // the first names are empty
//	}
func CheckAppendAfterZeros(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				v, ok := instr.(ssa.Value)
				if !ok {
					continue
				}
				made, length := newSlice(v)
				if made == nil || canWantZeros(v.Type(), length) || isEmptyMap(length) {
					continue
				}
				if call := onlyAppends(v, made); call != nil && !keepsStart(length, call) {
					reportAppendAfterZeros(c, fn, made, call)
				}
			}
		}
	}
}

// canWantZeros reports whether code often makes a slice of this type and length to keep the empty elements at
// its start: a buffer with room for a header, or one first element.
func canWantZeros(t types.Type, length ssa.Value) bool {
	slice, ok := t.Underlying().(*types.Slice)
	if !ok {
		return true
	}
	if isBasicKind(slice.Elem(), types.Uint8) {
		return true
	}
	n, ok := length.(*ssa.Const)
	return ok && (n.Value == nil || constant.Compare(constant.ToInt(n.Value), token.LEQ, constant.MakeInt64(1)))
}

// isEmptyMap reports whether length is the length of a new map before the code adds the first entry, which is 0.
func isEmptyMap(length ssa.Value) bool {
	size, ok := length.(*ssa.Call)
	if !ok || !inspect.IsBuiltin(&size.Call, "len") {
		return false
	}
	m, ok := size.Call.Args[0].(*ssa.MakeMap)
	return ok && !slices.ContainsFunc(*m.Referrers(), func(use ssa.Instruction) bool {
		return use != size && engine.MayPrecede(use, size, m)
	})
}

// keepsStart reports whether the length of the new slice is that of a list which the loop with call does not read.
// The empty elements then belong to that list, and the loop adds the elements for a different one:
//
//	names := admins
//	owners := make([]int64, len(admins)) // 0 for an administrator
//	for _, u := range users {
//		names, owners = append(names, u.Name), append(owners, u.ID)
//	}
func keepsStart(length ssa.Value, call *ssa.Call) bool {
	size, ok := length.(*ssa.Call)
	if !ok || !inspect.IsBuiltin(&size.Call, "len") {
		return false
	}
	list := size.Call.Args[0]
	return !slices.ContainsFunc(call.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			if instr == size || !slices.ContainsFunc(instr.Operands(nil), func(v *ssa.Value) bool { return *v != nil && sameList(*v, list) }) {
				return false
			}
			if other, ok := instr.(*ssa.Call); ok && (inspect.IsBuiltin(&other.Call, "append") || inspect.IsBuiltin(&other.Call, "copy")) {
				return false // the code adds to the other list, or copies it
			}
			if other, ok := instr.(*ssa.Call); ok && inspect.IsBuiltin(&other.Call, "len") && !slices.ContainsFunc(*other.Referrers(), func(use ssa.Instruction) bool {
				_, makes := use.(*ssa.MakeSlice)
				return !makes
			}) {
				return false // a different slice also has this length
			}
			_, debug := instr.(*ssa.DebugRef)
			_, phi := instr.(*ssa.Phi)
			// The code reads the list in the loop, or before it to get its length.
			return !debug && !phi && engine.MayPrecede(size, instr, nil) && engine.MayPrecede(instr, call, nil)
		})
	})
}

// onlyAppends returns a call in a loop that appends to list, if no code sets the elements that list has from
// the start. It returns nil if there is no such call, or if other code gets the list before the call.
func onlyAppends(list ssa.Value, made ssa.Instruction) *ssa.Call {
	var appends []*ssa.Call
	var others []ssa.Instruction // code that possibly sets elements
	seen := map[ssa.Value]bool{}
	var visit func(v ssa.Value) bool
	visit = func(v ssa.Value) bool {
		if seen[v] {
			return true
		}
		seen[v] = true
		for _, ref := range *v.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.Return, *ssa.Range:
			case *ssa.Phi:
				if !visit(x) {
					return false
				}
			case *ssa.IndexAddr:
				if !onlyReadsElement(x) {
					return false
				}
			case *ssa.Call:
				switch {
				case inspect.IsBuiltin(&x.Call, "append") && x.Call.Args[0] == v && x.Call.Args[1] != v:
					appends = append(appends, x)
					if !visit(x) {
						return false
					}
				case inspect.IsBuiltin(&x.Call, "len") || inspect.IsBuiltin(&x.Call, "cap"):
				default:
					others = append(others, x)
				}
			case *ssa.Slice:
				return false
			default:
				others = append(others, ref)
			}
		}
		return true
	}
	if !visit(list) {
		return nil
	}
	for _, call := range appends {
		// The loop runs the call again and again, but not the code that makes the slice.
		again := engine.Reaches(call, call, func(instr ssa.Instruction) bool { return instr == made }, nil)
		if again && !slices.ContainsFunc(others, func(other ssa.Instruction) bool { return engine.Reaches(other, call, inspect.Never, nil) }) {
			return call
		}
	}
	return nil
}

// onlyReadsElement reports whether code only reads the element at addr.
func onlyReadsElement(addr *ssa.IndexAddr) bool {
	return !slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
		load, ok := ref.(*ssa.UnOp)
		_, debug := ref.(*ssa.DebugRef)
		return !debug && (!ok || load.Op != token.MUL)
	})
}

func reportAppendAfterZeros(c *inspect.Checker, fn *ssa.Function, made ssa.Instruction, call *ssa.Call) {
	c.Emit(fn, report.RuleAppendAfterZeros, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"a loop appends to a slice that already has empty elements",
		"make at "+c.At(engine.PosOf(made))+" gives a slice with empty elements, and this code adds the new elements after them, so the slice starts with empty elements; use make with the length 0 and a capacity",
		[]report.Evidence{
			{Pos: engine.PosOf(made), Label: "the slice gets its empty elements here"},
			{Pos: call.Pos(), Label: "the loop adds elements after them here", Kind: report.StepConflict},
		})
}

// CheckEmptyCopies reports the calls of copy whose target has no elements:
//
//	out := make([]int, 0, len(in))
//	copy(out, in) // copies nothing
func CheckEmptyCopies(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || !inspect.IsBuiltin(&call.Call, "copy") || !hasNoElements(call.Call.Args[0]) || hasNoElements(call.Call.Args[1]) || addsElements(call) {
					continue
				}
				c.Emit(fn, report.RuleCopyToEmpty, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
					"copy gets a target without elements",
					"the target of copy has the length 0, so this call copies nothing; make the target with the length of the source, or use slices.Clone",
					[]report.Evidence{{Pos: call.Pos(), Label: "the call copies nothing here", Kind: report.StepConflict}})
			}
		}
	}
}

// addsElements reports whether a loop after the call of copy appends for each element of the source to the
// target. The copy is then not necessary:
//
//	copy(names, lines)
//	for _, line := range lines {
//		names = append(names, line)
//	}
func addsElements(call *ssa.Call) bool {
	syntax := call.Parent().Syntax()
	if syntax == nil {
		return false
	}
	var target, source string
	found := false
	ast.Inspect(syntax, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if x.Lparen == call.Pos() && len(x.Args) == 2 {
				target, source = types.ExprString(x.Args[0]), types.ExprString(x.Args[1])
			}
		case *ast.RangeStmt:
			if source != "" && types.ExprString(x.X) == source && appendsTo(x.Body, target) {
				found = true
			}
		}
		return !found
	})
	return found
}

// appendsTo reports whether body appends to the variable with this name.
func appendsTo(body *ast.BlockStmt, name string) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if ok && len(call.Args) > 1 && types.ExprString(call.Fun) == "append" && types.ExprString(call.Args[0]) == name {
			found = true
		}
		return !found
	})
	return found
}

// hasNoElements reports whether list is always nil or has the length 0.
func hasNoElements(list ssa.Value) bool {
	list = engine.Origin(list)
	if engine.IsNilConst(list) {
		return true
	}
	if literal, ok := list.(*ssa.Slice); ok && literal.High == nil {
		if array, ok := literal.X.(*ssa.Alloc); ok {
			return array.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Array).Len() == 0
		}
	}
	_, length := newSlice(list)
	n, ok := length.(*ssa.Const)
	return ok && n.Value != nil && constant.Sign(n.Value) == 0
}
