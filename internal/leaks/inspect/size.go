package inspect

import (
	"go/constant"
	"go/token"
	"go/types"
	"math"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// Size has lower limits for a slice or a string: each run has at least this length and this capacity. A limit is 0 if the code
// does not show a higher one. A length is also a limit of the capacity, but a capacity tells nothing about the length.
type Size struct{ Len, Cap int64 }

// and returns the limits if both a and b are true.
func (a Size) and(b Size) Size { return Size{max(a.Len, b.Len), max(a.Cap, b.Cap, a.Len, b.Len)} }

// or returns the limits if a or b is true.
func (a Size) or(b Size) Size { return Size{min(a.Len, b.Len), min(a.Cap, b.Cap)} }

// LeastSize returns the size that list surely has when the run gets to the instruction at. It uses the code that makes the list, the
// conditions around at, and what the functions of the package show if they return:
//
//	func requireThree(s []int) {
//		if len(s) < 3 {
//			panic("too short")
//		}
//	}
func (c *Checker) LeastSize(list ssa.Value, at ssa.Instruction) Size {
	return Memo(c, func() *sizes {
		return &sizes{made: make(map[ssa.Value]Size), returned: make(map[*ssa.Function]returnSizes)}
	}).at(list, at)
}

// sizes keeps the results of the search for sizes. While the search for a result is in progress, its limits are 0. This ends the search
// in a loop and in a recursive function, and is always correct.
type sizes struct {
	made     map[ssa.Value]Size
	returned map[*ssa.Function]returnSizes
}

// returnSizes has the sizes after each normal return of a function: those of the arguments, with the receiver, and those of the results.
// It is empty if nothing is known.
type returnSizes struct {
	params, results []Size
	// quiet is true if no run that returns changes memory that other code has.
	quiet bool
}

func sizeOf(sizes []Size, i int) Size {
	if i < len(sizes) {
		return sizes[i]
	}
	return Size{}
}

// at is LeastSize.
func (s *sizes) at(list ssa.Value, at ssa.Instruction) Size {
	list = assigned(list)
	least := s.ofValue(list)
	var notLen, notCap []int64
	engine.Conditions(at, func(branch *ssa.If, holds bool) {
		size, op, n, ok := SizeTest(branch.Cond, holds)
		if !ok || !s.isSame(size.Call.Args[0], list) {
			return
		}
		isLen := IsBuiltin(&size.Call, "len")
		switch op {
		case token.NEQ:
			if isLen {
				notLen = append(notLen, n)
			} else {
				notCap = append(notCap, n)
			}
			return
		case token.GTR:
			if n == math.MaxInt64 {
				return
			}
			n++
		case token.GEQ, token.EQL:
		default: // an upper limit
			return
		}
		if isLen {
			least = least.and(Size{Len: n})
		} else {
			least = least.and(Size{Cap: n})
		}
	})
	for b := at.Block(); b != nil; b = b.Idom() {
		engine.Work(b.Parent(), 1)
		for _, instr := range b.Instrs {
			if instr == at {
				break
			}
			call, ok := instr.(*ssa.Call)
			if !ok || call.Call.StaticCallee() == nil {
				continue
			}
			for i, arg := range call.Call.Args {
				if s.isSame(arg, list) {
					least = least.and(sizeOf(s.afterReturn(call.Call.StaticCallee()).params, i))
				}
			}
		}
	}
	least = least.and(Size{Len: leastOther(least.Len, notLen)})
	least.Cap = leastOther(least.Cap, notCap)
	return least
}

// leastOther returns the smallest number that is at least n and not in excluded. If the conditions exclude each such number, the code
// never runs, and the result is the largest number.
func leastOther(n int64, excluded []int64) int64 {
	for n < math.MaxInt64 && slices.Contains(excluded, n) {
		n++
	}
	return n
}

// ofValue returns the size of list that the code which makes it shows. It is the same at each place.
func (s *sizes) ofValue(list ssa.Value) Size {
	if known, ok := s.made[list]; ok {
		return known
	}
	s.made[list] = Size{}
	least := Size{}
	switch x := list.(type) {
	case *ssa.Const:
		if x.Value != nil && x.Value.Kind() == constant.String {
			least.Len = int64(len(constant.StringVal(x.Value)))
		}
	case *ssa.MakeSlice:
		least.Len, _ = IntConst(x.Len)
		least.Cap, _ = IntConst(x.Cap)
	case *ssa.Slice:
		least = s.ofPart(x)
	case *ssa.Phi:
		for i, edge := range x.Edges {
			from := x.Block().Preds[i]
			size := s.at(edge, from.Instrs[len(from.Instrs)-1])
			if i == 0 {
				least = size
			}
			least = least.or(size)
		}
	case *ssa.Call:
		least = s.ofResult(x, 0)
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok {
			least = s.ofResult(call, x.Index)
		}
	}
	least = least.and(Size{})
	s.made[list] = least
	return least
}

// ofPart returns the size of the result of a slice expression. It is also the form of make with a constant capacity.
func (s *sizes) ofPart(x *ssa.Slice) Size {
	low, lowKnown := int64(0), true
	if x.Low != nil {
		low, lowKnown = IntConst(x.Low)
	}
	if !lowKnown {
		return Size{}
	}
	var whole Size
	if array, ok := engine.Deref(x.X.Type()).Underlying().(*types.Array); ok {
		whole = Size{array.Len(), array.Len()}
	} else {
		whole = s.at(x.X, x)
	}
	part := whole
	if x.High != nil {
		part.Len, _ = IntConst(x.High)
		part.Cap = max(whole.Cap, part.Len) // or the code panics
	}
	if x.Max != nil {
		limit, _ := IntConst(x.Max)
		part.Cap = max(limit, part.Len)
	}
	return Size{max(part.Len-low, 0), max(part.Cap-low, 0)}
}

func (s *sizes) ofResult(call *ssa.Call, i int) Size {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return Size{}
	}
	return sizeOf(s.afterReturn(callee).results, i)
}

// afterReturn returns the sizes that each normal return of fn shows. Nothing is known if fn has no code here, or if fn
// can recover from a panic, because it then returns although a check failed.
func (s *sizes) afterReturn(fn *ssa.Function) returnSizes {
	fn = engine.Declared(fn)
	if known, ok := s.returned[fn]; ok {
		return known
	}
	s.returned[fn] = returnSizes{}
	if len(fn.Blocks) == 0 || engine.Recovers(fn) {
		return returnSizes{}
	}
	engine.Work(fn, 1+len(fn.Blocks))
	least := returnSizes{make([]Size, len(fn.Params)), make([]Size, fn.Signature.Results().Len()), s.isQuiet(fn)}
	first := true
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || UnreachableBlock(b) || engine.Excluded(b) {
			continue
		}
		merge := func(known *Size, size Size) {
			if first {
				*known = size
			}
			*known = known.or(size)
		}
		for i, param := range fn.Params {
			if isList(param.Type()) {
				merge(&least.params[i], s.at(param, ret))
			}
		}
		for i, result := range ret.Results {
			if isList(result.Type()) && !engine.ChangesAfterReturn(ret, i) {
				merge(&least.results[i], s.at(engine.ReturnedValue(ret, i), ret))
			} else {
				least.results[i] = Size{}
			}
		}
		first = false
	}
	s.returned[fn] = least
	return least
}

func isList(t types.Type) bool {
	_, isSlice := t.Underlying().(*types.Slice)
	return isSlice || IsString(t)
}

// assigned follows list through variables that surely have only one value.
func assigned(list ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		switch x := list.(type) {
		case *ssa.ChangeType:
			list = x.X
			continue
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if value, ok := engine.SoleValueAt(x); ok {
					list = value
					continue
				}
			}
		}
		break
	}
	return list
}

// isSame reports whether v surely has the value of list, which is a result of assigned. For two loads of one variable or field, no
// instruction between them can change it, or a pointer on the way to it.
func (s *sizes) isSame(v, list ssa.Value) bool {
	v = assigned(v)
	if v == list {
		return true
	}
	x, ok := v.(*ssa.UnOp)
	y, ok2 := list.(*ssa.UnOp)
	if !ok || !ok2 || x.Parent() != y.Parent() || !engine.SameAddress(x, y) {
		return false
	}
	a, b := x.X, y.X
	for a != b {
		f, ok := a.(*ssa.FieldAddr)
		if !ok {
			return s.isSame(a, b) && s.isKept(x, y)
		}
		a, b = f.X, b.(*ssa.FieldAddr).X
	}
	return s.isKept(x, y)
}

// isKept reports whether nothing can change the variable between two loads of it. An instruction that gotcha does not know can change each
// variable that other code has.
func (s *sizes) isKept(x, y *ssa.UnOp) bool {
	if engine.Dominates(y, x) {
		x, y = y, x
	} else if !engine.Dominates(x, y) {
		return false
	}
	changes := func(instr ssa.Instruction) bool { return !s.keepsMemory(instr, rootOf(x.X)) }
	if variable, ok := x.X.(*ssa.Alloc); ok {
		stores := engine.ChangesOf(variable)
		changes = func(instr ssa.Instruction) bool {
			if _, starts := instr.(*ssa.Go); starts {
				return true
			}
			_, isCall := instr.(*ssa.Call)
			return stores(instr) && !(isCall && s.keepsMemory(instr, variable))
		}
	}
	return !engine.AnyInstr(x.Parent(), func(instr ssa.Instruction) bool {
		if instr == x || instr == y || !changes(instr) {
			return false
		}
		engine.Work(x.Parent(), len(x.Parent().Blocks)) // the two searches
		return engine.MayPrecede(x, instr, nil) && engine.MayPrecede(instr, y, x)
	})
}

// rootOf returns the value from which addr selects a part.
func rootOf(addr ssa.Value) ssa.Value {
	for {
		switch x := addr.(type) {
		case *ssa.FieldAddr:
			addr = x.X
		case *ssa.IndexAddr:
			addr = x.X
		default:
			return addr
		}
	}
}

// keepsMemory reports whether instr surely changes no memory that other code has, and nothing in the variable root. It does not know most
// instructions that run other code or wait for it.
func (s *sizes) keepsMemory(instr ssa.Instruction, root ssa.Value) bool {
	switch x := instr.(type) {
	case *ssa.DebugRef, *ssa.Phi, *ssa.BinOp, *ssa.If, *ssa.Jump, *ssa.Return, *ssa.Panic, *ssa.Alloc, *ssa.Convert, *ssa.ChangeType,
		*ssa.ChangeInterface, *ssa.MakeInterface, *ssa.MakeSlice, *ssa.MakeMap, *ssa.MakeChan, *ssa.MakeClosure, *ssa.Extract, *ssa.Field,
		*ssa.FieldAddr, *ssa.Index, *ssa.IndexAddr, *ssa.Slice, *ssa.Lookup, *ssa.Next, *ssa.Range, *ssa.TypeAssert:
		return true
	case *ssa.UnOp:
		return x.Op != token.ARROW
	case *ssa.Store:
		if IsBasic(x.Val.Type(), types.IsNumeric|types.IsBoolean) {
			return true // not a list, and not a pointer to one
		}
		variable, ok := rootOf(x.Addr).(*ssa.Alloc)
		return ok && variable != root && !variable.Heap
	case *ssa.Call:
		if builtin, ok := x.Call.Value.(*ssa.Builtin); ok {
			switch builtin.Name() {
			case "len", "cap", "min", "max", "print", "println":
				return true
			}
			return false
		}
		callee := x.Call.StaticCallee()
		return callee != nil && s.afterReturn(callee).quiet
	}
	return false
}

// isQuiet reports whether no run of fn that returns changes memory that other code has. What fn does before a panic does not count.
func (s *sizes) isQuiet(fn *ssa.Function) bool {
	returns := func(b *ssa.BasicBlock) bool {
		_, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		return ok
	}
	return !slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool { return !s.keepsMemory(instr, nil) }) &&
			(returns(b) || engine.BlockReaches(b, returns))
	})
}

// SizeTest returns the comparison of the length or the capacity of a list with the constant n that is true if cond has the given
// result. size is the call of len or cap.
func SizeTest(cond ssa.Value, holds bool) (size *ssa.Call, op token.Token, n int64, ok bool) {
	x, isBinary := cond.(*ssa.BinOp)
	if !isBinary {
		return nil, 0, 0, false
	}
	op, limit, measured := x.Op, x.Y, x.X
	if _, isConst := measured.(*ssa.Const); isConst {
		measured, limit = limit, measured
		op = Mirrored(op)
	}
	n, isConst := IntConst(limit)
	size, isCall := measured.(*ssa.Call)
	if !isConst || !isCall || !IsBuiltin(&size.Call, "len") && !IsBuiltin(&size.Call, "cap") {
		return nil, 0, 0, false
	}
	if !holds {
		op = Negated(op)
	}
	return size, op, n, true
}
