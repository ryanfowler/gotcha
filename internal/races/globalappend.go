package races

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds a function that appends to the slice in a package variable to
// make a different slice:
//
//	func Key(parts ...string) string {
//		chain := append(root, parts...) // can write to the array of root
//		return strings.Join(chain, "/")
//	}
//
// If root has spare capacity, append writes to its array. Two calls then write
// to the same elements. The rule needs evidence of spare capacity: the package
// assigns to root a slice whose capacity can be larger than its length.

// checkSharedAppends reports the appends to package variables.
func (c *checker) checkSharedAppends() {
	spare := c.spareCapacity()
	if len(spare) == 0 {
		return
	}
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) || runsOnce(fn) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				for _, dst := range appendedSlices(call, 0) {
					if load, global := globalLoad(dst); global != nil && spare[global] != nil {
						c.checkSharedAppend(call, load, global, spare[global])
					}
				}
			}
		}
	}
}

// checkSharedAppend reports call if it appends to the slice that load reads from
// global, and nothing prevents a second call at the same time. The store from
// gives global spare capacity.
func (c *checker) checkSharedAppend(call *ssa.Call, load *ssa.UnOp, global *ssa.Global, from *ssa.Store) {
	var write ssa.Instruction = call
	if !isAppend(call) {
		write = load // the lock state is known only for memory accesses
	}
	if storedTo(call, global) || c.canHoldLock(write) {
		return
	}
	c.emit(call.Parent(), report.RulePackageAppend, call.Pos(), global.Name(),
		fmt.Sprintf("append can write to the array of the package variable %s", global.Name()),
		fmt.Sprintf("append can write to the array of the package variable %s, and two calls of the function then write to the same elements; the assignment at %s can give %s spare capacity",
			global.Name(), c.at(from.Pos()), global.Name()),
		[]report.Evidence{
			{Pos: from.Pos(), Label: global.Name() + " can get a slice with spare capacity here", Kind: report.StepConflict},
			{Pos: call.Pos(), Label: "append writes after the last element of " + global.Name(), Kind: report.StepConflict},
		})
}

// runsOnce reports whether fn is an initializer or the main function of a
// program. A function literal in it can run many times.
func runsOnce(fn *ssa.Function) bool {
	if fn.Parent() != nil || fn.Signature.Recv() != nil {
		return false
	}
	return fn.Name() == "init" || strings.HasPrefix(fn.Name(), "init#") ||
		fn.Name() == "main" && fn.Pkg != nil && fn.Pkg.Pkg.Name() == "main"
}

// spareCapacity returns the package variables that can hold a slice with spare
// capacity, each with an assignment that gives it such a slice.
func (c *checker) spareCapacity() map[*ssa.Global]*ssa.Store {
	spare := make(map[*ssa.Global]*ssa.Store)
	for _, fn := range collectAllPkgFuncs(c.prog) {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				store, ok := instr.(*ssa.Store)
				if !ok {
					continue
				}
				global, ok := store.Addr.(*ssa.Global)
				if ok && spare[global] == nil && !c.skip(store.Pos()) && canHaveSpare(store.Val, make(map[ssa.Value]bool)) {
					spare[global] = store
				}
			}
		}
	}
	return spare
}

// canHaveSpare reports whether the code shows that the capacity of the slice v
// can be larger than its length.
func canHaveSpare(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return false
	}
	seen[v] = true
	switch x := v.(type) {
	case *ssa.Call:
		return isAppend(x)
	case *ssa.MakeSlice:
		return x.Cap != x.Len && !sameConst(x.Cap, x.Len)
	case *ssa.Slice:
		if x.Max != nil {
			return false
		}
		if ptr, ok := x.X.Type().Underlying().(*types.Pointer); ok {
			length := ptr.Elem().Underlying().(*types.Array).Len()
			high, isConst := x.High.(*ssa.Const)
			return x.High != nil && (!isConst || high.Int64() < length)
		}
		if x.High == nil || isLenOf(x.High, x.X) {
			return canHaveSpare(x.X, seen)
		}
		return true
	case *ssa.Phi:
		for _, edge := range x.Edges {
			if canHaveSpare(edge, seen) {
				return true
			}
		}
	}
	return false
}

func sameConst(x, y ssa.Value) bool {
	a, ok := x.(*ssa.Const)
	b, ok2 := y.(*ssa.Const)
	return ok && ok2 && a.Int64() == b.Int64()
}

// isLenOf reports whether v is len(s). Two loads of one variable count as the
// same slice.
func isLenOf(v, s ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	if !ok {
		return false
	}
	b, ok := call.Call.Value.(*ssa.Builtin)
	if !ok || b.Name() != "len" {
		return false
	}
	arg := call.Call.Args[0]
	if arg == s {
		return true
	}
	x, ok := arg.(*ssa.UnOp)
	y, ok2 := s.(*ssa.UnOp)
	return ok && ok2 && x.Op == token.MUL && y.Op == token.MUL && x.X == y.X
}

// maxAppendDepth is the maximum number of helpers between a function and the
// append.
const maxAppendDepth = 2

// appendedSlices returns the slices to which call appends elements, directly or
// in a function of the package that appends to its parameters.
func appendedSlices(call *ssa.Call, depth int) (out []ssa.Value) {
	common := &call.Call
	if isAppend(call) {
		if len(common.Args) == 2 && !isNilConst(common.Args[1]) {
			out = append(out, common.Args[0])
		}
		return out
	}
	callee := common.StaticCallee()
	if callee == nil || callee.Pkg != call.Parent().Pkg || depth >= maxAppendDepth || len(callee.Params) != len(common.Args) {
		return nil
	}
	for _, b := range callee.Blocks {
		for _, instr := range b.Instrs {
			inner, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			for _, dst := range appendedSlices(inner, depth+1) {
				if i := slices.IndexFunc(callee.Params, func(p *ssa.Parameter) bool { return p == dst }); i >= 0 {
					out = append(out, common.Args[i])
				}
			}
		}
	}
	return out
}

// globalLoad returns the load of a package variable that v is, or nil.
func globalLoad(v ssa.Value) (*ssa.UnOp, *ssa.Global) {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		if global, ok := load.X.(*ssa.Global); ok {
			return load, global
		}
	}
	return nil, nil
}

func isAppend(call *ssa.Call) bool {
	b, ok := call.Call.Value.(*ssa.Builtin)
	return ok && b.Name() == "append"
}

// storedTo reports whether the function assigns v, or a slice made from it, to
// global. The variable then grows, which is not the defect of this rule.
func storedTo(v ssa.Value, global *ssa.Global) bool {
	seen := make(map[ssa.Value]bool)
	var visit func(ssa.Value) bool
	visit = func(v ssa.Value) bool {
		if seen[v] {
			return false
		}
		seen[v] = true
		for _, use := range *v.Referrers() {
			switch x := use.(type) {
			case *ssa.Store:
				if x.Addr == ssa.Value(global) {
					return true
				}
			case *ssa.Phi, *ssa.Slice, *ssa.Call, *ssa.Extract:
				if visit(x.(ssa.Value)) {
					return true
				}
			}
		}
		return false
	}
	return visit(v)
}

// canHoldLock reports whether the function or its callers can hold a lock at the
// memory access instr.
func (c *checker) canHoldLock(instr ssa.Instruction) bool {
	fi := c.locks[instr.Parent()]
	if fi == nil {
		return true
	}
	point, ok := fi.PointAt(instr)
	return !ok || point.Held.MayHold() || len(point.Locks) > 0 || len(point.Maybe) > 0
}
