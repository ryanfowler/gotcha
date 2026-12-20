package races

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// launchGuard evaluates a simple boolean or nil test for a direct go
// statement. A condition is useful in either direction: it can establish
// that a conditional access runs, or that the branch is dead.
func (c *checker) launchGuard(start *ssa.Go, body *ssa.Function, g guard) (bool, bool) {
	if start == nil || g.loop || start.Common().StaticCallee() != body {
		return false, false
	}
	v, want := g.cond, g.holds
	if cmp, ok := v.(*ssa.BinOp); ok {
		if cmp.Op != token.EQL && cmp.Op != token.NEQ {
			return false, false
		}
		v = cmp.X
		k, ok := cmp.Y.(*ssa.Const)
		if !ok {
			v = cmp.Y
			k, ok = cmp.X.(*ssa.Const)
		}
		if !ok {
			return false, false
		}
		if cmp.Op == token.NEQ {
			want = !want
		}
		// The value below means true for booleans and non-nil for pointers.
		if k.IsNil() {
			want = !want
		} else if k.Value == nil || k.Value.Kind() != constant.Bool {
			return false, false
		} else if !constant.BoolVal(k.Value) {
			want = !want
		}
	}
	value, ok := c.launchValue(start, body, v)
	if !ok {
		return false, false
	}
	switch x := value.(type) {
	case *ssa.Const:
		if x.IsNil() {
			return !want, true
		}
		if x.Value != nil && x.Value.Kind() == constant.Bool {
			return constant.BoolVal(x.Value) == want, true
		}
	case *ssa.Alloc, *ssa.MakeChan, *ssa.MakeMap, *ssa.MakeSlice, *ssa.MakeClosure, *ssa.Function, *ssa.Global:
		return want, true
	}
	return false, false
}

// launchValue follows a parameter or a captured variable, optionally
// followed by a field load. Reject stores or escapes through any other use.
func (c *checker) launchValue(start *ssa.Go, body *ssa.Function, v ssa.Value) (ssa.Value, bool) {
	guardType := v.Type()
	field := -1
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		if addr, ok := load.X.(*ssa.FieldAddr); ok {
			field = addr.Field
			v = addr.X
		}
	}
	var use ssa.Instruction = start
	switch x := v.(type) {
	case *ssa.Parameter:
		i := slices.Index(body.Params, x)
		if i < 0 || i >= len(start.Call.Args) {
			return nil, false
		}
		if field >= 0 && !onlyFieldReads(x, field) {
			return nil, false
		}
		v = start.Call.Args[i]
	case *ssa.UnOp:
		fv, ok := x.X.(*ssa.FreeVar)
		closure, direct := start.Call.Value.(*ssa.MakeClosure)
		if !ok || x.Op != token.MUL || !direct {
			return nil, false
		}
		i := slices.Index(body.FreeVars, fv)
		if i < 0 || i >= len(closure.Bindings) {
			return nil, false
		}
		cell, ok := closure.Bindings[i].(*ssa.Alloc)
		if !ok {
			return nil, false
		}
		var init *ssa.Store
		for _, ref := range *cell.Referrers() {
			if ref == closure {
				continue
			}
			if st, ok := ref.(*ssa.Store); ok && st.Addr == cell && init == nil && engine.Dominates(st, start) {
				init = st
				continue
			}
			if !readOnlyUse(ref, field) {
				return nil, false
			}
		}
		for _, ref := range *fv.Referrers() {
			if nested, ok := ref.(*ssa.MakeClosure); ok && nestedReads(nested, fv, field) {
				continue
			}
			if !readOnlyUse(ref, field) {
				return nil, false
			}
		}
		if init == nil {
			if field >= 0 {
				return nil, false
			}
			return ssa.NewConst(zeroGuardValue(v.Type()), v.Type()), true
		}
		v, use = init.Val, init
	default:
		return nil, false
	}
	if p, ok := v.(*ssa.Parameter); ok {
		if field >= 0 && !singleUse(p, use) {
			return nil, false
		}
		call := c.onlyDirectCall(p.Parent())
		if call == nil {
			return nil, false
		}
		i := slices.Index(p.Parent().Params, p)
		if i < 0 || i >= len(call.Call.Args) {
			return nil, false
		}
		v, use = call.Call.Args[i], call
	}
	if field < 0 {
		return v, true
	}
	obj, ok := v.(*ssa.Alloc)
	if !ok {
		return nil, false
	}
	// Passing the same object twice gives the callee another alias.
	if call, ok := use.(ssa.CallInstruction); ok {
		seen := false
		for _, arg := range call.Common().Args {
			if arg == obj {
				if seen {
					return nil, false
				}
				seen = true
			}
		}
	}
	var val ssa.Value
	for _, ref := range *obj.Referrers() {
		if ref == use {
			continue
		}
		addr, ok := ref.(*ssa.FieldAddr)
		if !ok {
			return nil, false
		}
		if addr.Field != field {
			continue
		}
		for _, r := range *addr.Referrers() {
			if readOnlyUse(r, -1) {
				continue
			}
			st, ok := r.(*ssa.Store)
			if !ok || st.Addr != addr || val != nil || !engine.Dominates(st, use) {
				return nil, false
			}
			val = st.Val
		}
	}
	if val == nil {
		val = ssa.NewConst(zeroGuardValue(guardType), guardType)
	}
	return val, true
}

func zeroGuardValue(t types.Type) constant.Value {
	if b, ok := t.Underlying().(*types.Basic); ok && b.Kind() == types.Bool {
		return constant.MakeBool(false)
	}
	return nil
}

func singleUse(v ssa.Value, use ssa.Instruction) bool {
	refs := v.Referrers()
	return refs != nil && len(*refs) == 1 && (*refs)[0] == use
}

func readOnlyUse(ref ssa.Instruction, field int) bool {
	load, ok := ref.(*ssa.UnOp)
	return ok && load.Op == token.MUL && (field < 0 || onlyFieldReads(load, field))
}

func onlyFieldReads(v ssa.Value, field int) bool {
	for _, ref := range *v.Referrers() {
		addr, ok := ref.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		if addr.Field == field {
			for _, r := range *addr.Referrers() {
				if !readOnlyUse(r, -1) {
					return false
				}
			}
		}
	}
	return true
}

// onlyDirectCall accepts a private, non-generic function with one source
// reference and one direct call. Taking a function value defeats the proof.
func (c *checker) onlyDirectCall(fn *ssa.Function) *ssa.Call {
	obj := fn.Object()
	if obj == nil || obj.Exported() || fn.Signature.Recv() != nil || fn.TypeParams().Len() != 0 {
		return nil
	}
	if c.singleCalls == nil {
		c.singleCalls = make(map[*ssa.Function]*ssa.Call)
		uses := make(map[types.Object]int)
		for _, obj := range c.pass.TypesInfo.Uses {
			if _, ok := obj.(*types.Func); ok {
				uses[obj]++
			}
		}
		for _, f := range c.prog.Funcs {
			for _, b := range f.Blocks {
				for _, instr := range b.Instrs {
					call, ok := instr.(*ssa.Call)
					if !ok {
						continue
					}
					target, ok := call.Call.Value.(*ssa.Function)
					if !ok || uses[target.Object()] != 1 {
						continue
					}

					if _, seen := c.singleCalls[target]; seen {
						c.singleCalls[target] = nil
					} else {
						c.singleCalls[target] = call
					}
				}
			}
		}
	}
	return c.singleCalls[fn]
}

// deadLaunch checks the conditions on a nested spawn in the outer body.
// Unknown conditions leave the existing spawn summary intact.
func (c *checker) deadLaunch(call ssa.CallInstruction, body *ssa.Function, at ssa.Instruction) bool {
	start, ok := call.(*ssa.Go)
	if !ok || at == nil || at.Parent() != body {
		return false
	}
	dead := false
	visitGuards(at, func(g guard) bool {
		if !g.after {
			runs, known := c.launchGuard(start, body, g)
			dead = known && !runs
		}
		return !dead
	})
	return dead
}

// nestedReads checks one more closure capturing the same cell. A deeper
// capture or any write through the binding leaves the guard unknown.
func nestedReads(closure *ssa.MakeClosure, cell *ssa.FreeVar, field int) bool {
	fn, ok := closure.Fn.(*ssa.Function)
	if !ok {
		return false
	}
	for i, binding := range closure.Bindings {
		if binding != cell {
			continue
		}
		for _, ref := range *fn.FreeVars[i].Referrers() {
			if !readOnlyUse(ref, field) {
				return false
			}
		}
	}
	return true
}
