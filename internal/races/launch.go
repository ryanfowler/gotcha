package races

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// launchGuard evaluates a simple boolean, nil, integer, string, float, or
// constant-length condition for a direct go statement. A condition is useful
// in either direction: it can establish that a conditional access runs, or
// that the branch is dead.
func (c *checker) launchGuard(start *ssa.Go, body *ssa.Function, g guard) (bool, bool) {
	if start == nil || g.loop || start.Common().StaticCallee() != body {
		return false, false
	}
	v, want := g.cond, g.holds
	if cmp, ok := v.(*ssa.BinOp); ok {
		switch cmp.Op {
		case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
		default:
			return false, false
		}
		xs, okX := c.launchExprValues(start, body, cmp.X)
		ys, okY := c.launchExprValues(start, body, cmp.Y)
		if !okX || !okY || len(xs) == 0 || len(ys) == 0 {
			return false, false
		}
		var decided bool
		var result bool
		for _, xv := range xs {
			for _, yv := range ys {
				res, ok := evalLaunchCompare(cmp.Op, xv, yv)
				if !ok {
					return false, false
				}
				if !decided {
					decided, result = true, res
				} else if res != result {
					return false, false
				}
			}
		}
		if !decided {
			return false, false
		}
		return result == want, true
	}
	vals, ok := c.launchExprValues(start, body, v)
	if !ok || len(vals) == 0 {
		return false, false
	}
	var decided bool
	var result bool
	for _, xv := range vals {
		k, ok := xv.(*ssa.Const)
		if !ok || k.Value == nil || k.Value.Kind() != constant.Bool {
			return false, false
		}
		res := constant.BoolVal(k.Value) == want
		if !decided {
			decided, result = true, res
		} else if res != result {
			return false, false
		}
	}
	return result, decided
}

func evalLaunchCompare(op token.Token, x, y ssa.Value) (bool, bool) {
	kx, xConst := x.(*ssa.Const)
	ky, yConst := y.(*ssa.Const)
	if xConst && yConst {
		if kx.IsNil() || ky.IsNil() {
			if op != token.EQL && op != token.NEQ {
				return false, false
			}
			same := kx.IsNil() && ky.IsNil()
			if op == token.NEQ {
				return !same, true
			}
			return same, true
		}
		if kx.Value == nil || ky.Value == nil {
			return false, false
		}
		if kx.Value.Kind() == constant.Bool || ky.Value.Kind() == constant.Bool {
			if kx.Value.Kind() != ky.Value.Kind() || (op != token.EQL && op != token.NEQ) {
				return false, false
			}
			return constant.Compare(kx.Value, op, ky.Value), true
		}
		if kx.Value.Kind() == constant.String || ky.Value.Kind() == constant.String {
			if kx.Value.Kind() != ky.Value.Kind() {
				return false, false
			}
			return constant.Compare(kx.Value, op, ky.Value), true
		}
		if isNumericKind(kx.Value.Kind()) && isNumericKind(ky.Value.Kind()) {
			return constant.Compare(kx.Value, op, ky.Value), true
		}
		return false, false
	}
	if op == token.EQL || op == token.NEQ {
		if xConst && kx.IsNil() && isKnownNonNil(y) {
			return op == token.NEQ, true
		}
		if yConst && ky.IsNil() && isKnownNonNil(x) {
			return op == token.NEQ, true
		}
	}
	return false, false
}

func isNumericKind(k constant.Kind) bool {
	return k == constant.Int || k == constant.Float
}

func isKnownNonNil(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.Alloc, *ssa.MakeChan, *ssa.MakeMap, *ssa.MakeSlice, *ssa.MakeClosure, *ssa.Function, *ssa.Global:
		return true
	}
	return false
}

// launchExprValues resolves an expression inside body (a constant, len(x), or
// a parameter/captured variable/fresh field) to its concrete value(s) at start.
func (c *checker) launchExprValues(start *ssa.Go, body *ssa.Function, v ssa.Value) ([]ssa.Value, bool) {
	if k, ok := v.(*ssa.Const); ok {
		return []ssa.Value{k}, true
	}
	if call, ok := v.(*ssa.Call); ok {
		if b, ok := call.Call.Value.(*ssa.Builtin); ok && b.Name() == "len" && len(call.Call.Args) == 1 {
			return c.launchLenValues(start, body, call.Call.Args[0])
		}
		return nil, false
	}
	vals, ok := c.launchValues(start, body, v)
	if !ok {
		return nil, false
	}
	var out []ssa.Value
	for _, val := range vals {
		expanded, ok := expandLaunchPhi(val, 0, nil)
		if !ok {
			return nil, false
		}
		out = append(out, expanded...)
		if len(out) > maxLaunchPhiValues {
			return nil, false
		}
	}
	return out, len(out) > 0
}

func (c *checker) launchLenValues(start *ssa.Go, body *ssa.Function, arg ssa.Value) ([]ssa.Value, bool) {
	if arr, ok := arg.Type().Underlying().(*types.Array); ok {
		return []ssa.Value{ssa.NewConst(constant.MakeInt64(arr.Len()), types.Typ[types.Int])}, true
	}
	if ptr, ok := arg.Type().Underlying().(*types.Pointer); ok {
		if arr, ok := ptr.Elem().Underlying().(*types.Array); ok {
			return []ssa.Value{ssa.NewConst(constant.MakeInt64(arr.Len()), types.Typ[types.Int])}, true
		}
	}
	vals, ok := c.launchExprValues(start, body, arg)
	if !ok || len(vals) == 0 {
		return nil, false
	}
	out := make([]ssa.Value, 0, len(vals))
	for _, a := range vals {
		n, ok := constLen(a)
		if !ok {
			return nil, false
		}
		out = append(out, ssa.NewConst(constant.MakeInt64(n), types.Typ[types.Int]))
	}
	return out, true
}

func constLen(v ssa.Value) (int64, bool) {
	switch x := v.(type) {
	case *ssa.Const:
		if x.IsNil() {
			return 0, true
		}
		if x.Value != nil && x.Value.Kind() == constant.String {
			return int64(len(constant.StringVal(x.Value))), true
		}
	case *ssa.MakeSlice:
		if k, ok := x.Len.(*ssa.Const); ok && k.Value != nil && k.Value.Kind() == constant.Int {
			if n, exact := constant.Int64Val(k.Value); exact && n >= 0 {
				return n, true
			}
		}
	case *ssa.Slice:
		var lo int64
		if x.Low != nil {
			k, ok := x.Low.(*ssa.Const)
			if !ok || k.Value == nil || k.Value.Kind() != constant.Int {
				return 0, false
			}
			var exact bool
			lo, exact = constant.Int64Val(k.Value)
			if !exact || lo < 0 {
				return 0, false
			}
		}
		var hi int64
		if x.High != nil {
			k, ok := x.High.(*ssa.Const)
			if !ok || k.Value == nil || k.Value.Kind() != constant.Int {
				return 0, false
			}
			var exact bool
			hi, exact = constant.Int64Val(k.Value)
			if !exact || hi < lo {
				return 0, false
			}
			return hi - lo, true
		}
		if baseLen, ok := constLen(x.X); ok && baseLen >= lo {
			return baseLen - lo, true
		}
		if ptr, ok := x.X.Type().Underlying().(*types.Pointer); ok {
			if arr, ok := ptr.Elem().Underlying().(*types.Array); ok && arr.Len() >= lo {
				return arr.Len() - lo, true
			}
		}
	}
	return 0, false
}

const maxLaunchPhiValues = 8

func expandLaunchPhi(v ssa.Value, depth int, seen map[*ssa.Phi]bool) ([]ssa.Value, bool) {
	phi, ok := v.(*ssa.Phi)
	if !ok {
		return []ssa.Value{v}, true
	}
	if depth >= 4 || len(phi.Edges) == 0 || len(phi.Edges) > maxLaunchPhiValues {
		return nil, false
	}
	if seen[phi] {
		return nil, false
	}
	if seen == nil {
		seen = make(map[*ssa.Phi]bool)
	}
	seen[phi] = true
	defer delete(seen, phi)
	var out []ssa.Value
	for _, e := range phi.Edges {
		if e == phi {
			continue
		}
		vals, ok := expandLaunchPhi(e, depth+1, seen)
		if !ok {
			return nil, false
		}
		out = append(out, vals...)
		if len(out) > maxLaunchPhiValues {
			return nil, false
		}
	}
	return out, len(out) > 0
}

// launchValues follows a parameter or a captured variable, optionally
// followed by a field load. Reject stores or escapes through any other use.
func (c *checker) launchValues(start *ssa.Go, body *ssa.Function, v ssa.Value) ([]ssa.Value, bool) {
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
		var stores []*ssa.Store
		hasDomStore := false
		for _, ref := range *cell.Referrers() {
			if ref == closure {
				continue
			}
			if st, ok := ref.(*ssa.Store); ok && st.Addr == cell {
				if engine.MayPrecede(start, st, cell) {
					return nil, false
				}
				if engine.Dominates(st, start) {
					hasDomStore = true
				}
				stores = append(stores, st)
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
		if len(stores) == 0 {
			if field >= 0 {
				return nil, false
			}
			zv, ok := zeroGuardValue(v.Type())
			if !ok {
				return nil, false
			}
			return []ssa.Value{ssa.NewConst(zv, v.Type())}, true
		}
		if len(stores) > 1 {
			if field >= 0 || len(stores) > maxLaunchPhiValues {
				return nil, false
			}
			var out []ssa.Value
			if !hasDomStore {
				zv, ok := zeroGuardValue(v.Type())
				if !ok {
					return nil, false
				}
				out = append(out, ssa.NewConst(zv, v.Type()))
			}
			for _, st := range stores {
				out = append(out, st.Val)
			}
			return out, true
		}
		if !hasDomStore {
			if field >= 0 {
				return nil, false
			}
			zv, ok := zeroGuardValue(v.Type())
			if !ok {
				return nil, false
			}
			return []ssa.Value{ssa.NewConst(zv, v.Type()), stores[0].Val}, true
		}
		v, use = stores[0].Val, stores[0]
	default:
		return nil, false
	}
	seenCallers := make(map[*ssa.Function]bool)
	for range 4 {
		p, ok := v.(*ssa.Parameter)
		if !ok {
			break
		}
		if field >= 0 && !singleUse(p, use) {
			return nil, false
		}
		fn := p.Parent()
		if seenCallers[fn] {
			return nil, false
		}
		seenCallers[fn] = true
		call := c.onlyDirectCall(fn)
		if call == nil {
			return nil, false
		}
		i := slices.Index(fn.Params, p)
		if i < 0 || i >= len(call.Call.Args) {
			return nil, false
		}
		v, use = call.Call.Args[i], call
	}
	if field < 0 {
		return []ssa.Value{v}, true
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
		zv, ok := zeroGuardValue(guardType)
		if !ok {
			return nil, false
		}
		val = ssa.NewConst(zv, guardType)
	}
	return []ssa.Value{val}, true
}

func zeroGuardValue(t types.Type) (constant.Value, bool) {
	switch u := t.Underlying().(type) {
	case *types.Basic:
		switch {
		case u.Kind() == types.Bool:
			return constant.MakeBool(false), true
		case u.Info()&types.IsInteger != 0:
			return constant.MakeInt64(0), true
		case u.Info()&types.IsFloat != 0:
			return constant.MakeFloat64(0), true
		case u.Kind() == types.String:
			return constant.MakeString(""), true
		case u.Kind() == types.UnsafePointer:
			return nil, true
		}
	case *types.Pointer, *types.Slice, *types.Map, *types.Chan, *types.Interface, *types.Signature:
		return nil, true
	}
	return nil, false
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
		for _, f := range c.prog.Funcs {
			for _, b := range f.Blocks {
				for _, instr := range b.Instrs {
					call, ok := instr.(*ssa.Call)
					if !ok {
						continue
					}
					target, ok := call.Call.Value.(*ssa.Function)
					if !ok || !c.prog.SingleUse(target) {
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
			if runs, known := c.launchGuard(start, body, g); known {
				dead = !runs
			} else if runs, known, _ := c.evalInitInvariant(at, g); known {
				dead = !runs
			}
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
