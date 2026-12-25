package races

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

type poolPutSite struct {
	instr         ssa.Instruction
	val           ssa.Value // unwrapped root object passed to Put
	pos           token.Pos
	fieldDetached bool // deferred closure detaches a slice field before Put
}

type deferPutRoot struct {
	val           ssa.Value
	fieldDetached bool
}

// findPoolPutWrappers returns package-local helper functions and methods with
// no return values that unconditionally pass a parameter (or receiver) to
// (*sync.Pool).Put (or another local/imported pool-put wrapper) on every
// non-nil return path. Maps function -> parameter index.
func (c *checker) findPoolPutWrappers() map[*ssa.Function]int {
	type candidate struct {
		fn       *ssa.Function
		paramIdx int
	}
	var cands []candidate
	for _, fn := range c.prog.Funcs {
		if len(fn.Blocks) == 0 || fn.Parent() != nil {
			continue
		}
		if fn.Signature.Results().Len() != 0 {
			continue
		}
		hasRecv := fn.Signature.Recv() != nil
		var paramIdx int
		switch {
		case !hasRecv && len(fn.Params) == 1:
			paramIdx = 0
		case hasRecv && len(fn.Params) == 1:
			paramIdx = 0
		case hasRecv && len(fn.Params) == 2:
			paramIdx = 1
		default:
			continue
		}
		if !isPoolTrackableType(fn.Params[paramIdx].Type()) {
			continue
		}
		cands = append(cands, candidate{fn: fn, paramIdx: paramIdx})
	}
	wrappers := make(map[*ssa.Function]int)
	for changed := true; changed; {
		changed = false
		for _, cand := range cands {
			if _, ok := wrappers[cand.fn]; ok {
				continue
			}
			param := cand.fn.Params[cand.paramIdx]
			var putCalls []*ssa.Call
			for _, b := range cand.fn.Blocks {
				if b == cand.fn.Recover || (b != cand.fn.Blocks[0] && len(b.Preds) == 0) || engine.Excluded(b) {
					continue
				}
				for _, instr := range b.Instrs {
					call, ok := instr.(*ssa.Call)
					if !ok {
						continue
					}
					arg, ok := c.poolPutArg(&call.Call, wrappers)
					if !ok {
						continue
					}
					if unwrapMakeInterface(arg) == param {
						putCalls = append(putCalls, call)
					}
				}
			}
			for _, putCall := range putCalls {
				if closureDetachesBeforePut(param, putCall) {
					continue
				}
				uncond := true
				hasDominatedReturn := false
				for _, b := range cand.fn.Blocks {
					if b == cand.fn.Recover || (b != cand.fn.Blocks[0] && len(b.Preds) == 0) || engine.Excluded(b) {
						continue
					}
					for _, instr := range b.Instrs {
						ret, ok := instr.(*ssa.Return)
						if !ok {
							continue
						}
						if engine.Dominates(putCall, ret) {
							hasDominatedReturn = true
							continue
						}
						if !dominatedByNilParam(ret, param) {
							uncond = false
							break
						}
					}
					if !uncond {
						break
					}
				}
				if uncond && hasDominatedReturn {
					wrappers[cand.fn] = cand.paramIdx
					changed = true
					break
				}
			}
		}
	}
	return wrappers
}

// dominatedByNilParam reports whether ret is only reached when param == nil.
func dominatedByNilParam(ret *ssa.Return, param *ssa.Parameter) bool {
	isNil := false
	engine.Conditions(ret, func(branch *ssa.If, holds bool) {
		cmp, ok := branch.Cond.(*ssa.BinOp)
		if !ok {
			return
		}
		if (cmp.Op == token.EQL && holds) || (cmp.Op == token.NEQ && !holds) {
			if engine.IsNilConst(cmp.X) && unwrapMakeInterface(cmp.Y) == param ||
				engine.IsNilConst(cmp.Y) && unwrapMakeInterface(cmp.X) == param {
				isNil = true
			}
		}
	})
	return isNil
}

func isDirectSyncPoolPut(common *ssa.CallCommon) bool {
	if common.IsInvoke() || len(common.Args) != 2 {
		return false
	}
	callee := common.StaticCallee()
	if callee == nil {
		return false
	}
	m, ok := callee.Object().(*types.Func)
	if !ok || m.Pkg() == nil || m.Pkg().Path() != "sync" || m.Name() != "Put" {
		return false
	}
	return engine.RecvName(m) == "Pool"
}

func (c *checker) poolPutArg(common *ssa.CallCommon, wrappers map[*ssa.Function]int) (ssa.Value, bool) {
	if isDirectSyncPoolPut(common) {
		return common.Args[1], true
	}
	if !common.IsInvoke() {
		if callee := common.StaticCallee(); callee != nil {
			if idx, ok := wrappers[callee]; ok && idx < len(common.Args) {
				return common.Args[idx], true
			}
			if orig := callee.Origin(); orig != nil && orig != callee {
				if idx, ok := wrappers[orig]; ok && idx < len(common.Args) {
					return common.Args[idx], true
				}
			}
			if rs, ok := c.lookupFact(callee); ok && rs.PoolPutParam > 0 {
				if idx := rs.PoolPutParam - 1; idx < len(common.Args) {
					return common.Args[idx], true
				}
			}
			if orig := callee.Origin(); orig != nil && orig != callee {
				if rs, ok := c.lookupFact(orig); ok && rs.PoolPutParam > 0 {
					if idx := rs.PoolPutParam - 1; idx < len(common.Args) {
						return common.Args[idx], true
					}
				}
			}
		}
	}
	return nil, false
}

func isPoolTrackableType(t types.Type) bool {
	if t == nil {
		return false
	}
	switch t.Underlying().(type) {
	case *types.Pointer, *types.Slice, *types.Map:
		return true
	}
	return false
}

// poolRootValue unwraps interface/type conversions and sole-stored local allocs
// to find the concrete pooled object. Returns nil if the value is nil, not a
// pointer/slice/map, or cannot be tracked unambiguously.
func poolRootValue(fn *ssa.Function, v ssa.Value) ssa.Value {
	v = unwrapMakeInterface(v)
	if v == nil {
		return nil
	}
	if c, ok := v.(*ssa.Const); ok && c.IsNil() {
		return nil
	}
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		if alloc, ok := load.X.(*ssa.Alloc); ok {
			if sole := soleStoreInFunc(fn, alloc); sole != nil {
				v = unwrapMakeInterface(sole)
			}
		}
	}
	if v == nil || !isPoolTrackableType(v.Type()) {
		return nil
	}
	if c, ok := v.(*ssa.Const); ok && c.IsNil() {
		return nil
	}
	return v
}

// deferClosurePoolPutRoots extracts pooled root values from an unconditional
// deferred closure literal such as:
//
//	defer func() { buf.Reset(); bufPool.Put(buf) }()
//	defer func(b *bytes.Buffer) { b.Reset(); bufPool.Put(b) }(buf)
//
// Only Put calls that dominate every Return of the deferred closure are
// included, so conditional defers like `if err != nil { pool.Put(x) }` are
// ignored.
func (c *checker) deferClosurePoolPutRoots(fn *ssa.Function, d *ssa.Defer, wrappers map[*ssa.Function]int) []deferPutRoot {
	if d.Call.IsInvoke() {
		return nil
	}
	var clFn *ssa.Function
	var bindings []ssa.Value
	switch v := d.Call.Value.(type) {
	case *ssa.MakeClosure:
		clFn, _ = v.Fn.(*ssa.Function)
		bindings = v.Bindings
	case *ssa.Function:
		if v.Parent() == fn {
			clFn = v
		}
	}
	if clFn == nil || len(clFn.Blocks) == 0 {
		return nil
	}
	var rets []*ssa.Return
	var puts []*ssa.Call
	for _, b := range clFn.Blocks {
		if b == clFn.Recover || (b != clFn.Blocks[0] && len(b.Preds) == 0) || engine.Excluded(b) {
			continue
		}
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Return:
				rets = append(rets, x)
			case *ssa.Call:
				if _, ok := c.poolPutArg(&x.Call, wrappers); ok {
					puts = append(puts, x)
				}
			}
		}
	}
	if len(rets) == 0 || len(puts) == 0 {
		return nil
	}
	var roots []deferPutRoot
	for _, put := range puts {
		uncond := true
		for _, ret := range rets {
			if !engine.Dominates(put, ret) {
				uncond = false
				break
			}
		}
		if !uncond {
			continue
		}
		arg, _ := c.poolPutArg(&put.Call, wrappers)
		arg = unwrapMakeInterface(arg)
		if closureDetachesBeforePut(arg, put) {
			continue
		}
		fieldDetached := closureDetachesSliceField(arg, put)
		var outerVal ssa.Value
		if load, ok := arg.(*ssa.UnOp); ok && load.Op == token.MUL {
			if fv, ok := load.X.(*ssa.FreeVar); ok {
				for i, cfv := range clFn.FreeVars {
					if cfv == fv && i < len(bindings) {
						if alloc, ok := bindings[i].(*ssa.Alloc); ok {
							outerVal = soleStoreInFunc(fn, alloc)
						}
						break
					}
				}
			}
		} else if param, ok := arg.(*ssa.Parameter); ok {
			for i, cp := range clFn.Params {
				if cp == param && i < len(d.Call.Args) {
					outerVal = d.Call.Args[i]
					break
				}
			}
		}
		if outerVal != nil {
			if root := poolRootValue(fn, outerVal); root != nil {
				roots = append(roots, deferPutRoot{val: root, fieldDetached: fieldDetached})
			}
		}
	}
	return roots
}
