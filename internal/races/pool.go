package races

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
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

// checkPoolUseAfterPut reports functions that:
//  1. Use an object (or a slice/field/element derived from it) on the same
//     execution path after passing it to (*sync.Pool).Put (or an unconditional
//     local wrapper).
//  2. Return a pooled object (or a slice/pointer aliasing it, such as
//     (*bytes.Buffer).Bytes(), AvailableBuffer(), or *slicePtr) while
//     defer (*sync.Pool).Put(obj) is active.
//  3. Put the same object into a sync.Pool more than once on the same path.
func (c *checker) checkPoolUseAfterPut() {
	if c.poolsShareOneObject() {
		return
	}
	wrappers := c.poolWrappers
	if wrappers == nil {
		wrappers = c.findPoolPutWrappers()
	}
	for _, fn := range c.prog.Funcs {
		if len(fn.Blocks) == 0 || c.skip(fn.Pos()) {
			continue
		}
		var directPuts []poolPutSite
		var deferPuts []poolPutSite
		for _, b := range fn.Blocks {
			if b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0) {
				continue
			}
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Call:
					if arg, ok := c.poolPutArg(&x.Call, wrappers); ok {
						if root := poolRootValue(fn, arg); root != nil {
							directPuts = append(directPuts, poolPutSite{instr: x, val: root, pos: x.Pos()})
						}
					}
				case *ssa.Defer:
					if arg, ok := c.poolPutArg(&x.Call, wrappers); ok {
						if root := poolRootValue(fn, arg); root != nil {
							deferPuts = append(deferPuts, poolPutSite{instr: x, val: root, pos: x.Pos()})
						}
					} else if roots := c.deferClosurePoolPutRoots(fn, x, wrappers); len(roots) > 0 {
						for _, root := range roots {
							deferPuts = append(deferPuts, poolPutSite{
								instr:         x,
								val:           root.val,
								pos:           x.Pos(),
								fieldDetached: root.fieldDetached,
							})
						}
					}
				}
			}
		}
		if len(directPuts) == 0 && len(deferPuts) == 0 {
			continue
		}
		if c.cfg.enabled(report.RulePoolAfterFailure) {
			c.checkFailedRequests(fn, slices.Concat(directPuts, deferPuts))
		}
		if !c.cfg.enabled(report.RulePoolUseAfterPut) {
			continue
		}
		c.checkPoolDirectUses(fn, directPuts, wrappers)
		c.checkPoolAsyncConsumers(fn, directPuts, deferPuts)
		if len(deferPuts) == 0 {
			continue
		}
		c.checkPoolDeferReturns(fn, deferPuts)
		c.checkPoolDoublePuts(fn, directPuts, deferPuts)
	}
}

// poolsShareOneObject reports whether each pool of the package always gives the same
// object, because its function New returns a variable from outside:
//
//	paths := load()
//	pool := &sync.Pool{New: func() any { return paths }}
//
// All the users of such a pool share the object, and Put changes nothing.
func (c *checker) poolsShareOneObject() bool {
	for _, m := range c.prog.SSA.Pkg.Members {
		if g, ok := m.(*ssa.Global); ok && isPool(g) {
			return false // the declaration can omit the function New
		}
	}
	pools, shared := 0, 0
	for _, fn := range c.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Alloc:
					if isPool(x) {
						pools++
					}
				case *ssa.FieldAddr:
					if isPool(x) {
						return false // each object of the struct type has a pool
					}
				case *ssa.Store:
					if addr, ok := x.Addr.(*ssa.FieldAddr); ok && isPoolNew(addr) {
						if !returnsCaptured(x.Val) {
							return false
						}
						shared++
					}
				}
			}
		}
	}
	return shared > 0 && shared == pools
}

// isPool reports whether addr is the address of a sync.Pool.
func isPool(addr ssa.Value) bool {
	return types.TypeString(addr.Type(), nil) == "*sync.Pool"
}

// isPoolNew reports whether addr is the address of the field New of a sync.Pool.
func isPoolNew(addr *ssa.FieldAddr) bool {
	field, ok := engine.FieldVar(addr)
	return ok && field.Name() == "New" && field.Pkg() != nil && field.Pkg().Path() == "sync"
}

// returnsCaptured reports whether v is a function literal that only returns a variable that
// it captures.
func returnsCaptured(v ssa.Value) bool {
	lit, ok := v.(*ssa.MakeClosure)
	if !ok || len(lit.Fn.(*ssa.Function).Blocks) != 1 {
		return false
	}
	block := lit.Fn.(*ssa.Function).Blocks[0]
	ret, ok := block.Instrs[len(block.Instrs)-1].(*ssa.Return)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	result := unwrapMakeInterface(ret.Results[0])
	if load, ok := result.(*ssa.UnOp); ok && load.Op == token.MUL {
		result = load.X
	}
	_, ok = result.(*ssa.FreeVar)
	return ok
}

// checkPoolDirectUses reports Case 1: direct Put(x) dominating a use (or second Put)
// of x or a direct alias of x.
func (c *checker) checkPoolDirectUses(fn *ssa.Function, directPuts []poolPutSite, wrappers map[*ssa.Function]int) {
	retSlots := collectReturnSlots(fn)
	for _, p := range directPuts {
		if unreachableBlock(p.instr.Block()) {
			continue
		}
		aliases := collectPoolAliases(fn, p.val)
		reportedForPut := false
		for _, b := range fn.Blocks {
			if reportedForPut {
				break
			}
			if b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0) || unreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if instr == p.instr || !engine.Dominates(p.instr, instr) {
					continue
				}
				kind, pos := c.poolUseKind(instr, aliases, p.val, wrappers, retSlots)
				if kind == "" {
					continue
				}
				if isDetachedPoolUse(instr, p.val, p.instr) {
					if !pos.IsValid() {
						pos = instr.Pos()
					}
					c.traceAt(pos, "pool-use-after-put: silent (detached or caller-owned slice)")
					continue
				}
				if c.precededByNoReturn(instr) {
					continue
				}
				if !pos.IsValid() {
					pos = instr.Pos()
				}
				if !pos.IsValid() {
					pos = p.pos
				}
				name := poolObjName(p.val)
				if kind == "double-put" {
					evidence := []report.Evidence{
						{Pos: p.pos, Label: fmt.Sprintf("%s put into sync.Pool here", name), Kind: report.StepConflict},
						{Pos: pos, Label: fmt.Sprintf("%s put into sync.Pool again here", name), Kind: report.StepConflict},
					}
					c.emit(fn, report.RulePoolUseAfterPut, pos, name,
						fmt.Sprintf("%s is put into sync.Pool more than once", name),
						fmt.Sprintf("%s is put into sync.Pool again here after already being put at %s; two goroutines can obtain the same object concurrently",
							name, c.at(p.pos)),
						evidence)
				} else {
					evidence := []report.Evidence{
						{Pos: p.pos, Label: fmt.Sprintf("%s put into sync.Pool here", name), Kind: report.StepConflict},
						{Pos: pos, Label: fmt.Sprintf("%s %s here after Put", name, kind), Kind: report.StepConflict},
					}
					c.emit(fn, report.RulePoolUseAfterPut, pos, name,
						fmt.Sprintf("%s is used after sync.Pool.Put", name),
						fmt.Sprintf("%s is %s here after being put into sync.Pool at %s; another goroutine can obtain and modify it concurrently",
							name, kind, c.at(p.pos)),
						evidence)
				}
				reportedForPut = true
				break
			}
		}
	}
}

// checkPoolDeferReturns reports Case 2: defer Put(x) dominating a return of x
// or an alias of x. In go/ssa, functions with defer store return values into
// synthetic result allocs, execute RunDefers, and then load those allocs in
// the final Return.
func (c *checker) checkPoolDeferReturns(fn *ssa.Function, deferPuts []poolPutSite) {
	for _, d := range deferPuts {
		if unreachableBlock(d.instr.Block()) {
			continue
		}
		retAliases := collectPoolAliases(fn, d.val)
		reportedRetPos := make(map[token.Pos]bool)
		emitDeferReturn := func(pos token.Pos) {
			if !pos.IsValid() {
				pos = d.pos
			}
			if reportedRetPos[pos] {
				return
			}
			reportedRetPos[pos] = true
			name := poolObjName(d.val)
			evidence := []report.Evidence{
				{Pos: d.pos, Label: fmt.Sprintf("deferred sync.Pool.Put of %s registered here", name), Kind: report.StepConflict},
				{Pos: pos, Label: fmt.Sprintf("%s (or data backed by it) returned here", name), Kind: report.StepConflict},
			}
			c.emit(fn, report.RulePoolUseAfterPut, pos, name,
				fmt.Sprintf("%s is returned while deferred sync.Pool.Put is active", name),
				fmt.Sprintf("%s (or a slice/pointer backed by it) is returned here, but deferred sync.Pool.Put at %s returns it to the pool when this function exits; copy the data before returning",
					name, c.at(d.pos)),
				evidence)
		}
		for _, b := range fn.Blocks {
			if b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0) || unreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				ret, ok := instr.(*ssa.Return)
				if !ok || c.precededByNoReturn(ret) {
					continue
				}
				for _, res := range ret.Results {
					if engine.Dominates(d.instr, ret) {
						if isReturnedPoolAlias(res, d.val, retAliases, ret, d.fieldDetached) {
							emitDeferReturn(ret.Pos())
							continue
						} else if retAliases[res] {
							c.traceAt(ret.Pos(), "pool-use-after-put: silent (detached or caller-owned slice)")
						}
					}
					// Synthetic return-slot pattern: *retSlot = val; rundefers; return *retSlot.
					load, ok := res.(*ssa.UnOp)
					if !ok || load.Op != token.MUL {
						continue
					}
					alloc, ok := load.X.(*ssa.Alloc)
					if !ok || !isUnescapedReturnSlot(fn, alloc) {
						continue
					}
					for _, r := range *alloc.Referrers() {
						st, ok := r.(*ssa.Store)
						if !ok || st.Addr != alloc || unreachableBlock(st.Block()) {
							continue
						}
						if !engine.Dominates(d.instr, st) || c.precededByNoReturn(st) {
							continue
						}
						// Require a path from st to ret with no overwriting store to alloc.
						if !storeReachesReturn(st, alloc, ret) {
							continue
						}
						pos := st.Pos()
						if !pos.IsValid() {
							pos = ret.Pos()
						}
						if isReturnedPoolAlias(st.Val, d.val, retAliases, ret, d.fieldDetached) {
							emitDeferReturn(pos)
						} else if retAliases[st.Val] {
							c.traceAt(pos, "pool-use-after-put: silent (detached or caller-owned slice)")
						}
					}
				}
			}
		}
	}
}

// isUnescapedReturnSlot reports whether alloc is only directly loaded/stored
// inside fn (never captured by a closure or address-passed to a call).
func isUnescapedReturnSlot(fn *ssa.Function, alloc *ssa.Alloc) bool {
	refs := alloc.Referrers()
	if refs == nil {
		return false
	}
	for _, r := range *refs {
		if r.Parent() != fn {
			return false
		}
		switch x := r.(type) {
		case *ssa.Store:
			if x.Addr != alloc {
				return false
			}
		case *ssa.UnOp:
			if x.Op != token.MUL {
				return false
			}
		case *ssa.DebugRef:
			continue
		default:
			return false
		}
	}
	return true
}

// storeReachesReturn reports whether st can reach ret without any other store
// to alloc overwriting it along the path.
func storeReachesReturn(st *ssa.Store, alloc *ssa.Alloc, ret *ssa.Return) bool {
	stop := func(instr ssa.Instruction) bool {
		if other, ok := instr.(*ssa.Store); ok && other != st && other.Addr == alloc {
			return true
		}
		if call, ok := instr.(*ssa.Call); ok && skipsDefers(call) {
			return true
		}
		return false
	}
	return engine.Reaches(st, ret, stop, nil)
}

// checkPoolDoublePuts reports Case 3: duplicate defer Put(x) or direct Put(x)
// combined with defer Put(x).
func (c *checker) checkPoolDoublePuts(fn *ssa.Function, directPuts, deferPuts []poolPutSite) {
	var runDefers []*ssa.RunDefers
	for _, b := range fn.Blocks {
		if b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0) || unreachableBlock(b) {
			continue
		}
		for _, instr := range b.Instrs {
			if rd, ok := instr.(*ssa.RunDefers); ok && !c.precededByNoReturn(rd) {
				runDefers = append(runDefers, rd)
			}
		}
	}
	reportedDefer := make(map[ssa.Instruction]bool)
	for i, d2 := range deferPuts {
		if unreachableBlock(d2.instr.Block()) {
			continue
		}
		for j, d1 := range deferPuts {
			if j == i || d1.val != d2.val || unreachableBlock(d1.instr.Block()) {
				continue
			}
			if !engine.Dominates(d1.instr, d2.instr) || c.precededByNoReturn(d2.instr) {
				continue
			}
			if _, ok := canReachDeferRun(d2.instr); !ok {
				continue
			}
			reportedDefer[d2.instr] = true
			name := poolObjName(d2.val)
			evidence := []report.Evidence{
				{Pos: d1.pos, Label: fmt.Sprintf("deferred sync.Pool.Put of %s registered here", name), Kind: report.StepConflict},
				{Pos: d2.pos, Label: fmt.Sprintf("duplicate deferred sync.Pool.Put of %s registered here", name), Kind: report.StepConflict},
			}
			c.emit(fn, report.RulePoolUseAfterPut, d2.pos, name,
				fmt.Sprintf("%s is put into sync.Pool more than once", name),
				fmt.Sprintf("%s has a duplicate deferred sync.Pool.Put here (already deferred at %s); two goroutines can obtain the same object concurrently",
					name, c.at(d1.pos)),
				evidence)
			break
		}
	}
	for _, p := range directPuts {
		if unreachableBlock(p.instr.Block()) {
			continue
		}
		for _, d := range deferPuts {
			if reportedDefer[d.instr] || p.val != d.val || unreachableBlock(d.instr.Block()) {
				continue
			}
			var exitPos token.Pos
			var hit bool
			for _, rd := range runDefers {
				if engine.Dominates(d.instr, rd) && engine.Dominates(p.instr, rd) {
					exitPos = blockReturnPos(rd.Block())
					hit = true
					break
				}
			}
			if !hit && engine.Dominates(d.instr, p.instr) && !c.precededByNoReturn(p.instr) {
				exitPos, hit = canReachDeferRun(p.instr)
			}
			if !hit && engine.Dominates(p.instr, d.instr) && !c.precededByNoReturn(d.instr) {
				exitPos, hit = canReachDeferRun(d.instr)
			}
			if !hit {
				continue
			}
			name := poolObjName(p.val)
			evidence := []report.Evidence{
				{Pos: d.pos, Label: fmt.Sprintf("deferred sync.Pool.Put of %s registered here", name)},
				{Pos: p.pos, Label: fmt.Sprintf("%s explicitly put into sync.Pool here", name), Kind: report.StepConflict},
			}
			if exitPos.IsValid() {
				evidence = append(evidence, report.Evidence{
					Pos:   exitPos,
					Label: fmt.Sprintf("deferred sync.Pool.Put of %s runs again here", name),
					Kind:  report.StepConflict,
				})
			}
			c.emit(fn, report.RulePoolUseAfterPut, p.pos, name,
				fmt.Sprintf("%s is put into sync.Pool more than once", name),
				fmt.Sprintf("%s is put into sync.Pool here and again by deferred Put at %s; two goroutines can obtain the same object concurrently",
					name, c.at(d.pos)),
				evidence)
			break
		}
	}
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
				if b == cand.fn.Recover || (b != cand.fn.Blocks[0] && len(b.Preds) == 0) || unreachableBlock(b) {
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
					if b == cand.fn.Recover || (b != cand.fn.Blocks[0] && len(b.Preds) == 0) || unreachableBlock(b) {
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
			if isNilConst(cmp.X) && unwrapMakeInterface(cmp.Y) == param ||
				isNilConst(cmp.Y) && unwrapMakeInterface(cmp.X) == param {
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
	return recvName(m) == "Pool"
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

func unwrapMakeInterface(v ssa.Value) ssa.Value {
	for {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeInterface:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		default:
			return v
		}
	}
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
		if b == clFn.Recover || (b != clFn.Blocks[0] && len(b.Preds) == 0) || unreachableBlock(b) {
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

// closureDetachesBeforePut reports whether the deferred closure unconditionally
// overwrites *arg with a fresh/detached value (e.g. *p = nil or
// *buf = bytes.Buffer{}) before calling Put(arg). Resets that reuse the same
// backing array (e.g. *bp = (*bp)[:0]) do not count as detaching.
func closureDetachesBeforePut(arg ssa.Value, put *ssa.Call) bool {
	checkAddr := func(addr ssa.Value) bool {
		if addr == arg {
			return true
		}
		// Two separate loads of the same FreeVar (e.g. *buf = ...; pool.Put(buf)).
		l1, ok1 := arg.(*ssa.UnOp)
		l2, ok2 := addr.(*ssa.UnOp)
		return ok1 && ok2 && l1.Op == token.MUL && l2.Op == token.MUL && l1.X == l2.X
	}
	fn := put.Parent()
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			st, ok := instr.(*ssa.Store)
			if !ok || !checkAddr(st.Addr) {
				continue
			}
			if engine.Dominates(st, put) && !reusesBacking(st.Val, checkAddr, make(map[ssa.Value]bool)) {
				return true
			}
		}
	}
	return false
}

// isSliceFieldAddr reports whether fa addresses a slice-typed struct field.
func isSliceFieldAddr(fa *ssa.FieldAddr) bool {
	ptr, ok := fa.Type().Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	_, isSlice := ptr.Elem().Underlying().(*types.Slice)
	return isSlice
}

// closureDetachesSliceField reports whether the deferred closure stores a
// non-reused value into a slice field of arg (or calls a local helper that
// does so) before put (or anywhere in the closure when put is nil).
func closureDetachesSliceField(arg ssa.Value, put *ssa.Call) bool {
	checkAddr := func(addr ssa.Value) bool {
		if addr == arg {
			return true
		}
		l1, ok1 := arg.(*ssa.UnOp)
		l2, ok2 := addr.(*ssa.UnOp)
		return ok1 && ok2 && l1.Op == token.MUL && l2.Op == token.MUL && l1.X == l2.X
	}
	checkFieldAddr := func(field int) func(ssa.Value) bool {
		return func(addr ssa.Value) bool {
			fa, ok := addr.(*ssa.FieldAddr)
			return ok && fa.Field == field && checkAddr(fa.X)
		}
	}
	var fn *ssa.Function
	if put != nil {
		fn = put.Parent()
	} else if instr, ok := arg.(ssa.Instruction); ok {
		fn = instr.Parent()
	}
	if fn == nil {
		return false
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				if put != nil && !engine.Dominates(x, put) {
					continue
				}
				if checkAddr(x.Addr) && !reusesBacking(x.Val, checkAddr, make(map[ssa.Value]bool)) {
					return true
				}
				if fa, ok := x.Addr.(*ssa.FieldAddr); ok && isSliceFieldAddr(fa) && checkAddr(fa.X) &&
					!reusesBacking(x.Val, checkFieldAddr(fa.Field), make(map[ssa.Value]bool)) {
					return true
				}
			case *ssa.Call:
				if x == put || isSafePostPutBuiltin(&x.Call) {
					continue
				}
				if put != nil && !engine.Dominates(x, put) {
					continue
				}
				callee := x.Call.StaticCallee()
				if callee == nil || x.Call.IsInvoke() || len(callee.Blocks) == 0 {
					continue
				}
				for i, a := range x.Call.Args {
					if i < len(callee.Params) && checkAddr(a) && funcDetachesSliceField(callee, callee.Params[i], 0) {
						return true
					}
				}
			}
		}
	}
	return false
}

// funcDetachesSliceField reports whether a local helper stores a non-reused
// value into param or a slice-typed field of param (e.g. o.data = nil or
// o.data = in), ignoring scalar field resets like o.n = 0.
func funcDetachesSliceField(fn *ssa.Function, param *ssa.Parameter, depth int) bool {
	if fn == nil || len(fn.Blocks) == 0 || depth > 3 {
		return false
	}
	isParam := func(addr ssa.Value) bool { return addr == param }
	isParamField := func(field int) func(ssa.Value) bool {
		return func(addr ssa.Value) bool {
			fa, ok := addr.(*ssa.FieldAddr)
			return ok && fa.Field == field && fa.X == param
		}
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				if x.Addr == param && !reusesBacking(x.Val, isParam, make(map[ssa.Value]bool)) {
					return true
				}
				if fa, ok := x.Addr.(*ssa.FieldAddr); ok && isSliceFieldAddr(fa) && fa.X == param &&
					!reusesBacking(x.Val, isParamField(fa.Field), make(map[ssa.Value]bool)) {
					return true
				}
			case *ssa.Call:
				callee := x.Call.StaticCallee()
				if callee == nil || x.Call.IsInvoke() {
					continue
				}
				for i, a := range x.Call.Args {
					if a == param && i < len(callee.Params) && funcDetachesSliceField(callee, callee.Params[i], depth+1) {
						return true
					}
				}
			}
		}
	}
	return false
}

func reusesBacking(v ssa.Value, isArg func(ssa.Value) bool, seen map[ssa.Value]bool) bool {
	if v == nil || seen[v] {
		return false
	}
	seen[v] = true
	switch x := v.(type) {
	case *ssa.UnOp:
		return x.Op == token.MUL && isArg(x.X)
	case *ssa.Slice:
		return reusesBacking(x.X, isArg, seen)
	case *ssa.Phi:
		for _, e := range x.Edges {
			if reusesBacking(e, isArg, seen) {
				return true
			}
		}
	case *ssa.Call:
		if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "append" && len(x.Call.Args) > 0 {
			return reusesBacking(x.Call.Args[0], isArg, seen)
		}
	}
	return false
}

// collectReturnSlots maps each unescaped synthetic return-slot Alloc in fn to
// all Return instructions that load it.
func collectReturnSlots(fn *ssa.Function) map[*ssa.Alloc][]*ssa.Return {
	var slots map[*ssa.Alloc][]*ssa.Return
	for _, b := range fn.Blocks {
		if b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0) || unreachableBlock(b) {
			continue
		}
		for _, instr := range b.Instrs {
			ret, ok := instr.(*ssa.Return)
			if !ok {
				continue
			}
			for _, res := range ret.Results {
				load, ok := res.(*ssa.UnOp)
				if !ok || load.Op != token.MUL {
					continue
				}
				alloc, ok := load.X.(*ssa.Alloc)
				if !ok || !isUnescapedReturnSlot(fn, alloc) {
					continue
				}
				if slots == nil {
					slots = make(map[*ssa.Alloc][]*ssa.Return)
				}
				slots[alloc] = append(slots[alloc], ret)
			}
		}
	}
	return slots
}

// soleStoreInFunc returns the stored value if alloc has exactly one *ssa.Store
// in fn, is never mutated by any capturing closure, and is not otherwise
// address-escaped to a call that could mutate it.
func soleStoreInFunc(fn *ssa.Function, alloc *ssa.Alloc) ssa.Value {
	refs := alloc.Referrers()
	if refs == nil {
		return nil
	}
	var store *ssa.Store
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.Store:
			if x.Addr == alloc {
				if store != nil || x.Parent() != fn {
					return nil
				}
				store = x
			}
		case *ssa.UnOp:
			if x.Op != token.MUL {
				return nil
			}
		case *ssa.MakeClosure:
			// Allow read-only captures by closures (e.g. defer func() { buf.Reset(); pool.Put(buf) }()).
			clFn, ok := x.Fn.(*ssa.Function)
			if !ok {
				return nil
			}
			for i, b := range x.Bindings {
				if b == alloc {
					if i >= len(clFn.FreeVars) || !freeVarReadOnly(clFn.FreeVars[i]) {
						return nil
					}
				}
			}
		case *ssa.DebugRef:
			continue
		default:
			return nil
		}
	}
	if store == nil {
		return nil
	}
	return store.Val
}

// freeVarReadOnly reports whether fv is only ever dereferenced (loaded) or
// passed read-only to nested closures, never stored to or address-escaped.
func freeVarReadOnly(fv *ssa.FreeVar) bool {
	refs := fv.Referrers()
	if refs == nil {
		return true
	}
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.UnOp:
			if x.Op != token.MUL {
				return false
			}
		case *ssa.MakeClosure:
			clFn, ok := x.Fn.(*ssa.Function)
			if !ok {
				return false
			}
			for i, b := range x.Bindings {
				if b == fv {
					if i >= len(clFn.FreeVars) || !freeVarReadOnly(clFn.FreeVars[i]) {
						return false
					}
				}
			}
		case *ssa.DebugRef:
			continue
		default:
			return false
		}
	}
	return true
}

// collectPoolAliases collects SSA values in the same function that directly
// alias root's backing memory: root itself, loads from an unmutated local
// capture cell storing root, address derivations (FieldAddr, IndexAddr),
// subslices (Slice), (*bytes.Buffer).Bytes()/AvailableBuffer(), local pure
// backing-slice getters (via engine.ResultAliasesParamBacking), and direct
// dereference *root when root is *[]T or *map[K]V.
//
// It does not follow loads of pointer, interface, map, or slice-element fields,
// because those may hold caller-owned or freshly allocated objects rather than
// pooled backing storage.
func collectPoolAliases(fn *ssa.Function, root ssa.Value) map[ssa.Value]bool {
	aliases := map[ssa.Value]bool{root: true}
	rootVals := map[ssa.Value]bool{root: true}
	queue := []ssa.Value{root}
	add := func(v ssa.Value) {
		if v != nil && !aliases[v] {
			aliases[v] = true
			queue = append(queue, v)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		refs := cur.Referrers()
		if refs == nil {
			continue
		}
		for _, r := range *refs {
			switch x := r.(type) {
			case *ssa.Store:
				// Follow root stored into an unmutated local capture cell
				// (e.g. when a closure captures buf or bp).
				if cur == root && x.Val == root && x.Parent() == fn {
					if alloc, ok := x.Addr.(*ssa.Alloc); ok && soleStoreInFunc(fn, alloc) == root {
						if arefs := alloc.Referrers(); arefs != nil {
							for _, ar := range *arefs {
								if load, ok := ar.(*ssa.UnOp); ok && load.Op == token.MUL && load.Parent() == fn {
									rootVals[load] = true
									add(load)
								}
							}
						}
					}
				}
			case *ssa.MakeInterface:
				if x.X == cur {
					add(x)
				}
			case *ssa.ChangeInterface:
				if x.X == cur {
					add(x)
				}
			case *ssa.ChangeType:
				if x.X == cur {
					add(x)
				}
			case *ssa.FieldAddr:
				if x.X == cur {
					add(x)
				}
			case *ssa.IndexAddr:
				if x.X == cur {
					add(x)
				}
			case *ssa.Slice:
				if x.X == cur {
					add(x)
				}
			case *ssa.UnOp:
				// Only follow direct dereference *root (or *captureLoad) for pooled *[]T / *map[K]V.
				if x.Op == token.MUL && rootVals[x.X] {
					switch x.Type().Underlying().(type) {
					case *types.Slice, *types.Map:
						add(x)
					}
				}
			case *ssa.Call:
				if isBytesBufferAliasMethod(&x.Call, cur) {
					add(x)
				} else if resIdx, ok := retainingWrapperResult(&x.Call, cur); ok {
					if resIdx < 0 {
						add(x)
					} else if crefs := x.Referrers(); crefs != nil {
						for _, cr := range *crefs {
							if ext, ok := cr.(*ssa.Extract); ok && ext.Index == resIdx {
								add(ext)
							}
						}
					}
				} else if callee := x.Call.StaticCallee(); callee != nil && !x.Call.IsInvoke() && callee.Signature != nil {
					if callee.Signature.Results().Len() == 1 {
						if idx, ok := engine.ResultAliasesParamBacking(callee, 0); ok && idx < len(x.Call.Args) && x.Call.Args[idx] == cur {
							add(x)
						}
					} else if crefs := x.Referrers(); crefs != nil {
						for _, cr := range *crefs {
							if ext, ok := cr.(*ssa.Extract); ok {
								if idx, ok := engine.ResultAliasesParamBacking(callee, ext.Index); ok && idx < len(x.Call.Args) && x.Call.Args[idx] == cur {
									add(ext)
								}
							}
						}
					}
				}
			}
		}
	}
	return aliases
}

// retainingWrapperResult reports whether common is a known stdlib wrapper
// constructor that retains cur's backing storage without copying (such as
// bytes.NewReader, io.NopCloser, bufio.NewReader, or http.NewRequest).
// Returns (-1, true) for single-value results or (tupleIdx, true) for tuple results.
func retainingWrapperResult(common *ssa.CallCommon, cur ssa.Value) (int, bool) {
	if common.IsInvoke() {
		return 0, false
	}
	callee := common.StaticCallee()
	if callee == nil {
		return 0, false
	}
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Pkg() == nil {
		return 0, false
	}
	pkg := obj.Pkg().Path()
	name := obj.Name()
	switch pkg {
	case "bytes":
		if (name == "NewReader" || name == "NewBuffer") && len(common.Args) == 1 && common.Args[0] == cur {
			return -1, true
		}
	case "io":
		if name == "NopCloser" && len(common.Args) == 1 && common.Args[0] == cur {
			return -1, true
		}
		if name == "LimitReader" && len(common.Args) == 2 && common.Args[0] == cur {
			return -1, true
		}
	case "bufio":
		if (name == "NewReader" || name == "NewReaderSize") && len(common.Args) >= 1 && common.Args[0] == cur {
			return -1, true
		}
	case "net/http":
		if name == "NewRequest" && len(common.Args) == 3 && common.Args[2] == cur {
			return 0, true
		}
		if name == "NewRequestWithContext" && len(common.Args) == 4 && common.Args[3] == cur {
			return 0, true
		}
	}
	return 0, false
}

// checkPoolAsyncConsumers reports when an alias of a pooled buffer is handed
// off to an asynchronous consumer (via channel send or goroutine launch) and
// the buffer is returned to sync.Pool (directly or via defer) without waiting
// for the consumer to finish.
func (c *checker) checkPoolAsyncConsumers(fn *ssa.Function, directPuts, deferPuts []poolPutSite) {
	allPuts := make([]poolPutSite, 0, len(directPuts)+len(deferPuts))
	allPuts = append(allPuts, directPuts...)
	allPuts = append(allPuts, deferPuts...)
	if len(allPuts) == 0 {
		return
	}

	type asyncHandoff struct {
		instr      ssa.Instruction
		startInstr ssa.Instruction // where reachability starts (e.g. send-taken block for non-blocking select)
		val        ssa.Value       // the handed-off value (for field overwrite checks)
		desc       string
		pos        token.Pos
	}

	reported := make(map[token.Pos]bool)
	for _, p := range allPuts {
		if p.fieldDetached || unreachableBlock(p.instr.Block()) {
			continue
		}
		aliases := collectPoolAliases(fn, p.val)
		_, isDefer := p.instr.(*ssa.Defer)

		// Stop reachability at reacquisition of p.val (e.g. next loop iteration
		// getting a fresh buffer from the pool).
		reacquireStop := func(instr ssa.Instruction) bool {
			if rootInstr, ok := p.val.(ssa.Instruction); ok && instr == rootInstr {
				return true
			}
			return false
		}

		// hasCompletionWait reports whether every path from `from` to `to`
		// (without reacquiring p.val) passes through a signal/cancel acquire
		// (e.g. <-done, wg.Wait(), select receive). Unrelated mutex locks
		// (byLock) do not count as consumer completion.
		hasCompletionWait := func(from, to ssa.Instruction) bool {
			stopWait := func(instr ssa.Instruction) bool {
				if reacquireStop(instr) {
					return true
				}
				if instr == from || instr == to {
					return false
				}
				// Ignore RunDefers here; LIFO defer waits are checked explicitly below.
				if _, isRD := instr.(*ssa.RunDefers); isRD {
					return false
				}
				return c.orders.of(instr).acquire&(bySignal|byCancel) != 0
			}
			return !engine.Reaches(from, to, stopWait, nil)
		}

		// Collect local struct allocations (and value loads of them) that hold
		// an alias in a field, along with the store instruction so overwrites
		// before handoff can be detected.
		type structFieldHold struct {
			alloc *ssa.Alloc
			field int
			store *ssa.Store
		}
		structHolders := make(map[ssa.Value]structFieldHold)
		for a := range aliases {
			if a.Referrers() == nil {
				continue
			}
			for _, ref := range *a.Referrers() {
				st, ok := ref.(*ssa.Store)
				if !ok || st.Val != a || st.Parent() != fn {
					continue
				}
				fa, ok := st.Addr.(*ssa.FieldAddr)
				if !ok {
					continue
				}
				alloc, ok := fa.X.(*ssa.Alloc)
				if !ok || alloc.Parent() != fn {
					continue
				}
				hold := structFieldHold{alloc: alloc, field: fa.Field, store: st}
				structHolders[alloc] = hold
				// Also track value loads (*alloc) for sending structs by value.
				if alloc.Referrers() != nil {
					for _, aref := range *alloc.Referrers() {
						if load, ok := aref.(*ssa.UnOp); ok && load.Op == token.MUL && load.X == alloc {
							structHolders[load] = hold
						}
					}
				}
			}
		}

		matchesAlias := func(v ssa.Value, at ssa.Instruction) bool {
			if aliases[v] {
				return true
			}
			if hold, ok := structHolders[v]; ok {
				return !fieldOverwrittenBetween(hold.alloc, hold.field, hold.store, at)
			}
			return false
		}

		var handoffs []asyncHandoff
		for _, b := range fn.Blocks {
			if b == fn.Recover || unreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Send:
					if matchesAlias(x.X, x) {
						handoffs = append(handoffs, asyncHandoff{instr: x, startInstr: x, val: x.X, desc: "sent on channel", pos: x.Pos()})
					}
				case *ssa.Select:
					for i, st := range x.States {
						if st.Dir == types.SendOnly && matchesAlias(st.Send, x) {
							// Follow only the branch of the send. In the other
							// branches, the send did not occur.
							startAt := selectSendTakenInstr(x, i)
							if startAt == nil {
								continue
							}
							handoffs = append(handoffs, asyncHandoff{instr: x, startInstr: startAt, val: st.Send, desc: "sent on channel", pos: x.Pos()})
						}
					}
				case *ssa.Go:
					if goUsesBackingAlias(x, aliases, matchesAlias) {
						handoffs = append(handoffs, asyncHandoff{instr: x, startInstr: x, desc: "passed to goroutine", pos: x.Pos()})
					}
				}
			}
		}
		if len(handoffs) == 0 {
			continue
		}

		for _, h := range handoffs {
			if reported[h.pos] || isDetachedPoolUse(h.instr, p.val, p.instr) {
				continue
			}
			// Check if the pooled buffer itself was detached by whole-struct
			// overwrite (e.g. *buf = bytes.Buffer{}) before Put.
			if wholeStructDetachedBeforePut(p.val, p.instr) {
				continue
			}
			var premature bool
			if isDefer {
				// Active defer Put: either registered before h.instr, or
				// registered on a path from h.startInstr to a return.
				rootInstr, _ := p.val.(ssa.Instruction)
				deferBefore := engine.Dominates(p.instr, h.instr) || engine.MayPrecede(p.instr, h.instr, rootInstr)
				for _, b := range fn.Blocks {
					if b == fn.Recover || unreachableBlock(b) || len(b.Instrs) == 0 {
						continue
					}
					ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
					if !ok {
						continue
					}
					deferActive := deferBefore && engine.Reaches(h.startInstr, ret, reacquireStop, nil)
					if !deferActive {
						// Check defer registered after handoff on the way to ret.
						deferActive = engine.Reaches(h.startInstr, p.instr, reacquireStop, nil) &&
							engine.Reaches(p.instr, ret, reacquireStop, nil)
					}
					if !deferActive {
						continue
					}
					if !hasCompletionWait(h.startInstr, ret) && !hasLIFODeferWaitBefore(fn, p.instr, ret, c.orders) {
						premature = true
						break
					}
				}
			} else {
				// Direct Put: check if p.instr is reachable from h.startInstr
				// without reacquiring p.val or hitting a completion wait.
				if engine.Reaches(h.startInstr, p.instr, reacquireStop, nil) && !hasCompletionWait(h.startInstr, p.instr) {
					premature = true
				}
			}
			if !premature {
				continue
			}
			reported[h.pos] = true
			name := poolObjName(p.val)
			evidence := []report.Evidence{
				{Pos: h.pos, Label: fmt.Sprintf("alias of %s is %s here", name, h.desc), Kind: report.StepConflict},
				{Pos: p.pos, Label: fmt.Sprintf("%s is returned to sync.Pool here while consumer may still access it", name), Kind: report.StepConflict},
			}
			f := report.Emit(c.pass, report.RulePoolUseAfterPut, p.pos,
				engine.Frame(fn).RelString(c.pass.Pkg),
				fmt.Sprintf("%s is returned to sync.Pool while an asynchronous consumer still holds an alias (%s); clone the payload or wait for completion before Put",
					name, h.desc),
				evidence)
			f.Title = fmt.Sprintf("%s returned to sync.Pool while still held by async consumer", name)
			c.findings = append(c.findings, f)
		}
	}
}

// selectSendTakenInstr returns the first instruction of the basic block entered
// when select sel chooses state caseIdx, or nil if undetermined.
func selectSendTakenInstr(sel *ssa.Select, caseIdx int) ssa.Instruction {
	if sel.Referrers() == nil {
		return nil
	}
	for _, ref := range *sel.Referrers() {
		ext, ok := ref.(*ssa.Extract)
		if !ok || ext.Index != 0 || ext.Referrers() == nil {
			continue
		}
		for _, eref := range *ext.Referrers() {
			cmp, ok := eref.(*ssa.BinOp)
			if !ok || (cmp.Op != token.EQL && cmp.Op != token.NEQ) || cmp.Referrers() == nil {
				continue
			}
			var k *ssa.Const
			if c, ok := cmp.X.(*ssa.Const); ok {
				k = c
			} else if c, ok := cmp.Y.(*ssa.Const); ok {
				k = c
			}
			if k == nil || k.Value == nil || k.Value.Kind() != constant.Int || k.Int64() != int64(caseIdx) {
				continue
			}
			for _, cref := range *cmp.Referrers() {
				br, ok := cref.(*ssa.If)
				if !ok || len(br.Block().Succs) != 2 {
					continue
				}
				succ := br.Block().Succs[0]
				if cmp.Op == token.NEQ {
					succ = br.Block().Succs[1]
				}
				if len(succ.Instrs) > 0 {
					return succ.Instrs[0]
				}
			}
		}
	}
	return nil
}

// fieldOverwrittenBetween reports whether alloc's field is overwritten by a
// different store strictly between store and at.
func fieldOverwrittenBetween(alloc *ssa.Alloc, field int, store *ssa.Store, at ssa.Instruction) bool {
	if alloc.Referrers() == nil {
		return false
	}
	for _, ref := range *alloc.Referrers() {
		fa, ok := ref.(*ssa.FieldAddr)
		if !ok || fa.X != alloc || fa.Field != field || fa.Referrers() == nil {
			continue
		}
		for _, fref := range *fa.Referrers() {
			other, ok := fref.(*ssa.Store)
			if !ok || other == store || other.Addr != fa {
				continue
			}
			if engine.Dominates(other, at) && engine.MayPrecede(store, other, nil) {
				return true
			}
		}
	}
	return false
}

// wholeStructDetachedBeforePut reports whether root (e.g. *bytes.Buffer) is
// overwritten as a whole struct (*buf = bytes.Buffer{}) dominating putInstr.
func wholeStructDetachedBeforePut(root ssa.Value, putInstr ssa.Instruction) bool {
	if root == nil || root.Referrers() == nil {
		return false
	}
	for _, ref := range *root.Referrers() {
		if st, ok := ref.(*ssa.Store); ok && st.Addr == root && engine.Dominates(st, putInstr) {
			return true
		}
	}
	return false
}

// hasLIFODeferWaitBefore reports whether a deferred completion wait (signal or
// cancel acquire) is registered AFTER deferPut and dominates ret, so under
// Go's LIFO defer order it runs BEFORE deferPut.
func hasLIFODeferWaitBefore(fn *ssa.Function, deferPut ssa.Instruction, ret *ssa.Return, ord *orders) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			d, ok := instr.(*ssa.Defer)
			if !ok || d == deferPut {
				continue
			}
			if ord.call(d).acquire&(bySignal|byCancel) == 0 {
				continue
			}
			if engine.Dominates(deferPut, d) && engine.Dominates(d, ret) {
				return true
			}
		}
	}
	return false
}

// goUsesBackingAlias reports whether goroutine g receives or captures an alias
// and may actually access its backing storage (not merely len/cap/nil-check).
func goUsesBackingAlias(g *ssa.Go, aliases map[ssa.Value]bool, matches func(ssa.Value, ssa.Instruction) bool) bool {
	if g == nil {
		return false
	}
	callee := g.Call.StaticCallee()
	for i, arg := range g.Call.Args {
		if !matches(arg, g) {
			continue
		}
		if callee != nil && len(callee.Blocks) > 0 && i < len(callee.Params) {
			if valueOnlyMetadataUses(callee.Params[i]) {
				continue
			}
		}
		return true
	}
	if mc, ok := g.Call.Value.(*ssa.MakeClosure); ok {
		clFn, _ := mc.Fn.(*ssa.Function)
		for i, b := range mc.Bindings {
			matched := matches(b, g)
			if !matched {
				if alloc, ok := b.(*ssa.Alloc); ok {
					if val := soleStoreInFunc(g.Parent(), alloc); val != nil && matches(val, g) {
						matched = true
					}
				}
			}
			if !matched {
				continue
			}
			if clFn != nil && len(clFn.Blocks) > 0 && i < len(clFn.FreeVars) {
				if freeVarOnlyMetadataUses(clFn.FreeVars[i]) {
					continue
				}
			}
			return true
		}
	}
	return false
}

func freeVarOnlyMetadataUses(fv *ssa.FreeVar) bool {
	if fv.Referrers() == nil {
		return true
	}
	for _, ref := range *fv.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if x.Op != token.MUL || !valueOnlyMetadataUses(x) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func valueOnlyMetadataUses(v ssa.Value) bool {
	if v.Referrers() == nil {
		return true
	}
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.BinOp:
		case *ssa.Call:
			if b, ok := x.Call.Value.(*ssa.Builtin); ok && (b.Name() == "len" || b.Name() == "cap") {
				continue
			}
			return false
		default:
			return false
		}
	}
	return true
}

// isBytesBufferAliasMethod reports whether call is (*bytes.Buffer).Bytes() or
// (*bytes.Buffer).AvailableBuffer() called with receiver recv.
func isBytesBufferAliasMethod(common *ssa.CallCommon, recv ssa.Value) bool {
	if common.IsInvoke() || len(common.Args) != 1 || common.Args[0] != recv {
		return false
	}
	callee := common.StaticCallee()
	if callee == nil {
		return false
	}
	m, ok := callee.Object().(*types.Func)
	if !ok || m.Pkg() == nil || m.Pkg().Path() != "bytes" || recvName(m) != "Buffer" {
		return false
	}
	return m.Name() == "Bytes" || m.Name() == "AvailableBuffer"
}

// isReturnedPoolAlias reports whether retVal aliases the pooled object root
// when ret executes (under an active defer Put(root)).
func isReturnedPoolAlias(retVal, root ssa.Value, retAliases map[ssa.Value]bool, ret *ssa.Return, fieldDetached bool) bool {
	if !retAliases[retVal] {
		return false
	}
	// If retVal came from dereferencing *bp (where bp is *[]T or *map[K]V)
	// or from a local pure backing-slice getter (e.g. b.Bytes()), check whether
	// the pooled object's backing slice was detached or populated with
	// caller-owned data before the return.
	if src, target := findPoolAliasSource(retVal, root); src != nil {
		if fieldDetached || hasInterveningDetach(src, target, ret) {
			return false
		}
	}
	return true
}

// isDetachedPoolUse reports whether every pooled alias operand of instr comes
// from a *bp dereference or local alias getter that was detached before
// putInstr ran.
func isDetachedPoolUse(instr ssa.Instruction, root ssa.Value, putInstr ssa.Instruction) bool {
	var rands []*ssa.Value
	rands = instr.Operands(rands)
	foundSrc := false
	for _, vp := range rands {
		if vp == nil || *vp == nil {
			continue
		}
		v := *vp
		if v == root {
			return false
		}
		if src, target := findPoolAliasSource(v, root); src != nil {
			foundSrc = true
			if !hasInterveningDetach(src, target, putInstr) {
				return false
			}
		}
	}
	return foundSrc
}

func findPoolAliasSource(v, root ssa.Value) (ssa.Instruction, ssa.Value) {
	seen := make(map[ssa.Value]bool)
	for v != nil && !seen[v] {
		seen[v] = true
		switch x := v.(type) {
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if x.X == root {
					return x, x.X
				}
				// Also match *bp where bp was loaded from a local capture cell storing root.
				if cellLoad, ok := x.X.(*ssa.UnOp); ok && cellLoad.Op == token.MUL {
					if alloc, ok := cellLoad.X.(*ssa.Alloc); ok && soleStoreInFunc(x.Parent(), alloc) == root {
						return x, x.X
					}
				}
			}
			return nil, nil
		case *ssa.Call:
			if callee := x.Call.StaticCallee(); callee != nil && !x.Call.IsInvoke() && !isBytesBufferAliasMethod(&x.Call, root) {
				if idx, ok := engine.ResultAliasesParamBacking(callee, 0); ok && idx < len(x.Call.Args) {
					arg := x.Call.Args[idx]
					if innerSrc, innerTarget := findPoolAliasSource(arg, root); innerSrc != nil {
						return innerSrc, innerTarget
					}
					if target, ok := poolAliasTarget(arg, root, x.Parent()); ok {
						return x, target
					}
				}
			}
			return nil, nil
		case *ssa.Extract:
			if call, ok := x.Tuple.(*ssa.Call); ok {
				if callee := call.Call.StaticCallee(); callee != nil && !call.Call.IsInvoke() {
					if idx, ok := engine.ResultAliasesParamBacking(callee, x.Index); ok && idx < len(call.Call.Args) {
						arg := call.Call.Args[idx]
						if innerSrc, innerTarget := findPoolAliasSource(arg, root); innerSrc != nil {
							return innerSrc, innerTarget
						}
						if target, ok := poolAliasTarget(arg, root, call.Parent()); ok {
							return call, target
						}
					}
				}
			}
			return nil, nil
		case *ssa.Slice:
			v = x.X
		case *ssa.IndexAddr:
			v = x.X
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeInterface:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		default:
			return nil, nil
		}
	}
	return nil, nil
}

func poolAliasTarget(v, root ssa.Value, fn *ssa.Function) (ssa.Value, bool) {
	seen := make(map[ssa.Value]bool)
	for v != nil && !seen[v] {
		seen[v] = true
		if v == root {
			return v, true
		}
		switch x := v.(type) {
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if alloc, ok := x.X.(*ssa.Alloc); ok && soleStoreInFunc(fn, alloc) == root {
					return x, true
				}
			}
			return nil, false
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeInterface:
			v = x.X
		default:
			return nil, false
		}
	}
	return nil, false
}

// hasInterveningDetach reports whether a store to target (or a field of target,
// or any sibling load of the same capture cell) or a call taking it can execute
// on a path from src to before without re-executing src (preventing loop
// back-edges from matching calls before src).
func hasInterveningDetach(src ssa.Instruction, target ssa.Value, before ssa.Instruction) bool {
	targets := []ssa.Value{target}
	if cellLoad, ok := target.(*ssa.UnOp); ok && cellLoad.Op == token.MUL {
		if alloc, ok := cellLoad.X.(*ssa.Alloc); ok && alloc.Referrers() != nil {
			for _, ar := range *alloc.Referrers() {
				if l, ok := ar.(*ssa.UnOp); ok && l.Op == token.MUL && l != target && l.Parent() == src.Parent() {
					targets = append(targets, l)
				}
			}
		}
	}
	stopAtSrcOrBefore := func(instr ssa.Instruction) bool {
		return instr == src || instr == before
	}
	stopAtSrc := func(instr ssa.Instruction) bool {
		return instr == src
	}
	_, isCallSrc := src.(*ssa.Call)
	reachesBetween := func(instr ssa.Instruction) bool {
		return engine.Reaches(src, instr, stopAtSrcOrBefore, nil) &&
			engine.Reaches(instr, before, stopAtSrc, nil)
	}
	// Collect any capture cells that store target so we can inspect deferred
	// closures capturing target (e.g. defer func() { o.data = nil }()).
	var captureAllocs []*ssa.Alloc
	if cellLoad, ok := target.(*ssa.UnOp); ok && cellLoad.Op == token.MUL {
		if alloc, ok := cellLoad.X.(*ssa.Alloc); ok {
			captureAllocs = append(captureAllocs, alloc)
		}
	}
	for _, t := range targets {
		refs := t.Referrers()
		if refs == nil {
			continue
		}
		isTarget := func(addr ssa.Value) bool { return addr == t }
		isTargetField := func(field int) func(ssa.Value) bool {
			return func(addr ssa.Value) bool {
				fa, ok := addr.(*ssa.FieldAddr)
				return ok && fa.Field == field && fa.X == t
			}
		}
		for _, r := range *refs {
			if r == before || r == src {
				continue
			}
			switch x := r.(type) {
			case *ssa.Store:
				if x.Addr == t {
					if reachesBetween(x) {
						return true
					}
					// Whole-object store before getter (e.g. *o = B{data: in}).
					if isCallSrc && engine.MayPrecede(x, src, nil) &&
						!reusesBacking(x.Val, isTarget, make(map[ssa.Value]bool)) {
						return true
					}
				} else if x.Val == t {
					if alloc, ok := x.Addr.(*ssa.Alloc); ok && soleStoreInFunc(src.Parent(), alloc) == t {
						captureAllocs = append(captureAllocs, alloc)
					}
				}
			case *ssa.FieldAddr:
				if x.X == t && isSliceFieldAddr(x) && x.Referrers() != nil {
					for _, fr := range *x.Referrers() {
						st, ok := fr.(*ssa.Store)
						if !ok || st.Addr != x {
							continue
						}
						if reachesBetween(st) &&
							!reusesBacking(st.Val, isTargetField(x.Field), make(map[ssa.Value]bool)) {
							return true
						}
						// A non-reused store to a slice field before a backing-slice getter
						// (e.g. o.data = callerSlice; return o.Bytes()) means the field
						// holds caller-owned data rather than pooled backing storage.
						if isCallSrc && engine.MayPrecede(st, src, nil) &&
							!reusesBacking(st.Val, isTargetField(x.Field), make(map[ssa.Value]bool)) {
							return true
						}
					}
				}
			case *ssa.Call:
				if isSafePostPutBuiltin(&x.Call) {
					continue
				}
				if reachesBetween(x) {
					if !isCallSrc {
						return true
					}
					callee := x.Call.StaticCallee()
					if callee == nil || x.Call.IsInvoke() || len(callee.Blocks) == 0 {
						return true
					}
					for i, a := range x.Call.Args {
						if a == t && i < len(callee.Params) && funcDetachesSliceField(callee, callee.Params[i], 0) {
							return true
						}
					}
				} else if isCallSrc && engine.MayPrecede(x, src, nil) {
					// A local initializer before the getter (e.g. o.Init(in)) that stores
					// a non-reused slice into a slice field means caller-owned data.
					if callee := x.Call.StaticCallee(); callee != nil && !x.Call.IsInvoke() {
						for i, a := range x.Call.Args {
							if a == t && i < len(callee.Params) && funcDetachesSliceField(callee, callee.Params[i], 0) {
								return true
							}
						}
					}
				}
			case *ssa.Defer:
				// A separate defer on the pooled object (e.g. defer P.Put(o); defer o.reset())
				// runs before an earlier defer Put at function exit. Ignore pool.Put itself.
				if _, isRet := before.(*ssa.Return); isRet && !isSafePostPutBuiltin(&x.Call) && engine.MayPrecede(x, before, nil) {
					if callee := x.Call.StaticCallee(); callee != nil && !x.Call.IsInvoke() {
						for i, a := range x.Call.Args {
							if a == t && i < len(callee.Params) && funcDetachesSliceField(callee, callee.Params[i], 0) {
								return true
							}
						}
					}
				}
			}
		}
	}
	// Check separate deferred closures capturing target's cell
	// (e.g. defer P.Put(o); defer func() { o.data = nil }()).
	if _, isRet := before.(*ssa.Return); isRet {
		for _, alloc := range captureAllocs {
			refs := alloc.Referrers()
			if refs == nil {
				continue
			}
			for _, r := range *refs {
				mc, ok := r.(*ssa.MakeClosure)
				if !ok {
					continue
				}
				clFn, ok := mc.Fn.(*ssa.Function)
				if !ok || mc.Referrers() == nil {
					continue
				}
				var fv *ssa.FreeVar
				for i, b := range mc.Bindings {
					if b == alloc && i < len(clFn.FreeVars) {
						fv = clFn.FreeVars[i]
						break
					}
				}
				if fv == nil {
					continue
				}
				hasDefer := false
				for _, cr := range *mc.Referrers() {
					if def, ok := cr.(*ssa.Defer); ok && def.Call.Value == mc && engine.MayPrecede(def, before, nil) {
						hasDefer = true
						break
					}
				}
				if !hasDefer || fv.Referrers() == nil {
					continue
				}
				for _, fr := range *fv.Referrers() {
					if load, ok := fr.(*ssa.UnOp); ok && load.Op == token.MUL && closureDetachesSliceField(load, nil) {
						return true
					}
				}
			}
		}
	}
	return false
}

// poolUseKind reports how instr uses an alias of a pooled object after Put.
// Returns ("", 0) if instr is not a hazardous post-Put use.
func isNonBodyHTTPReqField(v ssa.Value) bool {
	fa, ok := v.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	ptr, ok := types.Unalias(fa.X.Type()).(*types.Pointer)
	if !ok || !isNamed(ptr.Elem(), "net/http", "Request") {
		return false
	}
	st, ok := ptr.Elem().Underlying().(*types.Struct)
	if !ok || fa.Field < 0 || fa.Field >= st.NumFields() {
		return false
	}
	name := st.Field(fa.Field).Name()
	return name != "Body" && name != "GetBody"
}

func (c *checker) poolUseKind(instr ssa.Instruction, aliases map[ssa.Value]bool, root ssa.Value, wrappers map[*ssa.Function]int, retSlots map[*ssa.Alloc][]*ssa.Return) (string, token.Pos) {
	switch x := instr.(type) {
	case *ssa.UnOp:
		if x.Op == token.MUL && aliases[x.X] {
			if isNonBodyHTTPReqField(x.X) {
				return "", token.NoPos
			}
			return "read", x.Pos()
		}
	case *ssa.Store:
		if aliases[x.Addr] {
			return "written", x.Pos()
		}
		if aliases[x.Val] {
			switch addr := x.Addr.(type) {
			case *ssa.Alloc:
				// Direct Put followed by return in a function with any defer
				// stores into a synthetic return-slot Alloc.
				for _, ret := range retSlots[addr] {
					if storeReachesReturn(x, addr, ret) {
						return "returned", x.Pos()
					}
				}
			case *ssa.FieldAddr, *ssa.Global:
				return "stored", x.Pos()
			case *ssa.IndexAddr:
				if arr, isLocalArr := addr.X.(*ssa.Alloc); isLocalArr {
					if isPercentPVariadicStore(arr, addr.Index) {
						return "", token.NoPos
					}
					return "used", x.Pos()
				}
				return "stored", x.Pos()
			}
		}
	case *ssa.Lookup:
		if aliases[x.X] {
			return "read", x.Pos()
		}
	case *ssa.MapUpdate:
		if aliases[x.Map] {
			return "written", x.Pos()
		}
		if aliases[x.Value] {
			return "stored", x.Pos()
		}
	case *ssa.Range:
		if aliases[x.X] {
			return "iterated", x.Pos()
		}
	case *ssa.Send:
		if aliases[x.X] {
			return "sent on a channel", x.Pos()
		}
	case *ssa.Return:
		for _, res := range x.Results {
			if aliases[res] {
				return "returned", x.Pos()
			}
		}
	case *ssa.Call:
		if arg, ok := c.poolPutArg(&x.Call, wrappers); ok {
			if poolRootValue(x.Parent(), arg) == root {
				return "double-put", x.Pos()
			}
		}
		if isSafePostPutBuiltin(&x.Call) {
			return "", token.NoPos
		}
		if callUsesAlias(&x.Call, aliases) {
			return "used", x.Pos()
		}
	case *ssa.Defer:
		if arg, ok := c.poolPutArg(&x.Call, wrappers); ok {
			if poolRootValue(x.Parent(), arg) == root {
				// Handled by Case 3 (direct Put + defer Put).
				return "", token.NoPos
			}
		}
		if isSafePostPutBuiltin(&x.Call) {
			return "", token.NoPos
		}
		if callUsesAlias(&x.Call, aliases) {
			return "used", x.Pos()
		}
	case *ssa.Go:
		if callUsesAlias(&x.Call, aliases) {
			return "used in a goroutine", x.Pos()
		}
	}
	return "", token.NoPos
}

// isPercentPVariadicStore reports whether a store into local variadic array arr
// at index idx is used exclusively as a %p or %T argument in a printf-style
// call (any Call, Defer, or Go whose arguments end with a constant format
// string followed by the variadic []any slice).
func isPercentPVariadicStore(arr *ssa.Alloc, idxVal ssa.Value) bool {
	ic, ok := idxVal.(*ssa.Const)
	if !ok || ic.Value == nil {
		return false
	}
	slot, ok := constant.Int64Val(ic.Value)
	if !ok || slot < 0 {
		return false
	}
	refs := arr.Referrers()
	if refs == nil {
		return false
	}
	var sl *ssa.Slice
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.IndexAddr, *ssa.DebugRef:
		case *ssa.Slice:
			if sl != nil {
				return false
			}
			sl = x
		default:
			return false
		}
	}
	if sl == nil || sl.Referrers() == nil {
		return false
	}
	var call ssa.CallInstruction
	for _, r := range *sl.Referrers() {
		switch x := r.(type) {
		case ssa.CallInstruction:
			if call != nil {
				return false
			}
			call = x
		case *ssa.DebugRef:
		default:
			return false
		}
	}
	if call == nil {
		return false
	}
	args := call.Common().Args
	if len(args) < 2 || args[len(args)-1] != sl {
		return false
	}
	fc, ok := args[len(args)-2].(*ssa.Const)
	if !ok || fc.Value == nil || fc.Value.Kind() != constant.String {
		return false
	}
	return formatArgIsOnlySafeVerb(constant.StringVal(fc.Value), int(slot))
}

// formatArgIsOnlySafeVerb reports whether the 0-based variadic argument slot in
// printf format string format is formatted exclusively with %p or %T (neither
// of which dereferences the pointer). Supports flags, width/precision (*), and
// explicit argument indexes ([n]).
func formatArgIsOnlySafeVerb(format string, slot int) bool {
	parseBracketIndex := func(s string, pos int) (idx int, next int, ok bool) {
		if pos >= len(s) || s[pos] != '[' {
			return -1, pos, false
		}
		j := pos + 1
		if j >= len(s) || s[j] < '0' || s[j] > '9' {
			return -1, pos, false
		}
		val := 0
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			val = val*10 + int(s[j]-'0')
			j++
		}
		if j >= len(s) || s[j] != ']' || val < 1 {
			return -1, pos, false
		}
		return val - 1, j + 1, true
	}

	seen := false
	nextArg := 0
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		i++
		if i >= len(format) {
			return false
		}
		if format[i] == '%' {
			continue
		}
		// Flags.
		for i < len(format) && strings.ContainsRune("+-# 0", rune(format[i])) {
			i++
		}
		// Optional explicit index before width/verb.
		verbArg := -1
		if idx, next, ok := parseBracketIndex(format, i); ok {
			verbArg = idx
			i = next
		}
		// Width: digits or '*' (possibly with preceding [n]).
		if i < len(format) && format[i] == '*' {
			wArg := nextArg
			if verbArg >= 0 {
				wArg = verbArg
				verbArg = -1
			}
			if wArg == slot {
				return false
			}
			nextArg = wArg + 1
			i++
		} else {
			for i < len(format) && format[i] >= '0' && format[i] <= '9' {
				i++
			}
		}
		// Optional precision.
		if i < len(format) && format[i] == '.' {
			i++
			pIdx := -1
			if idx, next, ok := parseBracketIndex(format, i); ok {
				pIdx = idx
				i = next
			}
			if i < len(format) && format[i] == '*' {
				pArg := nextArg
				if pIdx >= 0 {
					pArg = pIdx
				}
				if pArg == slot {
					return false
				}
				nextArg = pArg + 1
				i++
			} else {
				for i < len(format) && format[i] >= '0' && format[i] <= '9' {
					i++
				}
			}
		}
		// Optional explicit index immediately before verb.
		if idx, next, ok := parseBracketIndex(format, i); ok {
			verbArg = idx
			i = next
		}
		if i >= len(format) {
			return false
		}
		verb := format[i]
		if verbArg < 0 {
			verbArg = nextArg
		}
		if verbArg == slot {
			if verb != 'p' && verb != 'T' {
				return false
			}
			seen = true
		}
		nextArg = verbArg + 1
	}
	return seen
}

// isSafePostPutBuiltin reports whether common is a builtin that only inspects
// a slice header (len/cap) without touching its backing array.
func isSafePostPutBuiltin(common *ssa.CallCommon) bool {
	b, ok := common.Value.(*ssa.Builtin)
	if !ok || len(common.Args) != 1 {
		return false
	}
	if b.Name() != "len" && b.Name() != "cap" {
		return false
	}
	// For slices, len/cap only reads the local slice header.
	// For maps, len(m) reads the map header concurrently with mutations.
	_, isSlice := common.Args[0].Type().Underlying().(*types.Slice)
	return isSlice
}

func callUsesAlias(common *ssa.CallCommon, aliases map[ssa.Value]bool) bool {
	if common.IsInvoke() && aliases[common.Value] {
		return true
	}
	for _, arg := range common.Args {
		if aliases[arg] {
			return true
		}
	}
	return false
}

// poolObjName returns a human-readable source name for the pooled value v,
// falling back to "pooled object" when v has no source variable name.
func poolObjName(v ssa.Value) string {
	if p, ok := v.(*ssa.Parameter); ok && p.Name() != "" {
		return p.Name()
	}
	if g, ok := v.(*ssa.Global); ok && g.Name() != "" {
		return g.Name()
	}
	if refs := v.Referrers(); refs != nil {
		for _, r := range *refs {
			if dr, ok := r.(*ssa.DebugRef); ok {
				if obj, ok := dr.Object().(*types.Var); ok && obj.Name() != "" {
					return obj.Name()
				}
			}
		}
	}
	if a, ok := v.(*ssa.Alloc); ok && a.Comment != "" {
		return a.Comment
	}
	return "pooled object"
}
