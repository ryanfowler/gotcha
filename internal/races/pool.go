package races

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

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
	return engine.TypeIs(addr.Type(), "*sync.Pool")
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
		if engine.Excluded(p.instr.Block()) {
			continue
		}
		aliases := collectPoolAliases(fn, p.val)
		reportedForPut := false
		for _, b := range fn.Blocks {
			if reportedForPut {
				break
			}
			if b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0) || engine.Excluded(b) {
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
				if c.prog.AfterNoReturn(instr) {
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
		if engine.Excluded(d.instr.Block()) {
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
			if b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0) || engine.Excluded(b) {
				continue
			}
			for _, instr := range b.Instrs {
				ret, ok := instr.(*ssa.Return)
				if !ok || c.prog.AfterNoReturn(ret) {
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
						if !ok || st.Addr != alloc || engine.Excluded(st.Block()) {
							continue
						}
						if !engine.Dominates(d.instr, st) || c.prog.AfterNoReturn(st) {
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
		if b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0) || engine.Excluded(b) {
			continue
		}
		for _, instr := range b.Instrs {
			if rd, ok := instr.(*ssa.RunDefers); ok && !c.prog.AfterNoReturn(rd) {
				runDefers = append(runDefers, rd)
			}
		}
	}
	reportedDefer := make(map[ssa.Instruction]bool)
	for i, d2 := range deferPuts {
		if engine.Excluded(d2.instr.Block()) {
			continue
		}
		for j, d1 := range deferPuts {
			if j == i || d1.val != d2.val || engine.Excluded(d1.instr.Block()) {
				continue
			}
			if !engine.Dominates(d1.instr, d2.instr) || c.prog.AfterNoReturn(d2.instr) {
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
		if engine.Excluded(p.instr.Block()) {
			continue
		}
		for _, d := range deferPuts {
			if reportedDefer[d.instr] || p.val != d.val || engine.Excluded(d.instr.Block()) {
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
			if !hit && engine.Dominates(d.instr, p.instr) && !c.prog.AfterNoReturn(p.instr) {
				exitPos, hit = canReachDeferRun(p.instr)
			}
			if !hit && engine.Dominates(p.instr, d.instr) && !c.prog.AfterNoReturn(d.instr) {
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
