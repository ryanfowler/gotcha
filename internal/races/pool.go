package races

import (
	"fmt"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

type poolPutSite struct {
	instr ssa.Instruction
	val   ssa.Value // unwrapped root object passed to Put
	pos   token.Pos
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
	wrappers := c.findPoolPutWrappers()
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
					if arg, ok := poolPutArg(&x.Call, wrappers); ok {
						if root := poolRootValue(fn, arg); root != nil {
							directPuts = append(directPuts, poolPutSite{instr: x, val: root, pos: x.Pos()})
						}
					}
				case *ssa.Defer:
					if arg, ok := poolPutArg(&x.Call, wrappers); ok {
						if root := poolRootValue(fn, arg); root != nil {
							deferPuts = append(deferPuts, poolPutSite{instr: x, val: root, pos: x.Pos()})
						}
					}
				}
			}
		}
		if len(directPuts) == 0 && len(deferPuts) == 0 {
			continue
		}
		c.checkPoolDirectUses(fn, directPuts, wrappers)
		if len(deferPuts) == 0 {
			continue
		}
		c.checkPoolDeferReturns(fn, deferPuts)
		c.checkPoolDoublePuts(fn, directPuts, deferPuts)
	}
}

// checkPoolDirectUses reports Case 1: direct Put(x) dominating a use (or second Put)
// of x or a direct alias of x.
func (c *checker) checkPoolDirectUses(fn *ssa.Function, directPuts []poolPutSite, wrappers map[*ssa.Function]int) {
	for _, p := range directPuts {
		if unreachableBlock(p.instr.Block()) {
			continue
		}
		aliases := collectPoolAliases(p.val)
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
				kind, pos := poolUseKind(instr, aliases, p.val, wrappers)
				if kind == "" {
					continue
				}
				if isDetachedPoolUse(instr, p.val, p.instr) {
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
		retAliases := collectPoolAliases(d.val)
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
					if engine.Dominates(d.instr, ret) && isReturnedPoolAlias(res, d.val, retAliases, ret) {
						emitDeferReturn(ret.Pos())
						continue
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
						if isReturnedPoolAlias(st.Val, d.val, retAliases, ret) {
							pos := st.Pos()
							if !pos.IsValid() {
								pos = ret.Pos()
							}
							emitDeferReturn(pos)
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

// findPoolPutWrappers returns package-local helper functions with no return
// values that unconditionally pass their sole non-receiver parameter to
// (*sync.Pool).Put (dominating every return). Maps function -> parameter index.
func (c *checker) findPoolPutWrappers() map[*ssa.Function]int {
	wrappers := make(map[*ssa.Function]int)
	for _, fn := range c.prog.Funcs {
		if len(fn.Blocks) == 0 || fn.Parent() != nil {
			continue
		}
		if fn.Signature.Results().Len() != 0 {
			continue
		}
		hasRecv := fn.Signature.Recv() != nil
		expectedParams := 1
		paramIdx := 0
		if hasRecv {
			expectedParams = 2
			paramIdx = 1
		}
		if len(fn.Params) != expectedParams {
			continue
		}
		param := fn.Params[paramIdx]
		if !isPoolTrackableType(param.Type()) {
			continue
		}
		var putCall *ssa.Call
		for _, b := range fn.Blocks {
			if b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0) {
				continue
			}
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || !isDirectSyncPoolPut(&call.Call) {
					continue
				}
				if unwrapMakeInterface(call.Call.Args[1]) == param {
					putCall = call
					break
				}
			}
			if putCall != nil {
				break
			}
		}
		if putCall == nil {
			continue
		}
		uncond := true
		for _, b := range fn.Blocks {
			if b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0) {
				continue
			}
			for _, instr := range b.Instrs {
				if ret, ok := instr.(*ssa.Return); ok {
					if !engine.Dominates(putCall, ret) {
						uncond = false
						break
					}
				}
			}
			if !uncond {
				break
			}
		}
		if uncond {
			wrappers[fn] = paramIdx
		}
	}
	return wrappers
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

func poolPutArg(common *ssa.CallCommon, wrappers map[*ssa.Function]int) (ssa.Value, bool) {
	if isDirectSyncPoolPut(common) {
		return common.Args[1], true
	}
	if !common.IsInvoke() {
		if callee := common.StaticCallee(); callee != nil {
			if idx, ok := wrappers[callee]; ok && idx < len(common.Args) {
				return common.Args[idx], true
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

// soleStoreInFunc returns the stored value if alloc has exactly one *ssa.Store
// in the entire program and that store is in fn, and alloc is not otherwise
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

// collectPoolAliases collects SSA values in the same function that directly
// alias root's backing memory: root itself, address derivations (FieldAddr,
// IndexAddr), subslices (Slice), (*bytes.Buffer).Bytes()/AvailableBuffer(),
// and direct dereference *root when root is *[]T or *map[K]V.
//
// It intentionally does not follow loads of slice/map struct fields (e.g. t.b)
// because a struct field may hold caller-owned or freshly allocated data, or be
// detached by a helper method before Put.
func collectPoolAliases(root ssa.Value) map[ssa.Value]bool {
	aliases := map[ssa.Value]bool{root: true}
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
				// Only follow direct dereference *root for pooled *[]T / *map[K]V.
				if x.Op == token.MUL && x.X == root {
					switch x.Type().Underlying().(type) {
					case *types.Slice, *types.Map:
						add(x)
					}
				}
			case *ssa.Call:
				if isBytesBufferAliasMethod(&x.Call, cur) {
					add(x)
				}
			}
		}
	}
	return aliases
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
func isReturnedPoolAlias(retVal, root ssa.Value, retAliases map[ssa.Value]bool, ret *ssa.Return) bool {
	if !retAliases[retVal] {
		return false
	}
	// If retVal came from dereferencing *bp (where bp is *[]T or *map[K]V),
	// check whether bp was detached via a store or a helper call between the
	// load and the return (e.g. b := *bp; *bp = nil; or take(bp)).
	if load := findPoolSliceLoad(retVal, root); load != nil {
		if hasInterveningDetach(load, ret) {
			return false
		}
	}
	return true
}

// isDetachedPoolUse reports whether every pooled alias operand of instr comes
// from a *bp dereference that was detached before putInstr ran.
func isDetachedPoolUse(instr ssa.Instruction, root ssa.Value, putInstr ssa.Instruction) bool {
	var rands []*ssa.Value
	rands = instr.Operands(rands)
	foundLoad := false
	for _, vp := range rands {
		if vp == nil || *vp == nil {
			continue
		}
		v := *vp
		if v == root {
			return false
		}
		if load := findPoolSliceLoad(v, root); load != nil {
			foundLoad = true
			if !hasInterveningDetach(load, putInstr) {
				return false
			}
		}
	}
	return foundLoad
}

func findPoolSliceLoad(v, root ssa.Value) *ssa.UnOp {
	seen := make(map[ssa.Value]bool)
	for v != nil && !seen[v] {
		seen[v] = true
		switch x := v.(type) {
		case *ssa.UnOp:
			if x.Op == token.MUL && x.X == root {
				return x
			}
			return nil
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
			return nil
		}
	}
	return nil
}

// hasInterveningDetach reports whether a store to load.X or a call that takes
// load.X (which could clear *load.X) can execute between load and before.
func hasInterveningDetach(load *ssa.UnOp, before ssa.Instruction) bool {
	refs := load.X.Referrers()
	if refs == nil {
		return false
	}
	for _, r := range *refs {
		if r == before || r == load {
			continue
		}
		switch x := r.(type) {
		case *ssa.Store:
			if x.Addr == load.X && engine.MayPrecede(load, x, nil) && engine.MayPrecede(x, before, nil) {
				return true
			}
		case *ssa.Call:
			if !isSafePostPutBuiltin(&x.Call) && engine.MayPrecede(load, x, nil) && engine.MayPrecede(x, before, nil) {
				return true
			}
		}
	}
	return false
}

// poolUseKind reports how instr uses an alias of a pooled object after Put.
// Returns ("", 0) if instr is not a hazardous post-Put use.
func poolUseKind(instr ssa.Instruction, aliases map[ssa.Value]bool, root ssa.Value, wrappers map[*ssa.Function]int) (string, token.Pos) {
	switch x := instr.(type) {
	case *ssa.UnOp:
		if x.Op == token.MUL && aliases[x.X] {
			return "read", x.Pos()
		}
	case *ssa.Store:
		if aliases[x.Addr] {
			return "written", x.Pos()
		}
		if aliases[x.Val] {
			// Storing the pooled object into a field, global, or non-local slice
			// escapes it after Put. Skip IndexAddr on a local Alloc array (e.g.
			// variadic argument arrays for fmt.Printf("%p", t)).
			switch addr := x.Addr.(type) {
			case *ssa.FieldAddr, *ssa.Global:
				return "stored", x.Pos()
			case *ssa.IndexAddr:
				if _, isLocalArr := addr.X.(*ssa.Alloc); !isLocalArr {
					return "stored", x.Pos()
				}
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
		if arg, ok := poolPutArg(&x.Call, wrappers); ok {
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
		if arg, ok := poolPutArg(&x.Call, wrappers); ok {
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
