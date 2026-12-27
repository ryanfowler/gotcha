package lockset

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// funcAnalysis runs phase 1 for one function.
type funcAnalysis struct {
	pkg  *pkgAnalysis
	fn   *ssa.Function
	info *FuncInfo

	// unlockers holds the calls that acquire a lock and return a
	// function, as in "defer s.lockIt()()". Calling the returned
	// function most likely releases the lock.
	unlockers map[ssa.Value]bool

	// recording is true during the final pass over the converged states.
	// Only that pass creates touches and call sites.
	recording   bool
	mutatesRecv bool
	mutatesIf   uint64 // see facts.LockSummary
	touches     map[touchKey]*Touch
	loads       map[*ssa.UnOp]Held
	deferSites  map[ssa.Instruction]*CallSite
	// wrapper maps the index of a function-typed parameter to the locks
	// held at every direct call of that parameter. A nil set marks a
	// parameter that cannot be a wrapper callback.
	wrapper map[int]LockSet
	// exit is the join of the states at every return statement.
	exit *State
}

// touchKey identifies one source-level field selection. The SSA builder
// can emit several FieldAddr instructions for one selection: s.n++ gives
// one for the load and one for the store.
type touchKey struct {
	x     ssa.Value
	field int
	pos   token.Pos
}

func newFuncAnalysis(pkg *pkgAnalysis, fn *ssa.Function) *funcAnalysis {
	if pkg.mode == modeSummaryOnly && !pkg.hasLocks {
		results := fn.Signature.Results()
		if results.Len() == 0 {
			return &funcAnalysis{pkg: pkg, fn: fn, info: &FuncInfo{FuncAccesses: FuncAccesses{Fn: fn}, pkg: pkg}}
		}
		if _, isPtr := results.At(0).Type().Underlying().(*types.Pointer); !isPtr {
			return &funcAnalysis{pkg: pkg, fn: fn, info: &FuncInfo{FuncAccesses: FuncAccesses{Fn: fn}, pkg: pkg}}
		}
	}
	fa := &funcAnalysis{
		pkg:  pkg,
		fn:   fn,
		info: &FuncInfo{FuncAccesses: FuncAccesses{Fn: fn}, pkg: pkg},
	}
	if pkg.privateParam == nil {
		// Phase 2 decides which parameters are private; until then the
		// entries map is nil and no parameter is.
		pkg.privateParam = func(p *ssa.Parameter) bool {
			entry := pkg.entries[p.Parent()]
			return entry != nil && entry.PrivateParams[slices.Index(p.Parent().Params, p)]
		}
		freshCall := func(call *ssa.Call, orMaybe bool) bool {
			callee := pkg.soleCallee(call)
			if callee == nil {
				return false
			}
			if isPoolGet(callee) {
				// The caller owns an object from a sync.Pool until it
				// puts the object back.
				return true
			}
			sum := pkg.summary(callee)
			return sum != nil && (sum.ReturnsFresh || (orMaybe && sum.MaybeFresh))
		}
		pkg.isFreshCall = func(call *ssa.Call) bool { return freshCall(call, false) }
		pkg.isMaybeFreshCall = func(call *ssa.Call) bool { return freshCall(call, true) }
	}
	fa.info.fresh = &engine.Freshness{
		IsFreshCall:    pkg.isFreshCall,
		IsPrivateParam: pkg.privateParam,
	}
	if pkg.mode != modeSummaryOnly {
		fa.info.maybeFresh = &engine.Freshness{
			IsFreshCall:    pkg.isMaybeFreshCall,
			IsPrivateParam: pkg.privateParam,
		}
	}
	return fa
}

func (fa *funcAnalysis) run() *FuncInfo {
	if !fa.pkg.hasLocks {
		if fa.pkg.mode == modeSummaryOnly {
			return fa.runLockFreeSummaryOnly()
		}
		return fa.runLockFree()
	}
	in, converged := fa.fixpoint()
	fa.info.Opaque = !converged

	fa.recording = true
	outs := make([]*State, len(fa.fn.Blocks))
	for _, b := range fa.fn.Blocks {
		if in[b.Index] == nil {
			continue // unreachable
		}
		out := fa.transfer(b, in[b.Index])
		outs[b.Index] = out
		if ret, isReturn := b.Instrs[len(b.Instrs)-1].(*ssa.Return); isReturn {
			if fa.pkg.mode == modeFull && out.hasLocalHeld() {
				fa.info.Returns = append(fa.info.Returns, &LockReturn{
					Ret:  ret,
					Pos:  ret.Pos(),
					held: out.Snapshot(),
				})
			}
			if fa.exit == nil {
				fa.exit = out
			} else if fa.exit != out {
				fa.exit = Join(fa.exit, out)
			}
		}
	}
	if fa.pkg.mode == modeFull {
		fa.findRepeats(outs)
	}
	fa.info.Summary = fa.buildSummary()
	return fa.info
}

// findRepeats finds the ends of loop iterations that hold a lock. outs has the state at the end of each block.
func (fa *funcAnalysis) findRepeats(outs []*State) {
	add := func(from, back, header *ssa.BasicBlock, state *State) {
		if state.hasLocalHeld() {
			fa.info.Repeats = append(fa.info.Repeats, &LoopRepeat{From: from, Back: back, Header: header, held: state.Snapshot()})
		}
	}
	for _, back := range fa.fn.Blocks {
		out := outs[back.Index]
		if out == nil {
			continue
		}
		for _, header := range back.Succs {
			if !header.Dominates(back) {
				continue
			}
			if out.hasLocalHeld() || back == header || !isPostStatement(back) {
				add(back, back, header, out)
				continue
			}
			// The iterations that end here do not all hold the same locks, so examine each one.
			for _, from := range back.Preds {
				if state := outs[from.Index]; state != nil {
					if i := slices.Index(from.Succs, back); !engine.NeverTaken(from, i) {
						add(from, back, header, fa.edge(from, i, state))
					}
				}
			}
		}
	}
}

// isPostStatement reports whether b only calculates values, as the statement i++ of a for clause does. For a loop over an
// integer, the block also examines the condition of the loop.
func isPostStatement(b *ssa.BasicBlock) bool {
	return !slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
		switch instr.(type) {
		case ssa.CallInstruction, *ssa.Send, *ssa.Select, *ssa.RunDefers:
			return true
		}
		return false
	})
}

// runLockFreeSummaryOnly computes only ReturnsFresh/MaybeFresh and
// MutatesRecv for a function in a lock-free dependency package when races is
// disabled, avoiding touch and call-site work.
func (fa *funcAnalysis) runLockFreeSummaryOnly() *FuncInfo {
	fresh, maybe := fa.returnsFresh()
	fa.info.Summary = &facts.LockSummary{
		ReturnsFresh:       fresh,
		MaybeFresh:         maybe,
		LockMethod:         isLockMethod(fa.fn),
		MutatesRecv:        fa.detectMutatesRecv(),
		MutatesIf:          fa.mutatesIf,
		MutatesChanOrWhole: fa.detectMutatesChanOrWhole(),
	}
	return fa.info
}

var emptyLockState = &State{}

func markReachable(blocks []*ssa.BasicBlock, reachable []bool) {
	var stackBuf [16]*ssa.BasicBlock
	stack := append(stackBuf[:0], blocks[0])
	reachable[0] = true
	for len(stack) > 0 {
		b := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for i, succ := range b.Succs {
			if !reachable[succ.Index] && !engine.NeverTaken(b, i) {
				reachable[succ.Index] = true
				stack = append(stack, succ)
			}
		}
	}
}

func hasReachableRunDefers(blocks []*ssa.BasicBlock, reachable []bool) bool {
	for _, b := range blocks {
		if !reachable[b.Index] {
			continue
		}
		for _, instr := range b.Instrs {
			if _, ok := instr.(*ssa.RunDefers); ok {
				return true
			}
		}
	}
	return false
}

// runLockFree runs phase 1 for a function in a package with no lock operations
// and no lock-effecting foreign calls. It skips CFG lock dataflow and State
// cloning while still recording all field touches, call sites (including
// generics, method values, and interface calls), and ReturnsFresh/MaybeFresh
// summaries identically to the full path.
//
// In modeAccesses, call site collection is deferred to collectLockFreeCallSites
// so packages with no recorded touches skip both VTA call-graph construction
// and phase-2 entry resolution.
func (fa *funcAnalysis) runLockFree() *FuncInfo {
	blocks := fa.fn.Blocks
	var reachBuf [32]bool
	var reachable []bool
	if len(blocks) <= len(reachBuf) {
		reachable = reachBuf[:len(blocks)]
	} else {
		reachable = make([]bool, len(blocks))
	}
	markReachable(blocks, reachable)
	recordCalls := fa.pkg.mode != modeAccesses
	checkMut := canMutateRecv(fa.fn)
	hasRunDefers := false
	if recordCalls || checkMut {
		hasRunDefers = hasReachableRunDefers(blocks, reachable)
	}
	fa.recording = true
	for _, b := range blocks {
		if !reachable[b.Index] {
			continue
		}
		for _, instr := range b.Instrs {
			fa.observe(emptyLockState, instr)
			if d, ok := instr.(*ssa.Defer); ok && checkMut && hasRunDefers && fa.seeksMutation() && fa.callMutatesRecv(&d.Call) {
				fa.noteMutation(d)
			}
			if recordCalls {
				if ci, ok := instr.(ssa.CallInstruction); ok {
					if _, isDefer := ci.(*ssa.Defer); isDefer && !hasRunDefers {
						continue
					}
					fa.addCallSite(ci, Held{})
				}
			}
		}
	}
	fresh, maybe := fa.returnsFresh()
	mutatesRecv := fa.mutatesRecv
	if mutatesRecv && fnUsesChanSync(fa.fn) {
		mutatesRecv = false
	}
	fa.info.Summary = &facts.LockSummary{
		ReturnsFresh:       fresh,
		MaybeFresh:         maybe,
		LockMethod:         isLockMethod(fa.fn),
		MutatesRecv:        mutatesRecv,
		MutatesIf:          fa.mutatesIf,
		MutatesChanOrWhole: fa.detectMutatesChanOrWhole(),
	}
	return fa.info
}

// collectLockFreeCallSites populates FuncInfo.Calls for a lock-free package in
// modeAccesses when at least one function recorded a field touch and phase 2
// must resolve entry contexts for Private/Init propagation.
func (a *pkgAnalysis) collectLockFreeCallSites(infos []*FuncInfo) {
	var reachBuf [32]bool
	for _, fi := range infos {
		blocks := fi.Fn.Blocks
		if len(blocks) == 0 {
			continue
		}
		var reachable []bool
		if len(blocks) <= len(reachBuf) {
			reachable = reachBuf[:len(blocks)]
			clear(reachable)
		} else {
			reachable = make([]bool, len(blocks))
		}
		markReachable(blocks, reachable)
		hasRunDefers := hasReachableRunDefers(blocks, reachable)
		fa := funcAnalysis{pkg: a, fn: fi.Fn, info: fi}
		for _, b := range blocks {
			if !reachable[b.Index] {
				continue
			}
			for _, instr := range b.Instrs {
				if ci, ok := instr.(ssa.CallInstruction); ok {
					if _, isDefer := ci.(*ssa.Defer); isDefer && !hasRunDefers {
						continue
					}
					fa.addCallSite(ci, Held{})
				}
			}
		}
	}
}

// maxBlockVisits bounds the visits of one block, on average, in fixpoint.
const maxBlockVisits = 8

// fixpoint computes the state at the start of every reachable block. It
// returns false if the worklist does not converge within the budget of
// maxBlockVisits visits per block.
//
// The worklist always gives the first block in reverse postorder. A block
// thus waits for the changes of all its predecessors, except for those of a
// back edge. Without loops, one visit per block is enough.
func (fa *funcAnalysis) fixpoint() (in []*State, converged bool) {
	blocks := fa.fn.Blocks
	in = make([]*State, len(blocks))
	in[0] = newState()
	if len(blocks[0].Succs) == 0 {
		return in, true
	}
	order, position := reversePostorder(blocks)
	queued := make([]bool, len(order)) // by position
	queued[0] = true
	waiting := 1 // the number of queued blocks

	// No block before position next is queued.
	for next, budget := 0, len(blocks)*maxBlockVisits; waiting > 0; budget-- {
		if budget == 0 {
			return in, false
		}
		for !queued[next] {
			next++
		}
		queued[next] = false
		waiting--

		b := order[next]
		out := fa.transfer(b, in[b.Index])
		for i, succ := range b.Succs {
			if engine.NeverTaken(b, i) {
				continue
			}
			state := fa.edge(b, i, out)
			if cur := in[succ.Index]; cur != nil {
				if state == cur {
					continue
				}
				state = Join(cur, state)
				if state.Equal(cur) {
					continue
				}
			}
			in[succ.Index] = state
			if at := position[succ.Index]; !queued[at] {
				queued[at] = true
				waiting++
				next = min(next, at)
			}
		}
	}
	return in, true
}

// reversePostorder returns the blocks that the first block leads to in reverse
// postorder, and the position in that order for the index of each such block.
func reversePostorder(blocks []*ssa.BasicBlock) (order []*ssa.BasicBlock, position []int) {
	order = make([]*ssa.BasicBlock, 0, len(blocks))
	position = make([]int, len(blocks))
	seen := make([]bool, len(blocks))
	var visit func(b *ssa.BasicBlock)
	visit = func(b *ssa.BasicBlock) {
		seen[b.Index] = true
		for _, succ := range b.Succs {
			if !seen[succ.Index] {
				visit(succ)
			}
		}
		order = append(order, b)
	}
	visit(blocks[0])
	slices.Reverse(order)
	for i, b := range order {
		position[b.Index] = i
	}
	return order, position
}

// transfer returns the state at the end of block b. It does not modify
// the input state, cloning lazily on the first state-mutating instruction.
func (fa *funcAnalysis) transfer(b *ssa.BasicBlock, in *State) *State {
	st := in
	cloned := false
	for _, instr := range b.Instrs {
		if fa.recording {
			if fa.pkg.mode != modeSummaryOnly {
				fa.observe(st, instr)
			} else {
				if fa.pkg.hasLocks {
					fa.recordAliasPoint(st, instr)
				}
				if fa.seeksMutation() && !st.mayHoldLocal() && fa.instrMutatesRecv(instr) {
					fa.noteMutation(instr)
				}
			}
		}
		fa.step(&st, &cloned, instr)
	}
	return st
}

// edge returns the state on the edge from b to its successor number i.
// A TryLock that is tested by a branch takes effect here: the lock is
// held on the true edge.
func (fa *funcAnalysis) edge(b *ssa.BasicBlock, i int, out *State) *State {
	branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
	if !ok || i != 0 {
		return out
	}
	call, ok := branch.Cond.(*ssa.Call)
	if !ok {
		return out
	}
	op, ok := classifyLockOp(&call.Call)
	if !ok {
		op, ok = fa.projectLockOp(&call.Call)
	}
	if !ok || !op.try {
		return out
	}
	st := out.Clone()
	st.Apply(fa.lockEffect(op), false)
	return st
}

// step applies one instruction to the state, cloning *stp before the first
// mutation in the block.
func (fa *funcAnalysis) step(stp **State, cloned *bool, instr ssa.Instruction) {
	own := func() *State {
		if !*cloned {
			*stp = (*stp).Clone()
			*cloned = true
		}
		return *stp
	}
	switch x := instr.(type) {
	case *ssa.Call:
		if op, ok := classifyLockOp(&x.Call); ok {
			// A TryLock that only feeds branches has no effect here;
			// see edge. Any other TryLock may or may not have locked.
			if !op.try {
				if fa.recording && fa.pkg.mode == modeFull {
					if key, ok := engine.ResolveLockKey(op.recv, fa.fn); !ok {
						// The lock has no name.
					} else if op.acquire {
						if !x.Call.IsInvoke() {
							fa.info.Acquires = append(fa.info.Acquires, &LockAcquire{
								Fn:    fa.fn,
								Instr: x,
								Recv:  op.recv,
								Pos:   x.Pos(),
								Key:   key,
								Mode:  op.mode,
								held:  (*stp).Snapshot(),
							})
						}
					} else {
						releases := &fa.info.Releases
						if x.Call.IsInvoke() {
							releases = &fa.info.OtherReleases
						}
						*releases = append(*releases, fa.release(x, op, key, *stp))
					}
				}
				own().Apply(fa.lockEffect(op), false)
			} else if !onlyBranchedOn(x) {
				own().Apply(fa.lockEffect(op), true)
			}
			return
		}
		if fa.recording {
			if fa.pkg.mode != modeSummaryOnly {
				fa.addCallSite(x, (*stp).Snapshot())
			}
			fa.noteWrapperCall(x, *stp)
			if fa.pkg.mode == modeFull {
				if op, ok := fa.projectLockOp(&x.Call); ok && !op.acquire {
					if key, ok := engine.ResolveLockKey(op.recv, fa.fn); ok {
						fa.info.OtherReleases = append(fa.info.OtherReleases, fa.release(x, op, key, *stp))
					}
				}
			}
		}
		e := fa.calleeEffect(x)
		if e.acquires() && returnsFunc(x) {
			if fa.unlockers == nil {
				fa.unlockers = make(map[ssa.Value]bool)
			}
			fa.unlockers[x] = true
		}
		if len(e.Locks) > 0 || e.UnknownAcquired || e.UnknownReleased {
			own().Apply(e, false)
		}

	case *ssa.Go:
		if _, ok := classifyLockOp(&x.Call); ok || !fa.recording {
			return
		}
		if fa.pkg.mode != modeSummaryOnly {
			fa.addCallSite(x, (*stp).Snapshot())
		} else if callee := x.Call.StaticCallee(); callee != nil {
			// The summaries of recursive functions depend on the order of the
			// analysis. The other modes use this summary in observeCall.
			fa.pkg.summary(callee)
		}

	case *ssa.Defer:
		if op, ok := classifyLockOp(&x.Call); ok {
			if !op.try {
				own().PushDefer(x, fa.lockEffect(op))
			}
			return
		}
		own().PushDefer(x, fa.calleeEffect(x))

	case *ssa.RunDefers:
		if len((*stp).DeferStack) > 0 {
			own().RunDefers(func(site *ssa.Defer, at *State, maybe bool) {
				op, isLockOp := classifyLockOp(&site.Call)
				if fa.recording && !isLockOp && fa.seeksMutation() && !at.mayHoldLocal() && fa.callMutatesRecv(&site.Call) {
					fa.noteMutation(site)
				}
				if fa.recording && fa.pkg.mode != modeSummaryOnly && !isLockOp {
					fa.addCallSite(site, at.Snapshot())
					return
				}
				if fa.recording && fa.pkg.mode == modeFull && isLockOp && !op.try && !op.acquire && !site.Call.IsInvoke() {
					if key, ok := engine.ResolveLockKey(op.recv, fa.fn); ok {
						fa.info.Releases = append(fa.info.Releases, &LockRelease{
							Fn:         fa.fn,
							Instr:      site,
							At:         x,
							Recv:       op.recv,
							Pos:        site.Pos(),
							Key:        key,
							Mode:       op.mode,
							IsDefer:    true,
							MaybeDefer: maybe,
							held:       at.Snapshot(),
						})
					}
				}
			})
		}
	}
}

// release describes the call that releases the lock key in state st.
func (fa *funcAnalysis) release(call *ssa.Call, op lockOp, key engine.LockKey, st *State) *LockRelease {
	return &LockRelease{Fn: fa.fn, Instr: call, At: call, Recv: op.recv, Pos: call.Pos(), Key: key, Mode: op.mode, held: st.Snapshot()}
}

// onlyBranchedOn reports whether every use of the call result is the
// condition of a branch.
func onlyBranchedOn(call *ssa.Call) bool {
	refs := call.Referrers()
	if refs == nil || len(*refs) == 0 {
		return false
	}
	for _, ref := range *refs {
		if _, ok := ref.(*ssa.If); !ok {
			return false
		}
	}
	return true
}

// returnsFunc reports whether the call returns a function value.
func returnsFunc(call *ssa.Call) bool {
	_, ok := call.Type().Underlying().(*types.Signature)
	return ok
}

// lockOp is a call to a locking method: one of sync.Mutex or
// sync.RWMutex, or one of any interface with the shape of sync.Locker.
type lockOp struct {
	recv    ssa.Value // address of the lock, or the interface that holds it
	acquire bool
	mode    facts.LockMode
	try     bool
}

// IsLockOp reports whether a call locks or unlocks a mutex or a similar
// type.
func IsLockOp(call *ssa.CallCommon) bool {
	_, ok := classifyLockOp(call)
	return ok
}

func classifyLockOp(call *ssa.CallCommon) (lockOp, bool) {
	var recv ssa.Value
	var op engine.LockOp
	ok := false
	if call.IsInvoke() {
		// A method of an interface with the right name and shape, such
		// as sync.Locker or a local "locker" interface.
		recv = call.Value
		op, ok = engine.LockOpOf(call.Method)
	} else if callee := call.StaticCallee(); callee != nil && len(call.Args) > 0 {
		if method, isFunc := callee.Object().(*types.Func); isFunc {
			recv = call.Args[0]
			op, ok = engine.MutexOpOf(method)
		}
	}
	if !ok {
		return lockOp{}, false
	}
	return newLockOp(recv, op), true
}

func newLockOp(recv ssa.Value, op engine.LockOp) lockOp {
	mode := facts.LockExclusive
	if op.Shared {
		mode = facts.LockShared
	}
	return lockOp{recv: recv, acquire: op.Acquire, mode: mode, try: op.Try}
}

// projectLockOp returns the operation of a static call of a method of a lock type that is not in package sync, such as a mutex that is
// a channel. See facts.LockSummary.LockMethod.
//
// The analysis does not know the behavior of such a lock: a semaphore can let two goroutines in, and one goroutine can possibly take the
// lock two times. Thus the lock is only a protection. It changes the lock state, and the function records no LockAcquire or Releases for
// it, which are the base of the rules about deadlocks and wrong unlocks.
func (fa *funcAnalysis) projectLockOp(call *ssa.CallCommon) (lockOp, bool) {
	op, callee, ok := lockMethodCall(call)
	if !ok {
		return lockOp{}, false
	}
	if sum := fa.pkg.summary(callee); sum == nil || !sum.LockMethod {
		return lockOp{}, false
	}
	return newLockOp(call.Args[0], op), true
}

// lockMethodCall returns the method that a static call starts, and its operation, if the method belongs to a lock type; see
// engine.IsLockMethod.
func lockMethodCall(call *ssa.CallCommon) (op engine.LockOp, callee *ssa.Function, ok bool) {
	callee = call.StaticCallee()
	if callee == nil || len(call.Args) == 0 {
		return engine.LockOp{}, nil, false
	}
	method, isFunc := callee.Object().(*types.Func)
	if !isFunc {
		return engine.LockOp{}, nil, false
	}
	op, ok = engine.LockOpOf(method)
	return op, callee, ok && engine.IsLockMethod(method)
}

// lockEffect returns the effect of a lock operation. A lock that has no
// canonical key becomes an unnamed lock.
func (fa *funcAnalysis) lockEffect(op lockOp) Effect {
	key, ok := engine.ResolveLockKey(op.recv, fa.fn)
	switch {
	case !ok && op.acquire:
		fa.pkg.noteDynamicLock(op.recv)
		return Effect{UnknownAcquired: true}
	case !ok:
		return Effect{UnknownReleased: true}
	case op.acquire:
		return acquireEffect(key, op.mode)
	}
	return releaseEffect(key)
}

// calleeEffect returns the net lock effect of a call, in the frame of the
// caller. An unknown callee has no effect, with one exception: a call of
// a function value that a lock-acquiring call returned releases an
// unnamed lock. For several possible callees the result is the join of
// their effects.
func (fa *funcAnalysis) calleeEffect(instr ssa.CallInstruction) Effect {
	if instr.Common().StaticCallee() != nil {
		if op, ok := fa.projectLockOp(instr.Common()); ok {
			e := fa.lockEffect(op)
			if op.try {
				if call, ok := instr.(*ssa.Call); ok && onlyBranchedOn(call) {
					return Effect{} // see edge
				}
				e = joinEffects(e, Effect{})
			}
			return e
		}
		callee := fa.pkg.prog.SoleCallee(instr)
		if callee == nil {
			return Effect{}
		}
		return effectInCaller(fa.pkg.summary(callee), instr.Common(), callee, fa.fn)
	}
	callees := fa.pkg.prog.Callees(instr)
	if len(callees) == 0 {
		if fa.unlockers[instr.Common().Value] {
			return Effect{UnknownReleased: true}
		}
		return Effect{}
	}
	var total Effect
	for i, callee := range callees {
		e := effectInCaller(fa.pkg.summary(callee), instr.Common(), callee, fa.fn)
		if i == 0 {
			total = e
		} else {
			total = joinEffects(total, e)
		}
	}
	return total
}

// joinEffects combines the effects of two alternative callees.
func joinEffects(a, b Effect) Effect {
	out := Effect{
		UnknownAcquired: a.UnknownAcquired || b.UnknownAcquired,
		UnknownPossible: !a.UnknownAcquired || a.UnknownPossible || !b.UnknownAcquired || b.UnknownPossible,
		UnknownReleased: a.UnknownReleased || b.UnknownReleased,
	}
	identity := status{bits: facts.EffectIdentity}
	lookup := func(e Effect, k engine.LockKey) status {
		for _, le := range e.Locks {
			if le.Lock == k {
				return status{bits: le.Bits, mode: le.Mode}
			}
		}
		return identity
	}
	add := func(k engine.LockKey) {
		for _, le := range out.Locks {
			if le.Lock == k {
				return
			}
		}
		if st := lookup(a, k).join(lookup(b, k)); st != identity {
			out.Locks = append(out.Locks, facts.LockEffect{Lock: k, Mode: st.mode, Bits: st.bits})
		}
	}
	for _, le := range a.Locks {
		add(le.Lock)
	}
	for _, le := range b.Locks {
		add(le.Lock)
	}
	return out
}

func (fa *funcAnalysis) addCallSite(instr ssa.CallInstruction, held Held) {
	if _, isBuiltin := instr.Common().Value.(*ssa.Builtin); isBuiltin {
		return
	}
	_, isDefer := instr.(*ssa.Defer)
	if isDefer {
		if site, ok := fa.deferSites[instr]; ok {
			// A defer statement can run at several return points.
			site.Held = site.Held.join(held)
			return
		}
	}
	site := &CallSite{
		Caller: fa.fn,
		Instr:  instr,
		Held:   held,
	}
	site.Callees = fa.pkg.prog.CalleesInto(instr, &site.staticCallee)
	_, site.Async = instr.(*ssa.Go)
	if isDefer {
		if fa.deferSites == nil {
			fa.deferSites = make(map[ssa.Instruction]*CallSite)
		}
		fa.deferSites[instr] = site
	}
	fa.info.Calls = append(fa.info.Calls, site)
}

// noteWrapperCall records the locks held when the function calls one of
// its own function-typed parameters. The parameter is a wrapper callback
// only if the function does nothing else with it, and only if the locks
// that were held on entry are still held at the call.
func (fa *funcAnalysis) noteWrapperCall(call *ssa.Call, st *State) {
	param, ok := call.Call.Value.(*ssa.Parameter)
	if !ok || fa.fn.Parent() != nil {
		return
	}
	for i, p := range fa.fn.Params {
		if p != param {
			continue
		}
		if fa.wrapper == nil {
			fa.wrapper = make(map[int]LockSet)
		}
		prev, seen := fa.wrapper[i]
		switch {
		case !onlyCalled(param) || !st.Snapshot().keepsEntryLocks():
			fa.wrapper[i] = nil
		case !seen:
			fa.wrapper[i] = st.MustHeld()
		case prev != nil:
			fa.wrapper[i] = prev.Meet(st.MustHeld())
		}
	}
}

// onlyCalled reports whether every use of the function-typed parameter is
// a direct, synchronous call of it.
func onlyCalled(param *ssa.Parameter) bool {
	refs := param.Referrers()
	if refs == nil {
		return false
	}
	for _, ref := range *refs {
		call, ok := ref.(*ssa.Call)
		if !ok || call.Call.Value != param {
			return false
		}
	}
	return true
}
