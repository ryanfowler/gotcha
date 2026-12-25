package races

import (
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// These limits bound the size of a summary. Each caller gets a copy of
// the accesses and goroutines of its callees. Truncated starter summaries are
// selectively refined up to maxRefinements times per package with 4x budgets,
// subject to a pair-checking work budget.
const (
	maxAccesses             = 200
	maxSpawns               = 40
	maxRefinements          = 16
	maxRefinedSpawnAccesses = 8000
	maxRefinedPairs         = 2_000_000
)

func (c *checker) accessLimit() int {
	if c.refined {
		return 4 * maxAccesses
	}
	return maxAccesses
}

func (c *checker) spawnLimit() int {
	if c.refined {
		return 4 * maxSpawns
	}
	return maxSpawns
}

// summary describes what a call of one function does to memory that the
// caller can also reach, including the work of its callees in the
// package. All locations are from the view of the function.
type summary struct {
	fn  *ssa.Function
	ctx context
	*flow
	// accesses are made by the goroutine that runs the function.
	accesses []access
	// spawns are the goroutines that the function and its callees start.
	spawns []spawn
	// hidden holds the writes that the callees make on some paths only.
	// opaque holds the calls of code without a summary. hiddenFull is
	// true if hidden is not complete. See decided.go.
	hidden     []hiddenWrite
	opaque     []ssa.CallInstruction
	hiddenFull bool
	// ends is true if a call of the function ends the process.
	ends bool
	// relays holds the orders of the goroutines. A goroutine can pass an
	// event on to another channel, as in
	//
	//	go func() { wg.Wait(); cancel() }()
	relays map[order]bool
	// onces holds the sync.Once values on which Do has already run on a
	// path to a point in the function.
	onces []onceCall
	// mapInserts records objects stored into maps (m[k] = val), so later
	// accesses to val also alias m[?].
	mapInserts []mapInsert

	// resultUses are the accesses that a callee makes whenever its call
	// returns a given boolean result. They are not accesses of s: only
	// cover reads them.
	resultUses []resultAccess

	// Lazily computed certain-marking flags for accesses and spawns.
	certainAccDone bool
	certainSpwDone bool
	// localTruncated* report locally recoverable truncation (size limits hit
	// in this function or a local callee). factTruncated* report truncation
	// inherited from imported foreign facts (not recoverable locally).
	localTruncatedAccesses bool
	localTruncatedSpawns   bool
	factTruncatedAccesses  bool
	factTruncatedSpawns    bool
	truncAccessPos         []token.Pos
	truncSpawnPos          []token.Pos
	// certain and onResult are the results of cover.
	coverDone bool
	certain   []access
	onResult  []resultAccess
}

type mapInsert struct {
	at  ssa.Instruction
	val engine.Location
	dst engine.Location
}

type onceCall struct {
	at  ssa.Instruction
	loc engine.Location
}

// access is one use of a memory location, or of another object; see use.
type access struct {
	appendLen int64 // elements written by useAppend if the backing array is reused
	// at is the instruction of the summarized function that makes the
	// access: a load or store, or a call of a function that does.
	at ssa.Instruction
	// deferred is the defer statement of the summarized function that makes the
	// access at its end, or nil.
	deferred *ssa.Defer
	// bodyAt is the instruction in spawn.body that makes or calls the
	// access, and calleeEnter is its enter mask inside bodyAt.
	bodyAt ssa.Instruction
	calls  []token.Pos // the calls that lead to the access, outermost first
	loc    engine.Location
	// limit is the rule of a library that the access must obey, or nil. See
	// exclusive.go.
	limit *engine.Limit
	// once is the sync.Once that guards the access, if it comes from
	// (*sync.Once).Do. Nil for the common non-Once case. See synconce.go.
	once *engine.Location
	// An access that runs only if a value equals a constant can be the
	// share of one goroutine among several. splitOn lists the variables
	// that hold such values. split is true if a value has no location.
	splitOn []engine.Location
	// guards holds the memory that decides whether an access of a
	// goroutine runs. blind is true if the analysis cannot name all of
	// that memory. See decided.go.
	guards []engine.Location
	blind  bool
	// nested is true for a conditional access of a callee that a wrapper
	// keeps; see wrapper.go. Its instruction is the call, which tells
	// nothing about the condition.
	nested bool
	held   heldLocks // the locks that can be held

	pos token.Pos
	// enter gives the channel sets that a path from the start of at to
	// the access can avoid. release gives the channels on which the
	// goroutine can signal after the access and before at ends.
	enter       signals
	calleeEnter signals
	release     channel
	use         use
	write       bool
	atomic      bool
	split       bool // see splitOn
	// maybe is true if the access runs only under a condition.
	maybe bool
	// claimed is true if at most one of the goroutines that run the same
	// code makes the access; see checker.claims.
	claimed bool
	// effect is the consequence of a race on the memory, or "" if it is not
	// known. open is true if the access is in a function that the call runs
	// only if no other package supplies another function.
	effect string
	open   bool
	// uncertain is set lazily by markCertainAccesses when the instruction
	// depends on program state. Always false on newly constructed accesses.
	uncertain bool
}

// spawn is one goroutine that a function starts, directly or in a callee.
// For its accesses, enter starts at the start of the goroutine, and
// release ends at its end.
type spawn struct {
	// at is the instruction of the summarized function that starts the
	// goroutine: a go statement, or a call of a function that has one.
	at  ssa.Instruction
	pos token.Pos // the go statement
	// body is the function that the goroutine runs, in the context ctx.
	body *ssa.Function
	ctx  context
	// always is true if the goroutine starts each time that at runs and
	// returns. It is false if that is not certain.
	always bool
	// quiet is true if a go statement or a timer starts the goroutine:
	// nothing signals when the goroutine ends. It is false for a goroutine
	// of a group, and if the start is not known.
	quiet bool
	// starts gives the channel sets that a path from the start of at to
	// the go statement can avoid.
	starts signals
	// leaves gives the channel sets that a path from the go statement to
	// the end of at can avoid.
	leaves   signals
	accesses []access
	// outer lists the go statements that come before the one at pos, if other
	// goroutines start this goroutine: each must run before the accesses.
	// The enter masks of the accesses include them, but calleeEnter does not.
	outer []launch
	// how tells what starts the goroutines.
	how starter
	// scope is the object that receives the events of a starter with
	// onEvent: the ServeMux of an HTTP handler. The zero Location is
	// http.DefaultServeMux. scoped is false if the object is not known.
	scope  engine.Location
	scoped bool
	// once is the sync.Once that guards the start of the goroutine, or nil.
	once *engine.Location
	// uncertain is set lazily by markCertainSpawns when the instruction
	// depends on program state. Always false on newly constructed spawns.
	uncertain bool
}

// launch is an instruction of fn that starts a goroutine.
type launch struct {
	fn *ssa.Function
	at ssa.Instruction
}

// summaryKey names a summary: a function and the key of its context.
type summaryKey struct {
	fn  *ssa.Function
	ctx string
}

func (s *summary) addRelay(ord order) {
	if s.relays == nil {
		s.relays = make(map[order]bool, 2)
	}
	s.relays[ord] = true
}

func (s *summary) addRelays(other map[order]bool) {
	if len(other) == 0 {
		return
	}
	if s.relays == nil {
		s.relays = make(map[order]bool, len(other))
	}
	maps.Copy(s.relays, other)
}

func prependCalls(via, existing []token.Pos) []token.Pos {
	if len(via) == 0 {
		return existing
	}
	if len(existing) == 0 {
		return via
	}
	out := make([]token.Pos, len(via)+len(existing))
	copy(out, via)
	copy(out[len(via):], existing)
	return out
}

// maxContexts is the number of contexts in which one function gets its own summary. Functions that call each
// other with new callbacks, such as those of a generated parser, can have a very large number of contexts.
// Normal code has fewer than 100 for one function.
const maxContexts = 128

// summary returns the summary of a function in a context. If the function already has maxContexts
// contexts, the summary does not know the callbacks, and thus has no accesses of theirs. It returns
// nil for a function without a body, and for one whose summary is in
// progress, which happens on a recursive call.
func (c *checker) summary(fn *ssa.Function, ctx context) *summary {
	key := summaryKey{fn, ctx.key()}
	if s, ok := c.summaries[key]; ok {
		return s
	}
	if len(ctx) > 0 {
		if c.contexts[fn] >= maxContexts {
			return c.summary(fn, nil)
		}
		c.contexts[fn]++
	}
	c.summaries[key] = nil
	if len(fn.Blocks) == 0 {
		return nil
	}
	s := &summary{fn: fn, ctx: ctx, flow: c.flow(fn)}
	s.accesses = c.takeBuffer()
	held := c.heldIn(fn)
	for _, b := range fn.Blocks {
		for i, instr := range b.Instrs {
			if a, ok := c.access(instr, ctx); ok {
				c.recordAccess(s, b, i, instr, held, a)
			} else {
				for _, a := range c.extraAccesses(instr, ctx) {
					c.recordAccess(s, b, i, instr, held, a)
				}
			}
			if mu, ok := instr.(*ssa.MapUpdate); ok {
				lc := c.locatorFor(ctx)
				if valLoc, ok1 := lc.Locate(mu.Value); ok1 && valLoc.Path == "" {
					if mapLoc, ok2 := lc.Locate(mu.Map); ok2 && mapLoc.Root != valLoc.Root {
						mapLoc.Path += "[?]"
						s.mapInserts = append(s.mapInserts, mapInsert{at: mu, val: valLoc, dst: mapLoc})
					}
				}
			}
			if call, ok := instr.(ssa.CallInstruction); ok {
				c.importCallee(s, call, held)
			}
		}
	}
	if len(s.mapInserts) > 0 {
		orig := s.accesses
		for _, mi := range s.mapInserts {
			birth := mi.val.Birth()
			for _, a := range orig {
				if a.use != useMemory || a.loc.Root != mi.val.Root || !engine.MayPrecede(mi.at, a.at, birth) {
					continue
				}
				alias := a
				alias.loc = engine.Location{Root: mi.dst.Root, Path: mi.dst.Path + a.loc.Path}
				s.add(c, alias)
			}
		}
	}
	returns := false
	for _, b := range fn.Blocks {
		if len(b.Instrs) > 0 {
			if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && s.freeAt(ret).has(0) {
				returns = true
				break
			}
		}
	}
	s.ends = !returns && c.exits(fn)
	// Prefer a direct write as the example, and then the first in the
	// source.
	if len(s.accesses) > 1 {
		cmpAccess := func(a, b access) int {
			if d := a.rank() - b.rank(); d != 0 {
				return d
			}
			return c.before(a.pos, b.pos)
		}
		sorted := true
		for i := 1; i < len(s.accesses); i++ {
			if cmpAccess(s.accesses[i-1], s.accesses[i]) > 0 {
				sorted = false
				break
			}
		}
		if !sorted {
			slices.SortStableFunc(s.accesses, cmpAccess)
		}
	}
	s.accesses = c.returnBuffer(s.accesses)
	c.summaries[key] = s
	if !c.refined && len(ctx) > 0 && len(s.spawns) > 0 {
		c.special = append(c.special, s)
	}
	return s
}

// takeBuffer returns an empty slice in which to build the accesses of one summary. The
// number of accesses is not known at the start, and an access is large, so a slice that
// grows from nothing would copy much memory. Pass the slice to returnBuffer at the end.
func (c *checker) takeBuffer() []access {
	if len(c.buffers) == 0 {
		return nil
	}
	last := len(c.buffers) - 1
	buf := c.buffers[last]
	c.buffers = c.buffers[:last]
	return buf
}

// returnBuffer returns a copy of buf with the correct size, and keeps the memory of buf
// for a later call of takeBuffer.
func (c *checker) returnBuffer(buf []access) []access {
	if cap(buf) == 0 {
		return nil
	}
	c.buffers = append(c.buffers, buf[:0])
	if len(buf) == 0 {
		return nil // slices.Clone would keep a pointer to the buffer
	}
	return slices.Clone(buf)
}

func (s *summary) spawnsTruncated() bool {
	return s.localTruncatedSpawns || s.factTruncatedSpawns
}

func appendTruncPos(dst []token.Pos, pos token.Pos) []token.Pos {
	if !pos.IsValid() || len(dst) >= 16 || slices.Contains(dst, pos) {
		return dst
	}
	return append(dst, pos)
}

func (s *summary) markLocalTruncatedAccess(c *checker, pos token.Pos) {
	s.localTruncatedAccesses = true
	s.truncAccessPos = appendTruncPos(s.truncAccessPos, pos)
	c.meter.truncatedAccess(pos)
}

func (s *summary) markLocalTruncatedSpawn(c *checker, pos token.Pos) {
	s.localTruncatedSpawns = true
	s.truncSpawnPos = appendTruncPos(s.truncSpawnPos, pos)
	c.meter.truncatedSpawn(pos)
}

func (s *summary) inheritTruncation(inner *summary) {
	if inner == nil {
		return
	}
	s.localTruncatedAccesses = s.localTruncatedAccesses || inner.localTruncatedAccesses
	s.localTruncatedSpawns = s.localTruncatedSpawns || inner.localTruncatedSpawns
	s.factTruncatedAccesses = s.factTruncatedAccesses || inner.factTruncatedAccesses
	s.factTruncatedSpawns = s.factTruncatedSpawns || inner.factTruncatedSpawns
	for _, pos := range inner.truncAccessPos {
		s.truncAccessPos = appendTruncPos(s.truncAccessPos, pos)
	}
	for _, pos := range inner.truncSpawnPos {
		s.truncSpawnPos = appendTruncPos(s.truncSpawnPos, pos)
	}
}

// refineSummary rebuilds the summary of a truncated starter (and any locally
// truncated callees it reaches) with a larger bounded budget without mutating
// the cached summaries used for fact export.
func (c *checker) refineSummary(fn *ssa.Function, ctx context) *summary {
	saved, contexts := c.summaries, c.contexts
	if c.refinedSummaries == nil {
		c.refinedSummaries = make(map[summaryKey]*summary, len(saved))
		c.refinedContexts = make(map[*ssa.Function]int)
	}
	for k, v := range saved {
		if v != nil && !v.localTruncatedAccesses && !v.localTruncatedSpawns {
			if _, exists := c.refinedSummaries[k]; !exists {
				c.refinedSummaries[k] = v
			}
		}
	}
	key := summaryKey{fn, ctx.key()}
	if prev := c.refinedSummaries[key]; prev != nil && prev == saved[key] {
		delete(c.refinedSummaries, key)
	}
	c.summaries, c.contexts = c.refinedSummaries, c.refinedContexts
	c.refined = true
	defer func() {
		c.summaries, c.contexts = saved, contexts
		c.refined = false
	}()
	return c.summary(fn, ctx)
}

func (c *checker) recordAccess(s *summary, b *ssa.BasicBlock, i int, instr ssa.Instruction, held map[ssa.Instruction]heldLocks, a access) {
	for j := i; !a.pos.IsValid() && j < len(b.Instrs); j++ {
		a.pos = b.Instrs[j].Pos() // code that the compiler adds
	}
	a.enter = everySignal
	c.noteSplit(&a, instr)
	if d, ok := instr.(*ssa.Defer); ok {
		s.addAtEnd(c, d, []access{a}, held)
		return
	}
	a.held = held[instr]
	s.accesses = append(s.accesses, a)
}

func (a access) rank() int {
	rank := 2 * len(a.calls)
	if !a.write {
		rank++
	}
	return rank
}

// starters returns the functions that start a goroutine, directly or in
// a callee. Only these functions and their callees need a summary.
func (c *checker) starters() map[*ssa.Function]bool {
	out := make(map[*ssa.Function]bool)
	callers := make(map[*ssa.Function][]*ssa.Function)
	var work []*ssa.Function
	mark := func(fn *ssa.Function) {
		if !out[fn] {
			out[fn] = true
			work = append(work, fn)
		}
	}
	for _, fn := range c.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Go:
					mark(fn)
				case *ssa.Defer:
					for _, arg := range x.Call.Args {
						if cb, ok := c.resolve(arg, nil); ok {
							callers[cb.fn] = append(callers[cb.fn], fn)
						}
					}
					if callee := c.callee(x); callee != nil {
						callers[callee] = append(callers[callee], fn)
					} else if target, _ := c.promotedTarget(x); target != nil {
						callers[target] = append(callers[target], fn)
					}
				case *ssa.Call:
					for _, arg := range x.Call.Args {
						if cb, ok := c.resolve(arg, nil); ok {
							callers[cb.fn] = append(callers[cb.fn], fn)
						}
					}
					if _, ok := groupFunc(x); ok {
						mark(fn)
					} else if c.afterFunc(x) != nil {
						mark(fn)
					} else if _, ok := c.parallelSubtestFunc(x); ok {
						mark(fn)
					} else if _, ok := runParallelFunc(x); ok {
						mark(fn)
					} else if _, _, ok := c.httpHandlerFunc(x); ok {
						mark(fn)
					} else if c.foreignHasSpawns(x) {
						mark(fn)
					} else if cbs, ok := c.resolveSliceLiteralCallbacks(x.Call.Value, nil); ok {
						for _, cb := range cbs {
							callers[cb.fn] = append(callers[cb.fn], fn)
						}
					} else if callee := c.callee(x); callee != nil {
						callers[callee] = append(callers[callee], fn)
					} else if target, _ := c.promotedTarget(x); target != nil {
						callers[target] = append(callers[target], fn)
					}
				}
			}
		}
	}
	for len(work) > 0 {
		fn := work[len(work)-1]
		work = work[:len(work)-1]
		for _, caller := range callers[fn] {
			mark(caller)
		}
	}
	return out
}

// exits reports whether fn calls a function that ends the process,
// directly or in a callee.
func (c *checker) exits(fn *ssa.Function) bool {
	seen := make(map[*ssa.Function]bool)
	var visit func(fn *ssa.Function) bool
	visit = func(fn *ssa.Function) bool {
		if seen[fn] {
			return false
		}
		seen[fn] = true
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				if neverReturns(call) {
					return true
				}
				if callee := c.callee(call); callee != nil && visit(callee) {
					return true
				}
			}
		}
		return false
	}
	return visit(fn)
}

// flow returns the flow of a function of the package. It returns nil
// while the flow is in progress, which happens on a recursive call.
func (c *checker) flow(fn *ssa.Function) *flow {
	f, ok := c.flows[fn]
	if !ok {
		c.flows[fn] = nil
		f = newFlow(fn, c.orders, c.passes)
		c.flows[fn] = f
	}
	return f
}

// passes returns the channel sets on which an instruction does not have
// to wait. See flow.
func (c *checker) passes(instr ssa.Instruction) signals {
	switch x := instr.(type) {
	case *ssa.Call:
		if neverReturns(x) {
			return 0
		}
	case *ssa.Select:
		return everySignal // the edges to the cases wait; see flow
	}
	acquire := c.orders.of(instr).acquire
	if acquire == 0 {
		return everySignal
	}
	if call, ok := instr.(*ssa.Call); ok {
		if callee := c.callee(call); callee != nil && len(callee.Blocks) > 0 {
			f := c.flow(callee)
			if f == nil {
				return without(acquire)
			}
			out := f.through()
			if callee.Signature.Results().Len() == 0 {
				// The callee can take a lock, but it does not tell the
				// caller what it saw under the lock. The caller does not
				// know more than before.
				for m := channel(0); m < channelSets; m++ {
					if out.has(m &^ byLock) {
						out |= 1 << m
					}
				}
			}
			return out
		}
		if callee := call.Call.StaticCallee(); callee != nil {
			if rs, ok := c.lookupFact(callee); ok {
				out := signals(rs.Through)
				if callee.Signature.Results().Len() == 0 {
					for m := channel(0); m < channelSets; m++ {
						if out.has(m &^ byLock) {
							out |= 1 << m
						}
					}
				}
				return out
			}
		}
	}
	return without(acquire)
}

// callee returns the one function of the package that a call runs, or
// nil if the target is not certain.
func (c *checker) callee(call ssa.CallInstruction) *ssa.Function {
	if _, ok := call.Common().Value.(*ssa.Builtin); ok {
		return nil
	}
	if callee := c.prog.SoleCallee(call); callee != nil {
		if _, local := c.orders.funcs[callee]; local {
			return callee
		}
	}
	return nil
}

// importCallee adds the accesses and the goroutines of a called function
// to the summary of its caller.
func (c *checker) importCallee(s *summary, call ssa.CallInstruction, held map[ssa.Instruction]heldLocks) {
	common := call.Common()
	value, args := common.Value, common.Args
	_, isGo := call.(*ssa.Go)
	end := byIdle
	var isOnce bool
	var onceLoc engine.Location
	var hasOnce bool
	var isParallelSubtest bool
	var isParallelBench bool
	var isHTTPHandler bool
	var httpMuxVal ssa.Value
	var parallelCall *ssa.Call
	goEnter := everySignal
	if x, ok := call.(*ssa.Call); ok {
		if arg, ok := groupFunc(x); ok {
			isGo, end = true, byIdle|byCancel|bySignal
			value, args = arg, nil
		} else if timer := c.afterFunc(x); timer != nil {
			if timer.isParked() {
				return
			}
			isGo, end = true, byIdle
			if timer.ctx != nil {
				goEnter = without(byCancel)
			}
			value, args = timer.fn, nil
		} else if arg, ok := c.parallelSubtestFunc(x); ok {
			isGo, isParallelSubtest = true, true
			end = byIdle | bySignal
			value, args = arg, nil
		} else if arg, ok := runParallelFunc(x); ok {
			isGo, isParallelBench = true, true
			end = byIdle
			value, args = arg, nil
		} else if arg, muxVal, ok := c.httpHandlerFunc(x); ok {
			isGo, isHTTPHandler, httpMuxVal = true, true, muxVal
			end = byIdle
			value, args = arg, nil
		}
	}
	if !isGo {
		if once, fn, ok := onceFunc(call); ok {
			isOnce = true
			onceLoc, hasOnce = c.locator().Locate(once)
			if hasOnce && s.alreadyOnce(onceLoc, call) {
				return
			}
			value, args = fn, nil
		} else if fn, ok := syncMapRangeFunc(call); ok {
			value, args = fn, nil
		}
	}
	target, known := c.target(call, value, args, s.ctx)
	if isGo {
		ord := unknownOrder
		if known {
			ord = c.orders.funcs[target.fn]
		}
		s.addRelay(ord)
	}
	if !known {
		if !isGo {
			s.opaque = append(s.opaque, call)
		}
		if isGo {
			if a, ok := c.directTestFatalAccess(call, value, goEnter); ok {
				s.spawns = append(s.spawns, spawn{
					at:       call,
					pos:      call.Pos(),
					starts:   everySignal,
					leaves:   without(end),
					accesses: []access{a},
				})
			}
		}
		if !isGo && !isOnce && value == common.Value {
			if cbs, ok := c.resolveSliceLiteralCallbacks(value, s.ctx); ok && len(cbs) > 1 {
				for _, cb := range cbs {
					c.importResolvedCallback(s, call, cb, args, held)
				}
				return
			}
		}
		if x, ok := call.(*ssa.Call); ok && !isGo && !isOnce && value == common.Value && c.importEachCallee(s, x, held) {
			return
		}
		c.meter.unknownCall(call, isGo)
		c.importForeignFact(s, call, held)
		return
	}
	inner := c.summary(target.fn, target.ctx)
	if inner == nil {
		return
	}
	s.inheritTruncation(inner)
	s.addRelays(inner.relays)
	_, isDefer := call.(*ssa.Defer)
	called := inner.accesses
	onlyCertain := !isGo
	if onlyCertain {
		called = c.certain(inner)
	} else {
		called = c.withGuards(inner, called, call)
	}
	if !isGo {
		c.importHidden(s, call, inner, target)
	}
	if !isGo && inner.ends {
		// Nothing runs beside the end of the process for long, but still
		// propagate useTestFatal through the normal threading path so
		// goroutines calling an unconditional fatal helper are caught.
		var fatals []access
		for _, a := range inner.accesses {
			if a.use == useTestFatal {
				fatals = append(fatals, a)
			}
		}
		if len(fatals) == 0 {
			return
		}
		called = fatals
	}
	if !isGo && len(inner.accesses) == 0 && len(inner.spawns) == 0 && len(inner.onces) == 0 && len(inner.mapInserts) == 0 {
		if !isDefer && isOnce && hasOnce && !dependsOnState(call, c.stable) {
			s.onces = append(s.onces, onceCall{at: call, loc: onceLoc})
		}
		return
	}
	move := c.translator(s, call, inner, target)

	// guard is the sync.Once that guards the call.
	var guard *engine.Location
	if isOnce {
		guard = unknownOnce
		if hasOnce {
			guard = &onceLoc
		}
	}
	callSplit := c.blockSplit(call.Block())
	open := !isOnce && !c.prog.KnowsCallees(call)

	// threadInto translates the accesses of one goroutine and appends them to
	// dst, stopping after limit translated accesses. enter and release are what
	// the code around the accesses adds.
	threadInto := func(dst []access, limit int, accesses []access, onlyCertain bool, enter func(access) signals, release func(access) channel, held heldLocks, via []token.Pos, recordBody bool) []access {
		if limit <= 0 || len(accesses) == 0 {
			return dst
		}
		added := 0
		for _, a := range accesses {
			if onlyCertain && a.uncertain {
				continue
			}
			a.uncertain = false
			loc, ok := move(a.loc)
			if !ok {
				continue
			}
			if recordBody {
				a.bodyAt = a.at
				a.calleeEnter = a.enter
				a.claimed = c.claims(a.at)
			}
			a.enter &= enter(a)
			a.release |= release(a)
			a.loc, a.at = loc, call
			a.open = a.open || open
			a.calls = prependCalls(via, a.calls)
			a.held = a.held.translated(move).union(held)
			a.once = movedOnce(a.once, guard, move)
			if !isGo && !isOnce && s.ranOnce(a.once, call) {
				continue
			}
			if added >= limit {
				s.markLocalTruncatedAccess(c, call.Pos())
				break
			}
			var splitOn []engine.Location
			for _, l := range a.splitOn {
				if l, ok := move(l); ok {
					splitOn = append(splitOn, l)
				} else {
					a.split = true
				}
			}
			a.splitOn = splitOn
			movedGuards(&a, move)
			applyBlockSplit(&a, callSplit)
			dst = append(dst, a)
			added++
		}
		return dst
	}
	thread := func(accesses []access, onlyCertain bool, enter func(access) signals, release func(access) channel, held heldLocks, via []token.Pos, recordBody bool) []access {
		return threadInto(nil, c.accessLimit(), accesses, onlyCertain, enter, release, held, via, recordBody)
	}
	whole := func(a access) signals { return inner.freeAt(a.at) }
	rest := func(a access) channel { return inner.afterAt(a.at) }
	if isOnce {
		rest = func(a access) channel { return inner.afterAt(a.at) | bySignal | byLock }
	}
	asIs := func(access) signals { return everySignal }
	nothing := func(access) channel { return 0 }

	if isGo {
		if isParallelSubtest {
			parCall := c.unconditionalParallelCall(target.fn)
			if parCall == nil {
				return
			}
			parallelCall = parCall
			var afterPar []access
			for _, a := range called {
				if a.at != parallelCall && engine.Dominates(parallelCall, a.at) {
					afterPar = append(afterPar, a)
				}
			}
			goWhole := func(a access) signals {
				var out signals
				for m := channel(0); m < channelSets; m++ {
					if inner.reaches(parallelCall, a.at, m, nil, nil) {
						out |= 1 << m
					}
				}
				return out
			}
			s.spawns = append(s.spawns, spawn{
				at: call, pos: call.Pos(), body: target.fn, ctx: target.ctx,
				starts: everySignal, leaves: everySignal, how: byParallelSubtest,
				accesses: thread(afterPar, false, goWhole, func(a access) channel { return rest(a) | end }, nil, nil, true),
			})
			return
		}
		goWhole := func(a access) signals { return inner.freeAt(a.at) & goEnter }
		var how starter
		var scope engine.Location
		var scoped bool
		switch {
		case isParallelBench:
			how = byRunParallel
		case isHTTPHandler:
			how = byHTTPHandler
			if httpMuxVal == nil {
				// Package-level http.HandleFunc / http.Handle (DefaultServeMux).
				scoped = true
			} else if loc, ok := c.locator().Locate(httpMuxVal); ok {
				scope, scoped = loc, true
			}
		}
		s.spawns = append(s.spawns, spawn{
			at: call, pos: call.Pos(), body: target.fn, ctx: target.ctx, starts: everySignal, leaves: everySignal,
			always: isGoStatement(call),
			quiet:  end == byIdle && how == byGoStatement,
			how:    how, scope: scope, scoped: scoped,
			accesses: thread(called, false, goWhole, func(a access) channel { return rest(a) | end }, nil, nil, true),
		})
		if how.several() {
			// RunParallel joins all worker goroutines before returning, and
			// HTTP handlers only start on incoming requests, so do not propagate
			// inner spawns as outliving the registration call.
			return
		}
		for _, g := range inner.spawns {
			if g.how.onEvent() || c.deadLaunch(call, inner.fn, g.at) {
				continue
			}
			if len(s.spawns) >= c.spawnLimit() {
				s.markLocalTruncatedSpawn(c, call.Pos())
				break
			}
			start := func(access) signals { return inner.freeAt(g.at) & g.starts }
			accesses := thread(g.accesses, false, start, nothing, nil, nil, false)
			claimed := c.claims(g.at)
			for i := range accesses {
				accesses[i].calleeEnter &= g.starts
				accesses[i].claimed = accesses[i].claimed || claimed
			}
			s.spawns = append(s.spawns, spawn{
				at: call, pos: g.pos, body: g.body, ctx: g.ctx, starts: everySignal, leaves: everySignal,
				quiet: g.quiet, how: g.how, once: movedOnce(g.once, nil, move),
				outer:    append(slices.Clone(g.outer), launch{inner.fn, g.at}),
				accesses: accesses,
			})
		}
		return
	}

	var via []token.Pos
	if len(called) > 0 {
		via = []token.Pos{call.Pos()}
	}
	callHeld := held[call]
	if isOnce {
		onceLock := unknownLock
		if hasOnce {
			onceLock = newLockID(onceLoc)
		}
		callHeld = callHeld.union(heldLocks{onceLock: true})
	}
	if isDefer {
		deferHeld := heldLocks(nil)
		if isOnce {
			onceLock := unknownLock
			if hasOnce {
				onceLock = newLockID(onceLoc)
			}
			deferHeld = heldLocks{onceLock: true}
		}
		d := call.(*ssa.Defer)
		s.addAtEnd(c, d, thread(called, onlyCertain, whole, rest, deferHeld, via, false), held)
		if inner.ends {
			return
		}
		c.markCertainSpawns(inner)
		for _, g := range inner.spawns {
			if g.uncertain || g.how.onEvent() {
				continue
			}
			if len(s.spawns) >= c.spawnLimit() {
				s.markLocalTruncatedSpawn(c, call.Pos())
				break
			}
			s.addSpawnAtEnd(c, d, spawn{
				pos: g.pos, body: g.body, ctx: g.ctx,
				starts: inner.freeAt(g.at) & g.starts, leaves: g.leaves & inner.leaves(g.at),
				quiet: g.quiet, how: g.how, once: movedOnce(g.once, guard, move),
				outer:    g.outer,
				accesses: thread(g.accesses, false, asIs, nothing, nil, nil, false),
			})
		}
		return
	}
	if !inner.ends {
		if isOnce && hasOnce && !dependsOnState(call, c.stable) {
			s.onces = append(s.onces, onceCall{at: call, loc: onceLoc})
		}
		for _, o := range inner.onces {
			if inner.alwaysRuns(o.at) {
				if loc, ok := move(o.loc); ok {
					s.onces = append(s.onces, onceCall{at: call, loc: loc})
				}
			}
		}
		for _, mi := range inner.mapInserts {
			if val, ok1 := move(mi.val); ok1 && val.Path == "" {
				if dst, ok2 := move(mi.dst); ok2 && dst.Root != val.Root {
					s.mapInserts = append(s.mapInserts, mapInsert{at: call, val: val, dst: dst})
				}
			}
		}
	}
	if len(called) > 0 {
		rem := 5*c.accessLimit() - len(s.accesses)
		if rem > 0 {
			s.accesses = threadInto(s.accesses, min(c.accessLimit(), rem), called, onlyCertain, whole, rest, callHeld, via, false)
		} else {
			s.markLocalTruncatedAccess(c, call.Pos())
		}
	}
	if inner.ends {
		return
	}
	if x, isCall := call.(*ssa.Call); isCall && !isOnce {
		c.importNested(s, x, inner, func(nested []access) []access {
			return threadInto(nil, c.accessLimit(), nested, false, whole, rest, callHeld, []token.Pos{call.Pos()}, false)
		})
	}
	if _, isCall := call.(*ssa.Call); isCall && !isOnce {
		for _, u := range c.conditional(inner) {
			if len(s.resultUses) == maxResultUses {
				break
			}
			for _, a := range threadInto(nil, 1, []access{u.access}, false, whole, rest, callHeld, []token.Pos{call.Pos()}, false) {
				s.resultUses = append(s.resultUses, resultAccess{access: a, result: u.result, when: u.when})
			}
		}
	}
	c.markCertainSpawns(inner)
	for _, g := range inner.spawns {
		if g.uncertain {
			continue
		}
		if len(s.spawns) >= c.spawnLimit() {
			s.markLocalTruncatedSpawn(c, call.Pos())
			break
		}
		once := movedOnce(g.once, guard, move)
		if !isOnce && s.ranOnce(once, call) {
			continue
		}
		scope, scoped := movedScope(g, move)
		s.spawns = append(s.spawns, spawn{
			at: call, pos: g.pos, body: g.body, ctx: g.ctx, starts: inner.freeAt(g.at) & g.starts, leaves: g.leaves & inner.leaves(g.at),
			always: g.always && inner.alwaysRuns(g.at),
			quiet:  g.quiet,
			how:    g.how, scope: scope, scoped: scoped, once: once,
			outer:    g.outer,
			accesses: thread(g.accesses, false, asIs, nothing, nil, nil, false),
		})
	}
}

// markCertain marks each element of items whose instruction depends on program
// state in-place, memoizing dependsOnState per basic block using a stack bitset
// for blocks with index < 256. Every instruction returned by at must belong to
// the same function.
func markCertain[T any](items []T, at func(*T) ssa.Instruction, setUncertain func(*T, bool), stable func(ssa.Value) bool) {
	if len(items) == 0 {
		return
	}
	var seenBits, depBits [4]uint64
	var blockDep map[*ssa.BasicBlock]bool
	var lastB *ssa.BasicBlock
	var lastDep bool
	for i := range items {
		instr := at(&items[i])
		b := instr.Block()
		var dep bool
		if b.Index == 0 {
			// go/ssa guarantees the entry block has no predecessors, so it
			// cannot have any controlling branch guards.
			dep = false
		} else if b == lastB {
			dep = lastDep
		} else if idx := uint(b.Index); idx < 256 {
			w, bit := idx>>6, uint64(1)<<(idx&63)
			if seenBits[w]&bit != 0 {
				dep = depBits[w]&bit != 0
			} else {
				dep = dependsOnState(instr, stable)
				seenBits[w] |= bit
				if dep {
					depBits[w] |= bit
				}
			}
			lastB, lastDep = b, dep
		} else {
			if blockDep == nil {
				blockDep = make(map[*ssa.BasicBlock]bool, 4)
			}
			var ok bool
			dep, ok = blockDep[b]
			if !ok {
				dep = dependsOnState(instr, stable)
				blockDep[b] = dep
			}
			lastB, lastDep = b, dep
		}
		if dep {
			setUncertain(&items[i], true)
		}
	}
}

// markCertainAccesses lazily marks each element of s.accesses whose instruction
// depends on program state. Callers should skip entries with a.uncertain.
func (c *checker) markCertainAccesses(s *summary) {
	if !s.certainAccDone {
		s.certainAccDone = true
		markCertain(s.accesses,
			func(a *access) ssa.Instruction { return a.at },
			func(a *access, v bool) { a.uncertain = v },
			c.stable)
	}
}

// markCertainSpawns lazily marks each element of s.spawns whose instruction
// depends on program state, as in
//
//	if s.closed { return }
//	s.closed = true
//	go s.shutdown()
//
// Callers should skip entries with g.uncertain.
func (c *checker) markCertainSpawns(s *summary) {
	if !s.certainSpwDone {
		s.certainSpwDone = true
		markCertain(s.spawns,
			func(g *spawn) ssa.Instruction { return g.at },
			func(g *spawn, v bool) { g.uncertain = v },
			c.stable)
	}
}

// importResolvedCallback imports a single resolved callback (e.g. one element
// of a multi-element slice literal) into s at call.
func (c *checker) importResolvedCallback(s *summary, call ssa.CallInstruction, cb callback, args []ssa.Value, held map[ssa.Instruction]heldLocks) {
	t := target{callback: cb, args: args, ctx: make(context)}
	if cb.method {
		t.args = append([]ssa.Value{cb.closure.Bindings[0]}, args...)
	}
	for k, v := range s.ctx {
		for outer := t.fn.Parent(); outer != nil; outer = outer.Parent() {
			if k.param.Parent() == outer {
				t.ctx[k] = v
			}
		}
	}
	inner := c.summary(t.fn, t.ctx)
	if inner == nil || inner.ends {
		return
	}
	s.inheritTruncation(inner)
	s.addRelays(inner.relays)
	move := c.translator(s, call, inner, t)
	via := []token.Pos{call.Pos()}
	for _, a := range c.certain(inner) {
		loc, ok := move(a.loc)
		if !ok {
			continue
		}
		a.once = movedOnce(a.once, nil, move)
		if s.ranOnce(a.once, call) {
			continue
		}
		origAt := a.at
		a.enter &= inner.freeAt(origAt)
		a.release |= inner.afterAt(origAt)
		a.loc, a.at = loc, call
		a.calls = prependCalls(via, a.calls)
		a.held = a.held.translated(move).union(held[call])
		translateSplitOn(&a, move)
		movedGuards(&a, move)
		c.noteSplit(&a, call)
		s.add(c, a)
	}
	c.markCertainSpawns(inner)
	for _, g := range inner.spawns {
		if g.uncertain {
			continue
		}
		if len(s.spawns) >= c.spawnLimit() {
			s.markLocalTruncatedSpawn(c, call.Pos())
			break
		}
		once := movedOnce(g.once, nil, move)
		if s.ranOnce(once, call) {
			continue
		}
		var out []access
		for _, a := range g.accesses {
			loc, ok := move(a.loc)
			if !ok {
				continue
			}
			a.loc, a.at = loc, call
			a.held = a.held.translated(move)
			a.once = movedOnce(a.once, nil, move)
			translateSplitOn(&a, move)
			movedGuards(&a, move)
			c.noteSplit(&a, call)
			out = append(out, a)
		}
		if len(out) > 0 {
			scope, scoped := movedScope(g, move)
			s.spawns = append(s.spawns, spawn{
				at: call, pos: g.pos, body: g.body, ctx: g.ctx,
				starts: inner.freeAt(g.at) & g.starts, leaves: g.leaves & inner.leaves(g.at),
				quiet: g.quiet, how: g.how, scope: scope, scoped: scoped, once: once,
				outer:    g.outer,
				accesses: out,
			})
		}
	}
}

func translateSplitOn(a *access, move func(engine.Location) (engine.Location, bool)) {
	var splitOn []engine.Location
	for _, l := range a.splitOn {
		if l, ok := move(l); ok {
			splitOn = append(splitOn, l)
		} else {
			a.split = true
		}
	}
	a.splitOn = splitOn
}

// addAtEnd adds the accesses of a deferred call. The call runs at the end
// of the function. The order of multiple deferred calls is not known here:
// each can come before and after the others.
func (s *summary) addAtEnd(c *checker, d *ssa.Defer, accesses []access, held map[ssa.Instruction]heldLocks) {
	var others order
	for _, b := range s.fn.Blocks {
		for _, instr := range b.Instrs {
			if other, ok := instr.(*ssa.Defer); ok && other != d {
				others = others.or(c.orders.call(other))
			}
		}
	}
	for _, b := range s.fn.Blocks {
		for _, instr := range b.Instrs {
			if _, ok := instr.(*ssa.RunDefers); !ok || !engine.MayPrecede(d, instr, nil) {
				continue
			}
			for _, a := range accesses {
				a.at, a.deferred = instr, d
				a.enter &= without(others.acquire)
				a.release |= others.release
				a.held = a.held.union(held[instr])
				s.add(c, a)
			}
		}
	}
}

// addSpawnAtEnd attaches a goroutine spawned by a deferred call to each
// RunDefers instruction reachable from d.
func (s *summary) addSpawnAtEnd(c *checker, d *ssa.Defer, g spawn) {
	var others order
	for _, b := range s.fn.Blocks {
		for _, instr := range b.Instrs {
			if other, ok := instr.(*ssa.Defer); ok && other != d {
				others = others.or(c.orders.call(other))
			}
		}
	}
	for _, b := range s.fn.Blocks {
		for _, instr := range b.Instrs {
			if _, ok := instr.(*ssa.RunDefers); !ok || !engine.MayPrecede(d, instr, nil) {
				continue
			}
			if len(s.spawns) >= c.spawnLimit() {
				s.markLocalTruncatedSpawn(c, d.Pos())
				return
			}
			sp := g
			sp.at = instr
			sp.starts &= without(others.acquire)
			sp.leaves &= without(others.acquire)
			s.spawns = append(s.spawns, sp)
		}
	}
}

// relayed returns the channels on which other goroutines can pass on an
// event that is signaled on the given channels.
func (s *summary) relayed(release channel) channel {
	for before := channel(0); before != release; {
		before = release
		for ord := range s.relays {
			if ord.acquire&release != 0 {
				release |= ord.release
			}
		}
	}
	return release
}

func (s *summary) add(c *checker, a access) {
	if len(s.accesses) < 5*c.accessLimit() {
		s.accesses = append(s.accesses, a)
		return
	}
	s.markLocalTruncatedAccess(c, a.pos)
}

// translator returns a function that translates the locations of a
// callee to its caller. A location fails if the caller cannot reach it:
// memory that the callee makes and does not return.
//
// A callback uses memory of the function that made it. Such a location
// keeps its name on the way to that function:
//
//	func Start() { n := 0; pool.Go(func() { n++ }) }
//
// In the summary of pool.Go, the location n has its root in Start.
func (c *checker) translator(caller *summary, call ssa.CallInstruction, callee *summary, t target) func(engine.Location) (engine.Location, bool) {
	results := c.results(call, callee)
	locator := c.locatorFor(caller.ctx)
	// visible accepts a location of the caller, or of a function that
	// gave a callback to the caller.
	visible := func(l engine.Location, ok bool) (engine.Location, bool) {
		if !ok {
			return engine.Location{}, false
		}
		if _, global := l.Root.(*ssa.Global); global {
			return l, true
		}
		for fn := caller.fn; fn != nil; fn = fn.Parent() {
			if l.Root.Parent() == fn {
				return l, true
			}
		}
		return l, caller.ctx.madeBy(l.Root.Parent())
	}
	return func(l engine.Location) (engine.Location, bool) {
		if l.Root == nil {
			return engine.Location{}, false
		}
		if l.Root.Parent() != callee.fn {
			return visible(l, true)
		}
		switch root := l.Root.(type) {
		case *ssa.Parameter:
			i := slices.Index(callee.fn.Params, root)
			if i >= 0 && (len(t.args) == len(callee.fn.Params) || (i == 0 && t.callback.method && len(t.args) == 1)) {
				if i == 0 && t.recvPrefix != "" {
					l.Path = t.recvPrefix + l.Path
				}
				if len(t.pinned) > 0 && strings.HasPrefix(l.Path, ".") {
					if star := strings.IndexByte(l.Path, '*'); star > 1 {
						field := l.Path[1:star]
						if !strings.ContainsAny(field, ".[") {
							if val, ok := t.pinned[pinnedField{i, field}]; ok {
								rest := engine.Location{Root: l.Root, Path: l.Path[star+1:]}
								return visible(locator.Rebase(rest, val))
							}
						}
					}
				}
				return visible(locator.Rebase(l, t.args[i]))
			}
			return engine.Location{}, false
		case *ssa.FreeVar:
			i := slices.Index(callee.fn.FreeVars, root)
			if i >= 0 && t.closure != nil && t.closure.Fn == callee.fn {
				return visible(locator.Rebase(l, t.closure.Bindings[i]))
			}
			if v, ok := engine.CapturedValue(root); ok && callee.fn.Parent() == caller.fn {
				return visible(locator.Rebase(l, v))
			}
			return engine.Location{}, false
		}
		if v := results[l.Root]; v != nil {
			return visible(locator.Rebase(l, v))
		}
		return engine.Location{}, false
	}
}

// results maps each object that the callee returns to the value that the
// call gives to the caller. An object counts only if every return
// statement returns it or nil.
func (c *checker) results(instr ssa.CallInstruction, callee *summary) map[ssa.Value]ssa.Value {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return nil
	}
	out := make(map[ssa.Value]ssa.Value)
	n := callee.fn.Signature.Results().Len()
	for i := range n {
		var object ssa.Value
		same := true
		for _, ret := range callee.returns() {
			if i >= len(ret.Results) {
				same = false
				break
			}
			if k, ok := ret.Results[i].(*ssa.Const); ok && k.Value == nil {
				continue
			}
			l, ok := c.locator().Locate(ret.Results[i])
			if !ok || l.Path != "" || (object != nil && object != l.Root) {
				same = false
				break
			}
			object = l.Root
		}
		if !same || object == nil {
			continue
		}
		if n == 1 {
			out[object] = call
			continue
		}
		for _, ref := range *call.Referrers() {
			if x, ok := ref.(*ssa.Extract); ok && x.Index == i {
				out[object] = x
			}
		}
	}
	return out
}

func (c *checker) locator() engine.Locator {
	if c.baseLocator.Stable != nil {
		return c.baseLocator
	}
	return engine.Locator{Stable: c.stable, StableMap: c.stableMap, Result: c.resultLocation}
}

func (c *checker) locatorFor(ctx context) engine.Locator {
	if len(ctx) == 0 {
		return c.locator()
	}
	return engine.Locator{
		StableMap: c.stableMap,
		Result:    c.resultLocation,
		Stable: func(addr ssa.Value) bool {
			if c.stable(addr) {
				return true
			}
			fa, ok := addr.(*ssa.FieldAddr)
			if !ok {
				return false
			}
			p, ok := fa.X.(*ssa.Parameter)
			if !ok {
				return false
			}
			ptr, ok := p.Type().Underlying().(*types.Pointer)
			if !ok {
				return false
			}
			st, ok := ptr.Elem().Underlying().(*types.Struct)
			if !ok || fa.Field >= st.NumFields() {
				return false
			}
			_, pinned := ctx[ctxKey{param: p, field: st.Field(fa.Field).Name()}]
			return pinned
		},
	}
}

// stableMap reports whether v resolves to a local map that is never mutated
// after its initial population (before any goroutine starts or any lookup runs).
func (c *checker) stableMap(v ssa.Value) bool {
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.MakeMap:
			return c.isStableMakeMap(x)
		case *ssa.ChangeType:
			v = x.X
		case *ssa.FreeVar:
			val, ok := engine.CapturedValue(x)
			if !ok {
				return false
			}
			v = val
		case *ssa.UnOp:
			if isLoad(x) {
				if val, ok := engine.SoleValue(x.X); ok {
					v = val
					continue
				}
			}
			return false
		default:
			return false
		}
	}
	return false
}

func (c *checker) isStableMakeMap(mm *ssa.MakeMap) bool {
	if c.stableMaps == nil {
		c.stableMaps = make(map[*ssa.MakeMap]bool)
	}
	if res, ok := c.stableMaps[mm]; ok {
		return res
	}
	c.stableMaps[mm] = false
	fn := mm.Parent()
	if fn == nil {
		return false
	}
	var updates []*ssa.MapUpdate
	var reads []ssa.Instruction
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value) bool
	visit = func(v ssa.Value) bool {
		if seen[v] {
			return true
		}
		seen[v] = true
		if v.Referrers() == nil {
			return false
		}
		for _, ref := range *v.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
			case *ssa.Lookup:
				if x.X != v {
					return false
				}
				if x.Parent() == fn {
					reads = append(reads, x)
				}
			case *ssa.Range:
				if x.X != v {
					return false
				}
				if x.Parent() == fn {
					reads = append(reads, x)
				}
			case *ssa.MapUpdate:
				if x.Map != v || x.Parent() != fn {
					return false
				}
				updates = append(updates, x)
			case *ssa.ChangeType:
				if !visit(x) {
					return false
				}
			case *ssa.UnOp:
				if !isLoad(x) || !visit(x) {
					return false
				}
			case *ssa.Store:
				if x.Addr == v {
					continue
				}
				if val, sole := engine.SoleValue(x.Addr); sole && val == v {
					if !visit(x.Addr) {
						return false
					}
					continue
				}
				return false
			case *ssa.MakeClosure:
				cl, ok := x.Fn.(*ssa.Function)
				if !ok || !c.isLocal(cl) {
					return false
				}
				for i, b := range x.Bindings {
					if b == v && (i >= len(cl.FreeVars) || !visit(cl.FreeVars[i])) {
						return false
					}
				}
			case ssa.CallInstruction:
				if b, isBuiltin := x.Common().Value.(*ssa.Builtin); isBuiltin && b.Name() == "len" {
					continue
				}
				return false
			default:
				return false
			}
		}
		return true
	}
	if !visit(mm) {
		return false
	}
	if len(updates) > 0 {
		var spawns []ssa.Instruction
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if c.maySpawnInFunc(instr) {
					spawns = append(spawns, instr)
				}
			}
		}
		for _, mu := range updates {
			for _, sp := range spawns {
				if engine.MayPrecede(sp, mu, nil) {
					return false
				}
			}
			for _, rd := range reads {
				if engine.MayPrecede(rd, mu, nil) {
					return false
				}
			}
		}
	}
	c.stableMaps[mm] = true
	return true
}

func (c *checker) maySpawnInFunc(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Go:
		return true
	case *ssa.Call:
		if _, isBuiltin := x.Call.Value.(*ssa.Builtin); isBuiltin {
			return false
		}
		if _, ok := groupFunc(x); ok {
			return true
		}
		if c.afterFunc(x) != nil {
			return true
		}
		if _, ok := runParallelFunc(x); ok {
			return true
		}
		if _, _, ok := c.httpHandlerFunc(x); ok {
			return true
		}
		if c.foreignHasSpawns(x) {
			return true
		}
		if callee := c.callee(x); callee != nil {
			return c.starterFns[callee]
		}
		if callee := x.Call.StaticCallee(); callee != nil && callee.Object() != nil && callee.Object().Pkg() != nil {
			if purePackages[callee.Object().Pkg().Path()] {
				return false
			}
		}
		return true
	}
	return false
}

// blockSplit caches the noteSplit result for one basic block.
// splitOn is immutable once cached and may be shared across accesses.
type blockSplit struct {
	maybe   bool
	split   bool
	splitOn []engine.Location
}

func (c *checker) blockSplit(b *ssa.BasicBlock) blockSplit {
	if b.Index == 0 || len(b.Instrs) == 0 {
		// Entry block has no predecessors, hence no controlling branch guards.
		return blockSplit{}
	}
	if bs, ok := c.blockSplits[b]; ok {
		return bs
	}
	var bs blockSplit
	visitGuards(b.Instrs[0], func(g guard) bool {
		bs.maybe = bs.maybe || !g.loop
		value, ok := g.comparedValue()
		if !ok {
			return true
		}
		if load, ok := value.(*ssa.UnOp); ok && isLoad(load) {
			if l, ok := c.locator().Locate(load.X); ok {
				bs.splitOn = append(bs.splitOn, l)
				return true
			}
		}
		bs.split = true
		return true
	})
	if len(bs.splitOn) > 0 {
		bs.splitOn = slices.Clip(bs.splitOn)
	}
	if c.blockSplits == nil {
		c.blockSplits = make(map[*ssa.BasicBlock]blockSplit)
	}
	c.blockSplits[b] = bs
	return bs
}

func applyBlockSplit(a *access, bs blockSplit) {
	a.maybe = a.maybe || bs.maybe
	a.split = a.split || bs.split
	if len(bs.splitOn) > 0 {
		if len(a.splitOn) == 0 {
			a.splitOn = bs.splitOn
		} else {
			a.splitOn = append(slices.Clip(a.splitOn), bs.splitOn...)
		}
	}
}

// noteSplit records the conditions of the form "value == constant" under
// which instr runs. The goroutines of a loop often divide the work in
// this way:
//
//	for i := range 2 {
//		go func() { if i == 0 { a = f() } else { b = g() } }()
//	}
func (c *checker) noteSplit(a *access, instr ssa.Instruction) {
	applyBlockSplit(a, c.blockSplit(instr.Block()))
}

// extraAccesses returns the non-direct-memory accesses of one instruction
// (builtins, stdlib uses, testing.T uses, WaitGroup uses, channel uses).
func (c *checker) extraAccesses(instr ssa.Instruction, ctx context) []access {
	switch x := instr.(type) {
	case *ssa.Call, *ssa.Defer:
		ci := x.(ssa.CallInstruction)
		if out := c.builtinUses(ci, ctx); len(out) > 0 {
			return out
		}
		if out := c.stdlibUses(ci, ctx); len(out) > 0 {
			return out
		}
		if a, ok := c.testUse(instr); ok {
			return []access{a}
		}
		if a, ok := c.waitGroupUse(instr); ok {
			return []access{a}
		}
		return c.channelUses(instr)
	case *ssa.Send, *ssa.Select:
		return c.channelUses(instr)
	default:
		return nil
	}
}

// builtinUses returns memory accesses of built-in calls (or defers) that can
// touch multiple operands (such as copy) or slice elements (clear, append).
func (c *checker) builtinUses(instr ssa.CallInstruction, ctx context) []access {
	common := instr.Common()
	b, isBuiltin := common.Value.(*ssa.Builtin)
	if !isBuiltin {
		return nil
	}
	switch b.Name() {
	case "copy", "clear", "append":
	default:
		return nil
	}
	lc := c.locatorFor(ctx)
	var out []access
	addSlice := func(v ssa.Value, step string, write bool) {
		if isSlice(v) {
			if l, ok := lc.Locate(v); ok {
				l.Path += step
				out = append(out, access{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: write})
			}
		}
	}
	switch b.Name() {
	case "copy":
		if len(common.Args) == 2 {
			// copy writes dst[0..min(len(dst),len(src))] and reads src[0..min(...)].
			// Using "[0..]" avoids false positives against disjoint tail indices
			// while still overlapping full-slice accesses "[*]".
			addSlice(common.Args[0], "[0..]", true)
			addSlice(common.Args[1], "[0..]", false)
		}
	case "clear":
		if len(common.Args) == 1 {
			addSlice(common.Args[0], "[*]", true)
		}
	case "append":
		if len(common.Args) == 2 {
			if a, ok := c.appendWrite(instr, lc, common.Args[0], common.Args[1]); ok {
				out = append(out, a)
			}
			addSlice(common.Args[1], "[*]", false)
		}
	}
	return out
}

// modelsOff disables the models of stdlibUses. A test sets it to see
// what the analysis derives from the source of the standard library.
var modelsOff bool

// stdlibUses returns the memory that a call or a deferred call of the
// standard library, or of a common library, uses, as a model tells it.
//
// The analysis derives the accesses of a library from its source; see
// exportFacts and cover. A model adds what the source does not show:
//
//   - An effect that depends on the data, such as the writes of a sort.
//   - An effect of code that has no Go source or that an interface hides.
//   - An effect that the documentation states for each call, such as the
//     change of a reader by Read, which the source skips at the end of the
//     data.
//
// Do not add a model for an effect that the source shows on each path.
func (c *checker) stdlibUses(instr ssa.CallInstruction, ctx context) []access {
	common := instr.Common()
	if modelsOff {
		return nil
	}
	if use, ok := c.orders.exclusive(instr); ok {
		l, ok := c.locatorFor(ctx).Locate(use.object)
		if !ok {
			return nil
		}
		l.Path += engine.SomeState + use.limit.Part
		return []access{{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: true, limit: use.limit}}
	}
	if len(common.Args) == 0 {
		return nil
	}
	if common.IsInvoke() {
		if isNamed(common.Value.Type(), "encoding/binary", "ByteOrder") && len(common.Args) >= 1 {
			lc := c.locatorFor(ctx)
			switch common.Method.Name() {
			case "PutUint16", "PutUint32", "PutUint64":
				if isSlice(common.Args[0]) {
					if l, ok := lc.Locate(common.Args[0]); ok {
						l.Path += "[0..]"
						return []access{{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: true}}
					}
				}
			case "Uint16", "Uint32", "Uint64":
				if isSlice(common.Args[0]) {
					if l, ok := lc.Locate(common.Args[0]); ok {
						l.Path += "[0..]"
						return []access{{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: false}}
					}
				}
			}
		}
		return nil
	}
	callee := common.StaticCallee()
	if callee == nil || callee.Object() == nil || callee.Object().Pkg() == nil {
		return nil
	}
	if strings.HasPrefix(callee.Synthetic, "bound method") {
		return nil
	}
	pkg := callee.Object().Pkg().Path()
	switch pkg {
	case "maps", "slices", "bytes", "strings", "sort", "math/big",
		"container/list", "container/heap", "container/ring",
		"bufio", "math/rand", "math/rand/v2",
		"net/http", "net/url",
		"encoding/binary", "encoding/hex", "encoding/base64", "encoding/base32", "encoding/json",
		"encoding/csv", "encoding/xml", "text/tabwriter", "text/scanner",
		"archive/tar", "archive/zip", "mime/multipart",
		"compress/gzip", "compress/zlib", "compress/flate",
		"hash/maphash", "crypto/sha3":
	default:
		return nil
	}
	name := callee.Object().Name()
	lc := c.locatorFor(ctx)
	var out []access
	addMap := func(i int, write bool) {
		if i < len(common.Args) && isMap(common.Args[i]) {
			if l, ok := lc.Contents(common.Args[i]); ok {
				out = append(out, access{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: write})
			}
		}
	}
	addSlice := func(i int, write bool) {
		if i < len(common.Args) && isSlice(common.Args[i]) {
			if l, ok := lc.Locate(common.Args[i]); ok {
				l.Path += "[*]"
				out = append(out, access{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: write})
			}
		}
	}
	addSlicePrefix := func(i int, write bool) {
		if i < len(common.Args) && isSlice(common.Args[i]) {
			if l, ok := lc.Locate(common.Args[i]); ok {
				l.Path += "[0..]"
				out = append(out, access{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: write})
			}
		}
	}
	// A model tells that a method uses its receiver, but not which
	// field. The facts of the package name the fields that other methods
	// use. Thus the model must not claim a field with a name.
	opaque := false
	if recv := callee.Signature.Recv(); recv != nil && onlyAccessFacts(pkg) {
		t := recv.Type()
		if ptr, ok := t.Underlying().(*types.Pointer); ok {
			t = ptr.Elem()
		}
		_, opaque = t.Underlying().(*types.Struct)
	}
	addRecv := func(write bool) {
		if l, ok := lc.Locate(common.Args[0]); ok {
			if opaque {
				l.Path += engine.SomeState
			}
			out = append(out, access{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: write})
		}
	}
	switch pkg {
	case "maps":
		switch name {
		case "Clone", "Keys", "Values":
			addMap(0, false)
		case "Copy":
			addMap(0, true)
			addMap(1, false)
		case "Equal", "EqualFunc":
			addMap(0, false)
			addMap(1, false)
		case "DeleteFunc", "Insert":
			addMap(0, true)
		}
	case "slices":
		switch name {
		case "Sort", "SortFunc", "SortStableFunc", "Reverse", "Replace",
			"Delete", "DeleteFunc", "Compact", "CompactFunc", "Insert":
			addSlice(0, true)
		case "Clone", "Contains", "ContainsFunc", "Index", "IndexFunc",
			"IsSorted", "IsSortedFunc", "Min", "MinFunc", "Max", "MaxFunc",
			"BinarySearch", "BinarySearchFunc", "All", "Values", "Backward", "Chunk":
			addSlice(0, false)
		case "Equal", "EqualFunc", "Compare", "CompareFunc":
			addSlice(0, false)
			addSlice(1, false)
		}
	case "bytes":
		if m, ok := callee.Object().(*types.Func); ok && m.Signature().Recv() != nil {
			switch recvName(m) {
			case "Buffer":
				switch name {
				case "Write", "WriteByte", "WriteRune", "WriteString",
					"Read", "ReadByte", "ReadBytes", "ReadFrom", "ReadRune", "ReadString",
					"Reset", "Truncate", "Grow", "Next", "UnreadByte", "UnreadRune", "WriteTo":
					addRecv(true)
				case "Bytes", "String", "Len", "Cap", "Available", "AvailableBuffer":
					addRecv(false)
				}
			case "Reader":
				switch name {
				case "Read", "ReadByte", "ReadRune", "Reset", "Seek", "UnreadByte", "UnreadRune", "WriteTo":
					addRecv(true)
				case "Len":
					addRecv(false)
				}
			}
		} else {
			switch name {
			case "Clone", "ContainsAny", "ContainsFunc", "ContainsRune",
				"Fields", "FieldsFunc", "IndexAny", "IndexByte", "IndexFunc", "IndexRune",
				"LastIndexAny", "LastIndexByte", "LastIndexFunc", "Repeat", "Runes",
				"Title", "ToLower", "ToTitle", "ToUpper", "ToValidUTF8",
				"Trim", "TrimFunc", "TrimLeft", "TrimLeftFunc", "TrimRight", "TrimRightFunc", "TrimSpace":
				addSlice(0, false)
			case "Map", "ToLowerSpecial", "ToTitleSpecial", "ToUpperSpecial":
				addSlice(1, false)
			case "Compare", "Contains", "Count", "Cut", "CutPrefix", "CutSuffix",
				"Equal", "EqualFold", "HasPrefix", "HasSuffix", "Index", "LastIndex",
				"Split", "SplitAfter", "SplitAfterN", "SplitN", "TrimPrefix", "TrimSuffix":
				addSlice(0, false)
				addSlice(1, false)
			case "Replace", "ReplaceAll":
				addSlice(0, false)
				addSlice(1, false)
				addSlice(2, false)
			}
		}
	case "strings":
		if m, ok := callee.Object().(*types.Func); ok {
			switch recvName(m) {
			case "Builder":
				switch name {
				case "Write", "WriteByte", "WriteRune", "WriteString", "Reset", "Grow":
					addRecv(true)
				case "String", "Len", "Cap":
					addRecv(false)
				}
			case "Reader":
				switch name {
				case "Read", "ReadByte", "ReadRune", "Reset", "Seek", "UnreadByte", "UnreadRune", "WriteTo":
					addRecv(true)
				case "Len":
					addRecv(false)
				}
			}
		}
	case "sort":
		addAnySlice := func(i int, write bool) {
			if i >= len(common.Args) {
				return
			}
			v := common.Args[i]
			if mi, ok := v.(*ssa.MakeInterface); ok {
				v = mi.X
			}
			if isSlice(v) {
				if l, ok := lc.Locate(v); ok {
					l.Path += "[*]"
					out = append(out, access{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: write})
				}
			}
		}
		switch name {
		case "Ints", "Float64s", "Strings":
			addSlice(0, true)
		case "Slice", "SliceStable":
			addAnySlice(0, true)
		case "IntsAreSorted", "Float64sAreSorted", "StringsAreSorted":
			addSlice(0, false)
		case "SliceIsSorted":
			addAnySlice(0, false)
		}
	case "math/big":
		if m, ok := callee.Object().(*types.Func); ok {
			switch recvName(m) {
			case "Int", "Float", "Rat":
				addBigArg := func(i int, write bool) {
					if i >= len(common.Args) {
						return
					}
					arg := common.Args[i]
					ptr, ok := arg.Type().Underlying().(*types.Pointer)
					if !ok {
						return
					}
					if !isNamed(ptr.Elem(), "math/big", "Int") && !isNamed(ptr.Elem(), "math/big", "Float") && !isNamed(ptr.Elem(), "math/big", "Rat") {
						return
					}
					if l, ok := lc.Locate(arg); ok {
						l.Path += engine.SomeState
						out = append(out, access{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: write})
					}
				}
				switch name {
				case "Set", "SetInt64", "SetUint64", "SetString", "SetBytes", "SetBits", "SetFloat64", "SetFrac", "SetFrac64", "SetInt", "SetRat", "SetMode", "SetPrec",
					"Add", "Sub", "Mul", "Div", "Quo", "Rem", "Mod", "QuoRem", "DivMod", "Exp", "Abs", "Neg", "Not",
					"And", "AndNot", "Or", "Xor", "Lsh", "Rsh", "Sqrt", "GCD", "Inv", "ModInverse", "ModSqrt", "Binomial", "MulRange", "Rand", "SetBit",
					"UnmarshalText", "UnmarshalJSON", "GobDecode", "Scan":
					addRecv(true)
					for i := 1; i < len(common.Args); i++ {
						writeArg := (name == "QuoRem" && i == 3) || (name == "DivMod" && i == 3) || (name == "GCD" && (i == 1 || i == 2))
						addBigArg(i, writeArg)
					}
				case "Cmp", "CmpAbs", "Sign", "BitLen", "Bits", "Bit", "Bytes", "Int64", "Uint64", "Float64", "Float32",
					"IsInt", "IsInt64", "IsUint64", "IsInf", "Num", "Denom", "String", "Text", "Format",
					"MarshalText", "MarshalJSON", "GobEncode", "ProbablyPrime", "Prec", "MinPrec", "Mode", "Acc":
					addRecv(false)
					for i := 1; i < len(common.Args); i++ {
						addBigArg(i, false)
					}
				case "FillBytes":
					addRecv(false)
					addSlice(1, true)
				}
			}
		}
	case "container/list":
		if m, ok := callee.Object().(*types.Func); ok && recvName(m) == "List" {
			switch name {
			case "Init", "PushBack", "PushBackList", "PushFront", "PushFrontList",
				"Remove", "InsertAfter", "InsertBefore":
				addRecv(true)
			case "Front", "Back", "Len":
				addRecv(false)
			}
		}
	case "container/heap":
		switch name {
		case "Init", "Fix", "Push", "Pop", "Remove":
			if v, ok := sliceBackedHeapArg(common.Args[0]); ok {
				if l, ok := lc.Locate(v); ok {
					elemLoc := l
					if _, isPtr := v.Type().Underlying().(*types.Pointer); isPtr {
						elemLoc.Path += "*[*]"
					} else {
						elemLoc.Path += "[*]"
					}
					if name == "Push" || name == "Pop" || name == "Remove" {
						out = append(out, access{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: true})
					}
					out = append(out, access{at: instr, pos: instr.Pos(), loc: elemLoc, use: useMemory, write: true})
				}
			}
		}
	case "container/ring":
		if m, ok := callee.Object().(*types.Func); ok && recvName(m) == "Ring" {
			addRingLink := func(write bool) {
				if l, ok := lc.Locate(common.Args[0]); ok {
					l.Path += ".next"
					out = append(out, access{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: write})
				}
			}
			switch name {
			case "Link", "Unlink":
				addRingLink(true)
			case "Next", "Prev", "Move", "Len":
				addRingLink(false)
			}
		}
	case "net/http":
		if m, ok := callee.Object().(*types.Func); ok && recvName(m) == "Header" {
			switch name {
			case "Set", "Add", "Del":
				addMap(0, true)
			case "Get", "Values", "Clone", "Write", "WriteSubset":
				addMap(0, false)
			}
		}
	case "net/url":
		if m, ok := callee.Object().(*types.Func); ok && recvName(m) == "Values" {
			switch name {
			case "Set", "Add", "Del":
				addMap(0, true)
			case "Get", "Has", "Encode":
				addMap(0, false)
			}
		}
	case "encoding/binary":
		if m, ok := callee.Object().(*types.Func); ok && m.Signature().Recv() != nil {
			switch name {
			case "PutUint16", "PutUint32", "PutUint64":
				addSlicePrefix(1, true)
			case "Uint16", "Uint32", "Uint64":
				addSlicePrefix(1, false)
			}
		} else {
			switch name {
			case "PutVarint", "PutUvarint":
				addSlicePrefix(0, true)
			case "Varint", "Uvarint":
				addSlicePrefix(0, false)
			}
		}
	case "encoding/hex":
		switch name {
		case "Encode", "Decode":
			addSlicePrefix(0, true)
			addSlicePrefix(1, false)
		case "EncodeToString":
			addSlice(0, false)
		}
	case "encoding/base64", "encoding/base32":
		if m, ok := callee.Object().(*types.Func); ok && recvName(m) == "Encoding" {
			switch name {
			case "Encode", "Decode":
				addSlicePrefix(1, true)
				addSlicePrefix(2, false)
			case "EncodeToString":
				addSlice(1, false)
			}
		}
	case "encoding/json":
		if m, ok := callee.Object().(*types.Func); ok {
			switch recvName(m) {
			case "Encoder":
				switch name {
				case "SetEscapeHTML", "SetIndent":
					addRecv(true)
				case "Encode":
					addRecv(false)
				}
			case "Decoder":
				switch name {
				case "Decode", "DisallowUnknownFields", "UseNumber", "More", "Token":
					addRecv(true)
				}
			}
		}
	case "compress/gzip":
		if m, ok := callee.Object().(*types.Func); ok {
			switch recvName(m) {
			case "Writer":
				switch name {
				case "Write", "Flush", "Close", "Reset":
					addRecv(true)
				}
			case "Reader":
				switch name {
				case "Read", "Reset":
					addRecv(true)
				}
			}
		}
	case "compress/zlib", "compress/flate":
		if m, ok := callee.Object().(*types.Func); ok && recvName(m) == "Writer" {
			switch name {
			case "Write", "Flush", "Close", "Reset":
				addRecv(true)
			}
		}
	case "hash/maphash":
		if m, ok := callee.Object().(*types.Func); ok && recvName(m) == "Hash" {
			switch name {
			case "Write", "WriteByte", "WriteString", "Reset", "SetSeed":
				addRecv(true)
			case "Sum", "Sum64", "Seed":
				// Pure once seeded; modeled as read to avoid false positives on seeded hashes.
				addRecv(false)
			}
		}
	case "crypto/sha3":
		if m, ok := callee.Object().(*types.Func); ok {
			switch recvName(m) {
			case "SHA3":
				switch name {
				case "Write", "UnmarshalBinary":
					addRecv(true)
					addSlice(1, false)
				case "Reset":
					addRecv(true)
				case "Sum", "Size", "BlockSize", "MarshalBinary", "AppendBinary", "Clone":
					// Pure once initialized via New*; modeled as read to avoid false positives on concurrent Sum/Clone.
					addRecv(false)
				}
			case "SHAKE":
				switch name {
				case "Write", "UnmarshalBinary":
					addRecv(true)
					addSlice(1, false)
				case "Read":
					addRecv(true)
					addSlice(1, true)
				case "Reset":
					addRecv(true)
				case "BlockSize", "MarshalBinary", "AppendBinary":
					addRecv(false)
				}
			}
		}
	case "bufio":
		if m, ok := callee.Object().(*types.Func); ok {
			switch recvName(m) {
			case "Reader":
				switch name {
				case "Read", "ReadByte", "ReadBytes", "ReadLine", "ReadRune", "ReadSlice", "ReadString",
					"Discard", "Peek", "Reset", "UnreadByte", "UnreadRune", "WriteTo":
					addRecv(true)
				case "Buffered", "Size":
					addRecv(false)
				}
			case "Writer":
				switch name {
				case "Write", "WriteByte", "WriteRune", "WriteString", "Flush", "Reset", "ReadFrom":
					addRecv(true)
				case "Available", "AvailableBuffer", "Buffered", "Size":
					addRecv(false)
				}
			case "Scanner":
				switch name {
				case "Scan", "Buffer", "Split":
					addRecv(true)
				case "Bytes", "Text", "Err":
					addRecv(false)
				}
			}
		}
	case "text/scanner":
		if m, ok := callee.Object().(*types.Func); ok && recvName(m) == "Scanner" {
			switch name {
			case "Init", "Scan", "Next":
				addRecv(true)
			case "Peek", "TokenText", "Pos":
				// Peek/TokenText may lazily initialize on first call after Init,
				// but subsequent calls are read-only; model as reads to avoid FPs.
				addRecv(false)
			}
		}
	case "mime/multipart":
		if m, ok := callee.Object().(*types.Func); ok {
			switch recvName(m) {
			case "Reader":
				switch name {
				case "NextPart", "NextRawPart", "ReadForm":
					addRecv(true)
				}
			case "Writer":
				switch name {
				case "CreatePart", "CreateFormFile", "CreateFormField", "WriteField", "Close":
					if l, ok := lc.Locate(common.Args[0]); ok {
						l.Path += ".lastpart"
						out = append(out, access{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: true})
					}
				case "SetBoundary":
					if l, ok := lc.Locate(common.Args[0]); ok {
						l.Path += ".boundary"
						out = append(out, access{at: instr, pos: instr.Pos(), loc: l, use: useMemory, write: true})
					}
				}
			}
		}
	case "archive/tar":
		if m, ok := callee.Object().(*types.Func); ok {
			switch recvName(m) {
			case "Reader":
				switch name {
				case "Next":
					addRecv(true)
				case "Read":
					addRecv(true)
					addSlicePrefix(1, true)
				}
			case "Writer":
				switch name {
				case "WriteHeader", "Flush", "Close", "AddFS":
					addRecv(true)
				case "Write":
					addRecv(true)
					addSlicePrefix(1, false)
				}
			}
		}
	case "archive/zip":
		if m, ok := callee.Object().(*types.Func); ok && recvName(m) == "Writer" {
			switch name {
			case "Create", "CreateHeader", "CreateRaw", "Copy", "SetOffset", "SetComment", "Flush", "Close", "AddFS", "RegisterCompressor":
				addRecv(true)
			}
		}
	case "encoding/csv":
		if m, ok := callee.Object().(*types.Func); ok {
			switch recvName(m) {
			case "Reader":
				switch name {
				case "Read", "ReadAll":
					addRecv(true)
				case "FieldPos", "InputOffset":
					addRecv(false)
				}
			case "Writer":
				switch name {
				case "Write":
					addRecv(true)
					addSlice(1, false)
				case "WriteAll":
					addRecv(true)
					addSlice(1, false)
				case "Flush":
					addRecv(true)
				case "Error":
					addRecv(false)
				}
			}
		}
	case "encoding/xml":
		if m, ok := callee.Object().(*types.Func); ok {
			switch recvName(m) {
			case "Decoder":
				switch name {
				case "Decode", "DecodeElement", "Token", "RawToken", "Skip":
					addRecv(true)
				case "InputOffset", "InputPos":
					addRecv(false)
				}
			case "Encoder":
				switch name {
				case "Encode", "EncodeElement", "EncodeToken", "Flush", "Close", "Indent":
					addRecv(true)
				}
			}
		}
	case "text/tabwriter":
		if m, ok := callee.Object().(*types.Func); ok && recvName(m) == "Writer" {
			switch name {
			case "Write":
				addRecv(true)
				addSlicePrefix(1, false)
			case "Init", "Flush":
				addRecv(true)
			}
		}
	case "math/rand", "math/rand/v2":
		if m, ok := callee.Object().(*types.Func); ok && recvName(m) == "Rand" {
			switch name {
			case "Int", "Intn", "IntN", "Int31", "Int31n", "Int32", "Int32N", "Int63", "Int63n", "Int64", "Int64N",
				"Uint", "UintN", "Uint32", "Uint32N", "Uint64", "Uint64N",
				"Float32", "Float64", "ExpFloat64", "NormFloat64", "Perm", "Read", "Seed", "Shuffle":
				addRecv(true)
			}
		}
	}
	return out
}

func isSlice(v ssa.Value) bool {
	_, ok := v.Type().Underlying().(*types.Slice)
	return ok
}

// sliceBackedHeapArg unwraps a heap.Interface MakeInterface argument if the
// concrete type is a slice or pointer to slice (which cannot hold an internal
// mutex).
func sliceBackedHeapArg(v ssa.Value) (ssa.Value, bool) {
	mi, ok := v.(*ssa.MakeInterface)
	if !ok {
		return nil, false
	}
	t := mi.X.Type().Underlying()
	if ptr, isPtr := t.(*types.Pointer); isPtr {
		t = ptr.Elem().Underlying()
	}
	if _, isSl := t.(*types.Slice); !isSl {
		return nil, false
	}
	return mi.X, true
}

// access returns the access that an instruction makes to a variable, a
// field, or the contents of a map.
func (c *checker) access(instr ssa.Instruction, ctx context) (a access, ok bool) {
	lc := c.locatorFor(ctx)
	a.at, a.pos, a.use = instr, instr.Pos(), useMemory
	switch x := instr.(type) {
	case *ssa.Store:
		if engine.IsSelfStore(x) {
			return a, false
		}
		a.write = true
		a.effect = report.RaceConsequence(x.Val.Type())
		a.loc, ok = lc.Locate(x.Addr)
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return a, false
		}
		a.effect = report.ReadConsequence(x)
		a.loc, ok = lc.Locate(x.X)
		if f, isField := x.X.(*ssa.FieldAddr); isField && !a.pos.IsValid() {
			a.pos = f.Pos()
		}
	case *ssa.MapUpdate:
		a.write, a.effect = true, report.ConsequenceCrash
		a.loc, ok = lc.Contents(x.Map)
	case *ssa.Lookup:
		if isMap(x.X) {
			// The runtime stops the program if it sees a race on a map.
			a.effect = report.ConsequenceCrash
			a.loc, ok = lc.Contents(x.X)
		}
	case *ssa.Convert:
		if basic, isBasic := x.Type().Underlying().(*types.Basic); isBasic && basic.Kind() == types.String && isSlice(x.X) {
			if l, located := lc.Locate(x.X); located {
				l.Path += "[*]"
				a.loc, ok = l, true
			}
		}
	case *ssa.Range:
		if isMap(x.X) {
			// The runtime stops the program if it sees a race on a map.
			a.effect = report.ConsequenceCrash
			a.loc, ok = lc.Contents(x.X)
		}
	case *ssa.Call:
		if b, isBuiltin := x.Call.Value.(*ssa.Builtin); isBuiltin {
			if len(x.Call.Args) == 0 {
				return a, false
			}
			arg := x.Call.Args[0]
			switch b.Name() {
			case "delete", "clear":
				a.write = true
			case "len":
			default:
				return a, false
			}
			if isMap(arg) {
				if a.write {
					a.effect = report.ConsequenceCrash
				}
				a.loc, ok = lc.Contents(arg)
			}
			return a, ok
		}
		callee := x.Call.StaticCallee()
		if callee == nil || callee.Object() == nil || callee.Object().Pkg() == nil ||
			callee.Object().Pkg().Path() != "sync/atomic" {
			return a, false
		}
		target := atomicTarget(&x.Call, callee)
		if target == nil {
			return a, false
		}
		a.atomic, a.write = true, !strings.HasPrefix(callee.Name(), "Load")
		a.loc, ok = lc.Locate(target)
	}
	return a, ok
}

// atomicTarget returns the target address of a sync/atomic function or method
// call, extracting the bound receiver from a MakeClosure when callee is a
// bound method wrapper.
func atomicTarget(common *ssa.CallCommon, callee *ssa.Function) ssa.Value {
	if strings.HasPrefix(callee.Synthetic, "bound method") {
		if mc, ok := common.Value.(*ssa.MakeClosure); ok && len(mc.Bindings) == 1 {
			return mc.Bindings[0]
		}
		return nil
	}
	if len(common.Args) > 0 {
		return common.Args[0]
	}
	return nil
}

func isMap(v ssa.Value) bool {
	_, ok := v.Type().Underlying().(*types.Map)
	return ok
}

// syncMapRangeFunc returns the callback of a call of (*sync.Map).Range.
func syncMapRangeFunc(call ssa.CallInstruction) (ssa.Value, bool) {
	common := call.Common()
	callee := common.StaticCallee()
	if callee == nil || len(common.Args) != 2 {
		return nil, false
	}
	m, ok := callee.Object().(*types.Func)
	if !ok || m.Pkg() == nil || m.Pkg().Path() != "sync" || recvName(m) != "Map" || m.Name() != "Range" {
		return nil, false
	}
	return common.Args[1], true
}

// onceFunc returns the *sync.Once receiver (or sync.OnceFunc/OnceValue/
// OnceValues call) and the callback of a once-guarded call.
func onceFunc(call ssa.CallInstruction) (once, fn ssa.Value, ok bool) {
	common := call.Common()
	if callee := common.StaticCallee(); callee != nil && len(common.Args) == 2 {
		if m, ok := callee.Object().(*types.Func); ok && m.Pkg() != nil &&
			m.Pkg().Path() == "sync" && recvName(m) == "Once" && m.Name() == "Do" {
			return common.Args[0], common.Args[1], true
		}
	}
	// Check calls to a function value created by sync.OnceFunc / OnceValue / OnceValues.
	if !common.IsInvoke() && len(common.Args) == 0 {
		if orig := resolveOnceWrapper(common.Value); orig != nil {
			return orig, orig.Call.Args[0], true
		}
	}
	return nil, nil, false
}

func resolveOnceWrapper(v ssa.Value) *ssa.Call {
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.Call:
			callee := x.Call.StaticCallee()
			if callee == nil || len(x.Call.Args) != 1 || callee.Signature.Recv() != nil {
				return nil
			}
			m, ok := callee.Object().(*types.Func)
			if !ok || m.Pkg() == nil || m.Pkg().Path() != "sync" {
				return nil
			}
			switch m.Name() {
			case "OnceFunc", "OnceValue", "OnceValues":
				return x
			}
			return nil
		case *ssa.ChangeType:
			v = x.X
		case *ssa.FreeVar:
			val, ok := engine.CapturedValue(x)
			if !ok {
				return nil
			}
			v = val
		case *ssa.UnOp:
			if isLoad(x) {
				if val, ok := engine.SoleValue(x.X); ok {
					v = val
					continue
				}
			}
			return nil
		default:
			return nil
		}
	}
	return nil
}

// alreadyOnce reports whether sync.Once.Do on loc has already run on every
// path reaching at.
func (s *summary) alreadyOnce(loc engine.Location, at ssa.Instruction) bool {
	for _, o := range s.onces {
		if o.loc.Same(loc) && engine.Dominates(o.at, at) {
			return true
		}
	}
	return false
}

// ranOnce is like alreadyOnce, for a sync.Once that can be nil or not known.
func (s *summary) ranOnce(once *engine.Location, at ssa.Instruction) bool {
	return once != nil && once.Root != nil && s.alreadyOnce(*once, at)
}

func isGoStatement(call ssa.CallInstruction) bool {
	_, ok := call.(*ssa.Go)
	return ok
}

// alwaysRuns reports whether instr runs on every returning path of s.
func (s *summary) alwaysRuns(instr ssa.Instruction) bool {
	rets := s.returns()
	if len(rets) == 0 {
		return false
	}
	for _, ret := range rets {
		if !engine.Dominates(instr, ret) {
			return false
		}
	}
	return true
}

// groupFunc returns the function that a call of WaitGroup.Go,
// errgroup.Group.Go, or singleflight.Group.DoChan runs in a new goroutine.
// It fails for a group that runs one goroutine at a time.
func groupFunc(call *ssa.Call) (ssa.Value, bool) {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return nil, false
	}
	m, ok := callee.Object().(*types.Func)
	if !ok || m.Pkg() == nil {
		return nil, false
	}
	switch {
	case len(call.Call.Args) == 2 && m.Name() == "Go" && m.Pkg().Path() == "sync" && recvName(m) == "WaitGroup":
		return call.Call.Args[1], true
	case len(call.Call.Args) == 2 && (m.Name() == "Go" || m.Name() == "TryGo") && isGroupMethod(m) && !hasLimitOne(call.Parent()):
		return call.Call.Args[1], true
	case len(call.Call.Args) == 3 && m.Name() == "DoChan" && m.Pkg().Path() == "golang.org/x/sync/singleflight" && recvName(m) == "Group":
		return call.Call.Args[2], true
	}
	return nil, false
}

// runParallelFunc returns the callback of a (*testing.B).RunParallel call.
func runParallelFunc(call *ssa.Call) (ssa.Value, bool) {
	if len(call.Call.Args) != 2 {
		return nil, false
	}
	m, _ := testMethod(call)
	if m == nil || m.Name() != "RunParallel" {
		return nil, false
	}
	return call.Call.Args[1], true
}

// httpHandlerFunc returns the handler function and mux receiver (nil for
// package-level DefaultServeMux) registered via http.HandleFunc,
// (*http.ServeMux).HandleFunc, http.Handle(..., http.HandlerFunc(fn)), or
// (*http.ServeMux).Handle(..., http.HandlerFunc(fn)) in non-test code.
// Test files are excluded because httptest servers often handle a single
// sequential request per test.
func (c *checker) httpHandlerFunc(call *ssa.Call) (ssa.Value, ssa.Value, bool) {
	if call.Call.IsInvoke() || strings.HasSuffix(c.pass.Fset.Position(call.Pos()).Filename, "_test.go") {
		return nil, nil, false
	}
	callee := call.Call.StaticCallee()
	if callee == nil {
		return nil, nil, false
	}
	m, ok := callee.Object().(*types.Func)
	if !ok || m.Pkg() == nil || m.Pkg().Path() != "net/http" {
		return nil, nil, false
	}
	recv := recvName(m)
	switch {
	case recv == "" && m.Name() == "HandleFunc" && len(call.Call.Args) == 2:
		return call.Call.Args[1], nil, true
	case recv == "ServeMux" && m.Name() == "HandleFunc" && len(call.Call.Args) == 3:
		mux := call.Call.Args[0]
		if localMux, ok := resolveLocalServeMux(mux); ok && !localMuxRunsConcurrently(localMux) {
			return nil, nil, false
		}
		if isDefaultServeMux(mux) {
			mux = nil
		}
		return call.Call.Args[2], mux, true
	case recv == "" && m.Name() == "Handle" && len(call.Call.Args) == 2:
		if fn := unwrapHTTPHandlerFunc(call.Call.Args[1]); fn != nil {
			return fn, nil, true
		}
	case recv == "ServeMux" && m.Name() == "Handle" && len(call.Call.Args) == 3:
		mux := call.Call.Args[0]
		if localMux, ok := resolveLocalServeMux(mux); ok && !localMuxRunsConcurrently(localMux) {
			return nil, nil, false
		}
		if fn := unwrapHTTPHandlerFunc(call.Call.Args[2]); fn != nil {
			if isDefaultServeMux(mux) {
				mux = nil
			}
			return fn, mux, true
		}
	}
	return nil, nil, false
}

// isDefaultServeMux reports whether v is a load of net/http.DefaultServeMux.
func isDefaultServeMux(v ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	g, ok := load.X.(*ssa.Global)
	return ok && g.Pkg != nil && g.Pkg.Pkg != nil &&
		g.Pkg.Pkg.Path() == "net/http" && g.Name() == "DefaultServeMux"
}

// resolveLocalServeMux returns the root SSA value representing a locally
// allocated ServeMux (either http.NewServeMux(), a local *http.ServeMux Alloc,
// or a local pointer-cell Alloc whose sole stored value is one of those, as
// created when a closure captures m — including loads via a *ssa.FreeVar).
func resolveLocalServeMux(v ssa.Value) (ssa.Value, bool) {
	if isDirectLocalServeMux(v) {
		return v, true
	}
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		var alloc *ssa.Alloc
		switch x := load.X.(type) {
		case *ssa.Alloc:
			alloc = x
		case *ssa.FreeVar:
			alloc = resolveFreeVarAlloc(x)
		}
		if alloc != nil {
			if sole, ok := engine.SoleValue(alloc); ok && isDirectLocalServeMux(sole) {
				return alloc, true
			}
		}
	}
	return nil, false
}

// resolveFreeVarAlloc traces a captured *ssa.FreeVar back through enclosing
// *ssa.MakeClosure bindings to a single outer *ssa.Alloc cell, or returns nil.
func resolveFreeVarAlloc(fv *ssa.FreeVar) *ssa.Alloc {
	for fv != nil {
		clFn := fv.Parent()
		if clFn == nil || clFn.Parent() == nil {
			return nil
		}
		fvIdx := slices.Index(clFn.FreeVars, fv)
		if fvIdx < 0 {
			return nil
		}
		outer := clFn.Parent()
		var binding ssa.Value
		for _, b := range outer.Blocks {
			for _, instr := range b.Instrs {
				mc, ok := instr.(*ssa.MakeClosure)
				if !ok || mc.Fn != clFn || fvIdx >= len(mc.Bindings) {
					continue
				}
				if binding != nil && binding != mc.Bindings[fvIdx] {
					return nil
				}
				binding = mc.Bindings[fvIdx]
			}
		}
		switch b := binding.(type) {
		case *ssa.Alloc:
			return b
		case *ssa.FreeVar:
			fv = b
		default:
			return nil
		}
	}
	return nil
}

func isDirectLocalServeMux(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Call:
		if x.Call.IsInvoke() {
			return false
		}
		callee := x.Call.StaticCallee()
		if callee == nil {
			return false
		}
		m, ok := callee.Object().(*types.Func)
		return ok && m.Pkg() != nil && m.Pkg().Path() == "net/http" && m.Name() == "NewServeMux"
	case *ssa.Alloc:
		ptr, ok := x.Type().(*types.Pointer)
		return ok && isNamed(ptr.Elem(), "net/http", "ServeMux")
	}
	return false
}

// localMuxRunsConcurrently reports whether a locally allocated ServeMux is
// published directly to concurrent HTTP serving (via Return, http.ListenAndServe*,
// http.Serve*, or storing into http.Server.Handler — including from a capturing
// closure or go statement) and has no unknown uses such as middleware wrappers
// (e.g. serialize(mux)) or local ServeHTTP calls/helpers.
func localMuxRunsConcurrently(root ssa.Value) bool {
	declFn := root.Parent()
	published := false
	seen := make(map[ssa.Value]bool)
	var checkRefs func(val ssa.Value) bool
	checkRefs = func(val ssa.Value) bool {
		if seen[val] {
			return true
		}
		seen[val] = true
		refs := val.Referrers()
		if refs == nil {
			return true
		}
		for _, r := range *refs {
			switch x := r.(type) {
			case *ssa.DebugRef:
				continue
			case *ssa.MakeInterface:
				if x.X != val {
					return false
				}
				if !checkRefs(x) {
					return false
				}
			case *ssa.UnOp:
				// Dereferencing a captured mux pointer cell (*ssa.Alloc or *ssa.FreeVar).
				if x.Op == token.MUL && x.X == val {
					if !checkRefs(x) {
						return false
					}
					continue
				}
				return false
			case *ssa.MakeClosure:
				// Follow the captured mux cell into the closure's FreeVar.
				fn, ok := x.Fn.(*ssa.Function)
				if !ok {
					return false
				}
				matched := false
				for i, b := range x.Bindings {
					if b == val && i < len(fn.FreeVars) {
						matched = true
						if !checkRefs(fn.FreeVars[i]) {
							return false
						}
					}
				}
				if !matched {
					return false
				}
			case *ssa.Return:
				// Only a return from the function declaring the mux publishes it;
				// a closure returning the mux to its enclosing function may still
				// serve a single request (e.g. get().ServeHTTP(w, r)).
				if x.Parent() != declFn {
					continue
				}
				published = true
			case *ssa.Store:
				// Allow the sole initialization store into the local cell root.
				if x.Addr == root {
					continue
				}
				if x.Val != val {
					return false
				}
				fa, ok := x.Addr.(*ssa.FieldAddr)
				if !ok {
					return false
				}
				ptr, ok := fa.X.Type().Underlying().(*types.Pointer)
				if !ok || !isNamed(ptr.Elem(), "net/http", "Server") {
					return false
				}
				st, ok := ptr.Elem().Underlying().(*types.Struct)
				if !ok || fa.Field >= st.NumFields() || st.Field(fa.Field).Name() != "Handler" {
					return false
				}
				published = true
			case ssa.CallInstruction:
				common := x.Common()
				if common.IsInvoke() {
					return false
				}
				sc := common.StaticCallee()
				if sc == nil {
					return false
				}
				sm, ok := sc.Object().(*types.Func)
				if !ok || sm.Pkg() == nil || sm.Pkg().Path() != "net/http" {
					return false
				}
				recv := recvName(sm)
				if recv == "ServeMux" && len(common.Args) > 0 && common.Args[0] == val {
					if _, isCall := x.(*ssa.Call); isCall {
						switch sm.Name() {
						case "Handle", "HandleFunc", "Handler":
							continue
						}
					}
					// ServeHTTP or non-direct ServeMux method: do not treat as concurrent.
					return false
				}
				if recv == "" {
					switch sm.Name() {
					case "ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS":
						published = true
						continue
					}
				}
				return false
			default:
				return false
			}
		}
		return true
	}
	if !checkRefs(root) {
		return false
	}
	return published
}

// unwrapHTTPHandlerFunc extracts fn from an http.Handler interface value
// constructed via http.HandlerFunc(fn).
func unwrapHTTPHandlerFunc(v ssa.Value) ssa.Value {
	if mi, ok := v.(*ssa.MakeInterface); ok {
		v = mi.X
	}
	if ct, ok := v.(*ssa.ChangeType); ok {
		if named, ok := ct.Type().(*types.Named); ok &&
			named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "net/http" &&
			named.Obj().Name() == "HandlerFunc" {
			return ct.X
		}
	}
	return nil
}

// parallelSubtestFunc returns the callback of a t.Run(name, fn) call whose
// callback unconditionally calls t.Parallel().
func (c *checker) parallelSubtestFunc(call *ssa.Call) (ssa.Value, bool) {
	if len(call.Call.Args) != 3 {
		return nil, false
	}
	m, _ := testMethod(call)
	if m == nil || m.Name() != "Run" {
		return nil, false
	}
	fn := functionValue(call.Call.Args[2])
	if fn == nil || !c.isLocal(fn) || c.unconditionalParallelCall(fn) == nil {
		return nil, false
	}
	return call.Call.Args[2], true
}

// unconditionalParallelCall returns the t.Parallel() call in a t.Run callback
// if it runs unconditionally on the subtest's own *testing.T parameter on
// every returning path (not inside an if or a loop).
func (c *checker) unconditionalParallelCall(fn *ssa.Function) *ssa.Call {
	if fn == nil || len(fn.Params) != 1 || len(fn.Blocks) == 0 {
		return nil
	}
	f := c.flow(fn)
	if f == nil {
		return nil
	}
	rets := f.returns()
	if len(rets) == 0 {
		return nil
	}
	tParam := fn.Params[0]
	isSubtestT := func(v ssa.Value) bool {
		if v == tParam {
			return true
		}
		if load, ok := v.(*ssa.UnOp); ok && isLoad(load) {
			if val, ok := engine.SoleValue(load.X); ok && val == tParam {
				return true
			}
		}
		return false
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			m, recv := testMethod(call)
			if m == nil || m.Name() != "Parallel" || !isSubtestT(recv) {
				continue
			}
			if hasGuards(call) {
				continue
			}
			domAll := true
			for _, ret := range rets {
				if !engine.Dominates(call, ret) {
					domAll = false
					break
				}
			}
			if domAll {
				return call
			}
		}
	}
	return nil
}

// hasLimitOne reports whether fn limits an errgroup.Group to one
// goroutine at a time.
func hasLimitOne(fn *ssa.Function) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || call.Call.StaticCallee() == nil || len(call.Call.Args) != 2 {
				continue
			}
			m, ok := call.Call.StaticCallee().Object().(*types.Func)
			if !ok || !isGroupMethod(m) || m.Name() != "SetLimit" {
				continue
			}
			k, ok := call.Call.Args[1].(*ssa.Const)
			if ok && k.Value != nil && constant.Compare(k.Value, token.EQL, constant.MakeInt64(1)) {
				return true
			}
		}
	}
	return false
}
