package races

import (
	"go/token"
	"go/types"
	"maps"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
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
	// access, and calleeEnter is its enter mask inside bodyAt. It also has
	// the event that starts the goroutine, see context.AfterFunc.
	bodyAt ssa.Instruction
	calls  []token.Pos // the calls that lead to the access, outermost first
	loc    engine.Location
	// limit is the rule of a library that the access must obey, or nil. See
	// exclusive.go.
	limit *engine.Limit
	// once is the sync.Once that guards the access, if it comes from
	// (*sync.Once).Do. Nil for the common non-Once case. See synconce.go.
	once *engine.Location
	// beside has the sync.Once values in the struct of the memory that order the access. A caller does not have to translate the names:
	// the same memory is always beside the same sync.Once.
	beside []facts.OnceBeside
	// An access that runs only if a value equals a constant can be the
	// share of one goroutine among several. splitOn lists the variables
	// that hold such values. split is true if a value has no location.
	splitOn []engine.Location
	// guards holds the memory that decides whether an access of a
	// goroutine runs. blind is true if the analysis cannot name all of
	// that memory. See decided.go.
	guards []engine.Location
	blind  bool
	// steps lead to the access in the called functions, or are nil. They do not tell about the function that is summarized.
	steps *accessStep
	// nested is true for a conditional access of a callee that a wrapper
	// keeps; see wrapper.go. Its instruction is the call, which tells
	// nothing about the condition.
	nested bool
	held   heldLocks // the locks that can be held
	// under is a function of a different package that runs the access in a callback with the locks around, or nil. The locks are not in
	// held: the callers of under can have different objects.
	under  *ssa.Function
	around heldLocks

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
	// inLibrary is true if the access is in a callback of a function of a different package that possibly waits before the callback or
	// signals after it. The names of these objects are not known.
	inLibrary bool
	// maybe is true if the access runs only under a condition.
	maybe bool
	// claimed tells whether at most one of the goroutines that run the same
	// code makes the access; see checker.claims.
	claimed engine.Turn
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
	// deferred is the defer statement of the summarized function that starts the goroutine at its end, or nil.
	deferred *ssa.Defer
	// inner has the steps to the start in the called functions, or is nil. They do not tell about the function that is summarized.
	inner *accessStep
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

// launch is an instruction of fn that starts a goroutine. If library is not nil, it is a function of a different package that calls fn in
// the goroutine, and at is nil. If fn is nil too, the function starts the goroutine itself, and no function of the package runs in it.
type launch struct {
	fn      *ssa.Function
	at      ssa.Instruction
	library *libraryOrder
}

// libraryOrder is what a function of a different package does before and after it calls a callback, or before it starts a goroutine.
type libraryOrder struct {
	// enter has the channel sets that it can avoid before the callback, and release has the channels on which it can signal after it.
	enter   signals
	release channel
	// waits has the channels, wait groups, and contexts for which it waits before the callback. It is nil if they are not all known.
	waits []ssa.Value
}

// orders reports whether the function possibly waits before the callback or signals after it.
func (l *libraryOrder) orders() bool { return l.enter != everySignal || l.release&^byIdle != 0 }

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
		if engine.Excluded(b) {
			continue
		}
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
	s.addOnces()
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
				if endsGoroutine(call) {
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
		if c.prog.NeverReturns(x) {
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
		if calledPackage(&call.Call) == "internal/poll" {
			return everySignal // a file on a disk gives no wait; see openWaits
		}
		if callee := c.callee(call); callee != nil && len(callee.Blocks) > 0 {
			f := c.flow(callee)
			if f == nil {
				return without(acquire)
			}
			return passesCall(f.through(), callee.Signature)
		}
		if callee := call.Call.StaticCallee(); callee != nil {
			if rs, ok := c.lookupFact(callee); ok {
				return passesCall(signals(rs.Through), callee.Signature)
			}
		}
	}
	return without(acquire)
}

// passesCall adjusts the signals that pass through a call whose callee has no
// results: the callee can take a lock, but it does not tell the caller what it
// saw under the lock, so the caller does not know more than before.
func passesCall(out signals, sig *types.Signature) signals {
	if sig.Results().Len() != 0 {
		return out
	}
	for m := channel(0); m < channelSets; m++ {
		if out.has(m &^ byLock) {
			out |= 1 << m
		}
	}
	return out
}

func (s *summary) add(c *checker, a access) {
	if len(s.accesses) < 5*c.accessLimit() {
		s.accesses = append(s.accesses, a)
		return
	}
	s.markLocalTruncatedAccess(c, a.pos)
}

// syncMapRangeFunc returns the callback of a call of (*sync.Map).Range.
func syncMapRangeFunc(call ssa.CallInstruction) (ssa.Value, bool) {
	common := call.Common()
	if len(common.Args) != 2 || !engine.FuncIs(engine.CalleeOf(common), "(*sync.Map).Range") {
		return nil, false
	}
	return common.Args[1], true
}
