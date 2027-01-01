package races

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// callee returns the one function of the package that a call runs, or
// nil if the target is not certain.
func (c *checker) callee(call ssa.CallInstruction) *ssa.Function {
	if _, ok := call.Common().Value.(*ssa.Builtin); ok {
		return nil
	}
	if callee := c.prog.SoleCallee(call); callee != nil {
		if c.isLocal(callee) {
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
			ord = c.orders.function(target.fn)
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
			if c.outcomes != nil {
				a.steps = &accessStep{at: a.step(), loc: a.loc, inner: a.steps}
			}
			if recordBody {
				a.bodyAt = a.at
				a.calleeEnter = a.enter
				a.claimed = a.claimed.And(c.claims(a.at))
			}
			if !recordBody {
				a.claimed = a.claimed.And(c.claims(a.at).Weak()) // two goroutines can claim different objects
			}
			a.enter &= enter(a)
			a.release |= release(a)
			a.loc, a.at = loc, call
			a.open = a.open || open
			a.calls = prependCalls(via, a.calls)
			a.held, a.around = a.held.translated(move).union(held), a.around.renamed(move)
			a.once = movedOnce(a.once, guard, move)
			if !isGo && !isOnce && s.ranOnce(a.once, call) {
				continue
			}
			if added >= limit {
				s.markLocalTruncatedAccess(c, call.Pos())
				break
			}
			translateSplitOn(&a, move)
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
				accesses[i].claimed = accesses[i].claimed.And(claimed)
			}
			s.spawns = append(s.spawns, spawn{
				at: call, pos: g.pos, inner: g.steps(engine.Location{}), body: g.body, ctx: g.ctx, starts: everySignal, leaves: everySignal,
				quiet: g.quiet, how: g.how, once: movedOnce(g.once, nil, move),
				outer:    append(slices.Clone(g.outer), launch{fn: inner.fn, at: g.at}),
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
				pos: g.pos, inner: g.steps(engine.Location{}), body: g.body, ctx: g.ctx,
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
			first := len(s.accesses)
			s.accesses = threadInto(s.accesses, min(c.accessLimit(), rem), called, onlyCertain, whole, rest, callHeld, via, false)
			if hasOnce && c.keptOnce(call) {
				for i := range s.accesses[first:] {
					s.accesses[first+i].addOnce(onceLoc, true)
				}
			}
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
			at: call, pos: g.pos, inner: g.steps(engine.Location{}), body: g.body, ctx: g.ctx, starts: inner.freeAt(g.at) & g.starts, leaves: g.leaves & inner.leaves(g.at),
			always: g.always && inner.alwaysRuns(g.at),
			quiet:  g.quiet,
			how:    g.how, scope: scope, scoped: scoped, once: once,
			outer:    g.outer,
			accesses: thread(g.accesses, false, asIs, nothing, nil, nil, false),
		})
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
		a.held, a.around = a.held.translated(move).union(held[call]), a.around.renamed(move)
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
			a.held, a.around = a.held.translated(move), a.around.renamed(move)
			a.once = movedOnce(a.once, nil, move)
			translateSplitOn(&a, move)
			movedGuards(&a, move)
			c.noteSplit(&a, call)
			out = append(out, a)
		}
		if len(out) > 0 {
			scope, scoped := movedScope(g, move)
			s.spawns = append(s.spawns, spawn{
				at: call, pos: g.pos, inner: g.steps(engine.Location{}), body: g.body, ctx: g.ctx,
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
			sp.at, sp.deferred = instr, d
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
			return visible(l.Left(callee.fn), true)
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
		object := c.returnedObject(callee, i)
		if object == nil {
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
