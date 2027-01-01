package races

import (
	"cmp"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/report"
)

const (
	maxFactAccesses = 40
	maxFactSpawns   = 10
)

// skipFactPkg reports whether the analysis uses no facts of a package.
// The analysis has its own model of the synchronization packages.
func skipFactPkg(path string) bool {
	switch path {
	case "sync", "sync/atomic", "testing", "testing/synctest", "internal/synctest",
		"golang.org/x/sync/errgroup", "golang.org/x/sync/semaphore", "golang.org/x/sync/singleflight":
		return true
	}
	return strings.HasPrefix(path, "internal/") || strings.HasPrefix(path, "runtime/")
}

// onlyAccessFacts reports whether the analysis uses only the accesses of
// the facts of a package. The function isPurePackage tells the order of a
// call into such a package, and the facts tell which memory the call
// uses.
func onlyAccessFacts(path string) bool {
	return isPurePackage(path) && path != "net/url"
}

// pureRaceSummary is a shared read-only RaceSummary for exported functions
// with no synchronization, no exit, and no recorded accesses/spawns/callbacks.
var pureRaceSummary = &facts.RaceSummary{Through: uint16(everySignal)}

// isPureLeaf reports whether fn is an acyclic function that returns normally
// without any calls, goroutines, defers, channel operations, or memory
// loads/stores/lookups. Its RaceSummary is always pureRaceSummary.
func isPureLeaf(fn *ssa.Function) bool {
	if len(fn.Blocks) == 0 {
		return false
	}
	hasReturn := false
	for _, b := range fn.Blocks {
		instrs := b.Instrs
		if len(instrs) == 0 {
			return false
		}
		switch instrs[len(instrs)-1].(type) {
		case *ssa.Return:
			hasReturn = true
		case *ssa.If, *ssa.Jump:
			for _, succ := range b.Succs {
				if succ.Index <= b.Index {
					return false // back-edge or cycle
				}
			}
		default:
			return false
		}
		for _, instr := range instrs {
			switch x := instr.(type) {
			case *ssa.Call, *ssa.Go, *ssa.Defer, *ssa.Send, *ssa.Select,
				*ssa.Store, *ssa.MapUpdate, *ssa.Lookup, *ssa.Range, *ssa.Next, *ssa.Panic:
				return false
			case *ssa.UnOp:
				if x.Op == token.MUL || x.Op == token.ARROW {
					return false
				}
			case *ssa.Convert:
				if isSlice(x.X) {
					return false // string(b) reads slice elements
				}
			}
		}
	}
	return hasReturn
}

// exportFacts exports compact RaceSummary facts for exported functions and
// methods of the current package so callers in other packages can analyze
// cross-package synchronization and data races.
func (c *checker) exportFacts() {
	if skipFactPkg(c.pass.Pkg.Path()) {
		return
	}
	var accesses []facts.RaceAccess // memory that the functions share
	for _, fn := range c.prog.Funcs {
		if fn.Parent() != nil || len(fn.Blocks) == 0 || c.skip(fn.Pos()) {
			continue
		}
		obj, ok := fn.Object().(*types.Func)
		if !ok || obj == nil || obj.Pkg() != c.pass.Pkg || !obj.Exported() {
			continue
		}
		if fn.Name() == "init" || strings.HasPrefix(fn.Name(), "init#") {
			continue
		}
		if isPureLeaf(fn) {
			c.pass.ExportObjectFact(obj, pureRaceSummary)
			continue
		}
		ord := c.orders.function(fn)
		f := c.flow(fn)
		rs := facts.RaceSummary{
			Acquire: uint8(ord.acquire),
			Release: uint8(ord.release),
			Through: uint16(f.through()),
			Waits:   c.cfg.enabled(report.RuleUnrelatedWait) && slices.ContainsFunc(c.operations().Of(fn), engine.Signal.WaitsHere),
		}
		if idx, ok := c.poolWrappers[fn]; ok {
			rs.PoolPutParam = idx + 1
		}
		if s := c.summary(fn, nil); s != nil {
			rs.Ends = s.ends
			rs.TruncatedAccesses = s.localTruncatedAccesses || s.factTruncatedAccesses
			rs.TruncatedSpawns = s.localTruncatedSpawns || s.factTruncatedSpawns
			if len(s.accesses) > 0 || len(s.spawns) > 0 {
				retObjs := c.returnedObjects(s)
				accesses = accesses[:0]
				for _, a := range c.certain(s) {
					if ra, ok := encodeAccess(fn, retObjs, a, s.freeAt(a.at), s.afterAt(a.at)); ok {
						ra.Claimed = a.claimed.And(c.claims(a.at)).Wait != engine.NoWait
						if len(accesses) >= maxFactAccesses {
							rs.TruncatedAccesses = true
							break
						}
						accesses = append(accesses, ra)
					}
				}
				if len(accesses) > 0 {
					// The fact stays in memory for a long time, so it gets
					// no unused capacity.
					rs.Accesses = slices.Clone(accesses)
				}
				c.markCertainSpawns(s)
				for _, g := range s.spawns {
					// A function reports the races among the goroutines of
					// a starter with several. A caller cannot add to that.
					if g.uncertain || g.how.several() {
						continue
					}
					var spAccesses []facts.RaceAccess
					for _, a := range g.accesses {
						if (a.blind || len(a.guards) > 0) && a.use != useTestFatal {
							// A fact does not hold the guards, and the
							// importer can set the state. See decided.go.
							// A call of Fatal is wrong in each state.
							continue
						}
						if ra, ok := encodeAccess(fn, retObjs, a, everySignal, 0); ok {
							ra.Claimed = a.claimed.Wait != engine.NoWait
							if len(spAccesses) >= maxFactAccesses {
								rs.TruncatedAccesses = true
								break
							}
							spAccesses = append(spAccesses, ra)
						}
					}
					if len(spAccesses) == 0 {
						continue
					}
					if len(rs.Spawns) >= maxFactSpawns {
						rs.TruncatedSpawns = true
						break
					}
					var waits []int
					if g.starts == everySignal { // a wait in a callee has no name here
						waits = c.waitsForParams(fn, g.at)
					}
					rs.Spawns = append(rs.Spawns, facts.RaceSpawn{
						Starts:          uint16(s.freeAt(g.at) & g.starts),
						Waits:           waits,
						Leaves:          uint16(g.leaves & s.leaves(g.at)),
						ParallelSubtest: g.how == byParallelSubtest,
						Once:            encodeOnce(fn, retObjs, g.once),
						Accesses:        spAccesses,
					})
				}
			}
			for _, o := range s.onces {
				if once := encodeOnce(fn, nil, &o.loc); !once.Unknown && s.alwaysRuns(o.at) && !slices.Contains(rs.Onces, *once) {
					rs.Onces = append(rs.Onces, *once)
				}
			}
			if hasCallbackParam(fn) {
				rs.Callbacks = c.encodeCallbacks(s)
			}
		}
		if rs.Acquire == 0 && rs.Release == 0 && rs.Through == uint16(everySignal) && !rs.Ends &&
			rs.PoolPutParam == 0 && !rs.TruncatedAccesses && !rs.TruncatedSpawns &&
			len(rs.Accesses) == 0 && len(rs.Spawns) == 0 && len(rs.Onces) == 0 && len(rs.Callbacks) == 0 {
			c.pass.ExportObjectFact(obj, pureRaceSummary)
		} else {
			// Copy to a fresh variable so rs stays stack-allocated in the pure case above.
			rsCopy := rs
			c.pass.ExportObjectFact(obj, &rsCopy)
		}
	}
}

// exportPoolFacts exports RaceSummary facts carrying only PoolPutParam when
// a pool rule is enabled without goroutine race rules.
func (c *checker) exportPoolFacts() {
	if skipFactPkg(c.pass.Pkg.Path()) {
		return
	}
	for fn, idx := range c.poolWrappers {
		if fn.Parent() != nil || len(fn.Blocks) == 0 || c.skip(fn.Pos()) {
			continue
		}
		obj, ok := fn.Object().(*types.Func)
		if !ok || obj == nil || obj.Pkg() != c.pass.Pkg || !obj.Exported() {
			continue
		}
		rs := facts.RaceSummary{
			Through:      uint16(everySignal),
			PoolPutParam: idx + 1,
		}
		c.pass.ExportObjectFact(obj, &rs)
	}
}

// returnedObject returns the single object that every return of s returns
// (or nil) at result index i, or nil if no single object is returned.
func (c *checker) returnedObject(s *summary, i int) ssa.Value {
	var object ssa.Value
	for _, ret := range s.returns() {
		if i >= len(ret.Results) {
			return nil
		}
		if k, ok := ret.Results[i].(*ssa.Const); ok && k.Value == nil {
			continue
		}
		l, ok := c.locator().Locate(ret.Results[i])
		if !ok || l.Path != "" || (object != nil && object != l.Root) {
			return nil
		}
		object = l.Root
	}
	return object
}

// returnedObjects maps each object that every return of s returns (or nil)
// to its return-value index.
func (c *checker) returnedObjects(s *summary) map[ssa.Value]int {
	n := s.fn.Signature.Results().Len()
	if n == 0 {
		return nil
	}
	var out map[ssa.Value]int
	for i := range n {
		object := c.returnedObject(s, i)
		if object == nil {
			continue
		}
		if out == nil {
			out = make(map[ssa.Value]int)
		}
		out[object] = i
	}
	return out
}

// hasCallbackParam reports whether fn has at least one parameter that is a
// function or a struct (or pointer to struct) containing a function or
// type-parameter field. Only such functions can produce non-empty results
// from encodeCallbacks.
func hasCallbackParam(fn *ssa.Function) bool {
	for _, p := range fn.Params {
		switch u := p.Type().Underlying().(type) {
		case *types.Signature:
			return true
		case *types.Struct:
			if hasFuncField(u) {
				return true
			}
		case *types.Pointer:
			if st, ok := u.Elem().Underlying().(*types.Struct); ok && hasFuncField(st) {
				return true
			}
		}
	}
	return false
}

func hasFuncField(st *types.Struct) bool {
	for i := range st.NumFields() {
		ft := st.Field(i).Type()
		if _, ok := ft.Underlying().(*types.Signature); ok {
			return true
		}
		if _, ok := types.Unalias(ft).(*types.TypeParam); ok {
			return true
		}
	}
	return false
}

// encodeCallbacks finds function-typed parameters (or stable struct-field
// callbacks of parameters) of s.fn that s.fn invokes directly or starts in a
// new goroutine (directly or via a wrapper closure).
func (c *checker) encodeCallbacks(s *summary) []facts.RaceCallback {
	var out []facts.RaceCallback
	type cbSlot struct {
		idx   int
		field string
	}
	fieldSlot := func(p *ssa.Parameter, field int) (cbSlot, bool) {
		idx := slices.Index(s.fn.Params, p)
		if idx < 0 {
			return cbSlot{}, false
		}
		u := p.Type().Underlying()
		if ptr, ok := u.(*types.Pointer); ok {
			u = ptr.Elem().Underlying()
		}
		st, ok := u.(*types.Struct)
		if !ok {
			return cbSlot{}, false
		}
		f := st.Field(field)
		if _, isSig := f.Type().Underlying().(*types.Signature); !isSig {
			return cbSlot{}, false
		}
		return cbSlot{idx: idx, field: f.Name()}, true
	}
	paramSlot := func(v ssa.Value) (cbSlot, bool) {
		for range engine.MaxSteps {
			switch x := v.(type) {
			case *ssa.Parameter:
				if _, isSig := x.Type().Underlying().(*types.Signature); !isSig {
					return cbSlot{}, false
				}
				if idx := slices.Index(s.fn.Params, x); idx >= 0 {
					return cbSlot{idx: idx}, true
				}
				return cbSlot{}, false
			case *ssa.Field:
				p, ok := x.X.(*ssa.Parameter)
				if !ok {
					return cbSlot{}, false
				}
				return fieldSlot(p, x.Field)
			case *ssa.ChangeType:
				v = x.X
			case *ssa.UnOp:
				if !isLoad(x) {
					return cbSlot{}, false
				}
				if fa, ok := x.X.(*ssa.FieldAddr); ok {
					var p *ssa.Parameter
					if param, isParam := fa.X.(*ssa.Parameter); isParam && c.stable(fa) {
						p = param
					} else if val, sole := soleStructStore(fa.X); sole {
						if param, isParam := val.(*ssa.Parameter); isParam {
							p = param
						}
					}
					if p == nil {
						return cbSlot{}, false
					}
					return fieldSlot(p, fa.Field)
				}
				if val, ok := engine.SoleValue(x.X); ok {
					v = val
					continue
				}
				return cbSlot{}, false
			default:
				return cbSlot{}, false
			}
		}
		return cbSlot{}, false
	}
	// paramCalls finds the calls of captured function parameters (or
	// struct-field callbacks) in a local closure. It gives each one to found.
	paramCalls := func(mc *ssa.MakeClosure, found func(cbSlot, *ssa.Call)) {
		cl, ok := mc.Fn.(*ssa.Function)
		if !ok || !c.isLocal(cl) || len(cl.Blocks) == 0 {
			return
		}
		fvToSlot := make(map[*ssa.FreeVar]cbSlot)
		fvToParam := make(map[*ssa.FreeVar]int)
		for i, b := range mc.Bindings {
			if i >= len(cl.FreeVars) {
				continue
			}
			if slot, ok := paramSlot(b); ok {
				fvToSlot[cl.FreeVars[i]] = slot
				continue
			}
			if val, ok := engine.SoleValue(b); ok {
				if slot, ok := paramSlot(val); ok {
					fvToSlot[cl.FreeVars[i]] = slot
					continue
				}
				if p, ok := val.(*ssa.Parameter); ok && p.Parent() == s.fn {
					if idx := slices.Index(s.fn.Params, p); idx >= 0 {
						fvToParam[cl.FreeVars[i]] = idx
					}
				}
			} else if p, ok := b.(*ssa.Parameter); ok && p.Parent() == s.fn {
				if idx := slices.Index(s.fn.Params, p); idx >= 0 {
					fvToParam[cl.FreeVars[i]] = idx
				}
			}
		}
		if len(fvToSlot) == 0 && len(fvToParam) == 0 {
			return
		}
		for _, b := range cl.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || call.Call.IsInvoke() {
					continue
				}
				v := call.Call.Value
				if load, ok := v.(*ssa.UnOp); ok && isLoad(load) {
					if fa, ok := load.X.(*ssa.FieldAddr); ok && c.stable(fa) {
						base := fa.X
						if bl, ok := base.(*ssa.UnOp); ok && isLoad(bl) {
							base = bl.X
						}
						if fv, ok := base.(*ssa.FreeVar); ok {
							if idx, ok := fvToParam[fv]; ok {
								if f, ok := engine.FieldVar(fa); ok {
									found(cbSlot{idx: idx, field: f.Name()}, call)
									continue
								}
							}
						}
					}
					v = load.X
				}
				if fv, ok := v.(*ssa.FreeVar); ok {
					if slot, ok := fvToSlot[fv]; ok {
						found(slot, call)
					}
				}
			}
		}
	}
	// add records a callback that runs after the instructions path; see callbackNeeds.
	add := func(rcb facts.RaceCallback, path ...ssa.Instruction) {
		isSlot := func(v ssa.Value) bool {
			slot, ok := paramSlot(v)
			return ok && slot == cbSlot{rcb.ParamIdx, rcb.Field}
		}
		rcb.Needs, rcb.Conditional = c.callbackNeeds(s.fn, isSlot, path...)
		out = append(out, rcb)
	}
	// start records a callback that a new goroutine runs: fn is the callback, or a closure that calls it. end has the signals at the end of
	// the goroutine.
	start := func(instr ssa.Instruction, fn ssa.Value, end channel) {
		rcb := facts.RaceCallback{
			Async:  true,
			Starts: uint16(s.freeAt(instr)), Leaves: uint16(s.leaves(instr)),
			Enter: uint16(everySignal), Release: uint8(end),
		}
		if slot, ok := paramSlot(fn); ok {
			rcb.ParamIdx, rcb.Field = slot.idx, slot.field
			rcb.Waits = c.waitsForParams(s.fn, instr)
			add(rcb, instr)
			return
		}
		mc, ok := fn.(*ssa.MakeClosure)
		if !ok {
			return
		}
		paramCalls(mc, func(slot cbSlot, call *ssa.Call) {
			rcb := rcb
			rcb.ParamIdx, rcb.Field = slot.idx, slot.field
			body := c.flow(call.Parent())
			rcb.Enter = uint16(body.freeAt(call))
			rcb.Release |= uint8(body.afterAt(call))
			rcb.Waits = c.waitsForParams(s.fn, instr, call)
			locked := c.heldIn(call.Parent())[call]
			rcb.UnknownLock, rcb.UnknownExclusive = len(locked) > 0, locked.exclusive()
			add(rcb, instr, call)
		})
	}
	for _, b := range s.fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Go:
				start(x, x.Call.Value, byIdle)
			case *ssa.Call:
				if arg, ok := groupFunc(x); ok {
					start(x, arg, byIdle|byCancel|bySignal)
					continue
				}
				if !x.Call.IsInvoke() && !dependsOnState(x, c.stable) {
					if slot, ok := paramSlot(x.Call.Value); ok {
						locks, unknown := encodeLocks(s.fn, nil, c.heldIn(s.fn)[x])
						add(facts.RaceCallback{
							ParamIdx: slot.idx, Field: slot.field, Async: false,
							Enter: uint16(s.freeAt(x)), Release: uint8(s.afterAt(x)), Waits: c.waitsForParams(s.fn, x),
							Locks: locks, UnknownLock: len(unknown) > 0, UnknownExclusive: unknown.exclusive(),
						}, x)
					}
				}
			}
		}
	}
	return out
}

// waitsForParams returns the parameters of fn for which it waits before the instructions path. Each instruction of path is in the function
// that the one before it starts, and the first one is in fn. See facts.RaceCallback.
func (c *checker) waitsForParams(fn *ssa.Function, path ...ssa.Instruction) []int {
	var params []int
	for _, at := range path {
		if engine.AnyInstr(at.Parent(), func(instr ssa.Instruction) bool {
			if c.orders.of(instr).acquire&^byLock == 0 || !engine.MayPrecede(instr, at, nil) {
				return false
			}
			i := slices.Index(fn.Params, c.onlyWaitsFor(instr))
			if i < 0 || repeats(instr) || slices.Contains(params, i) {
				return true
			}
			params = append(params, i)
			return false
		}) {
			return nil
		}
	}
	return params
}

// repeats reports whether a loop can run instr again in one call of its function.
func repeats(instr ssa.Instruction) bool {
	return engine.BlockReaches(instr.Block(), func(b *ssa.BasicBlock) bool { return b == instr.Block() })
}

// onlyWaitsFor returns the channel, wait group, context, or sync.Once for which instr waits, or the callback that it calls, if it is a
// parameter and no code of the package can end the wait. If not, it returns nil.
func (c *checker) onlyWaitsFor(instr ssa.Instruction) *ssa.Parameter {
	switch x := instr.(type) {
	case *ssa.UnOp:
		if x.Op != token.ARROW || x.CommaOk {
			return nil // the value of ok can decide if the callback runs
		}
		if isContextDone(x.X) {
			p, _ := engine.Origin(x.X.(*ssa.Call).Call.Value).(*ssa.Parameter)
			return p
		}
		if p, ok := engine.Origin(x.X).(*ssa.Parameter); ok {
			if sends, known := c.senders(p); known && len(sends) == 0 {
				return p
			}
		}
	case *ssa.Call:
		if group := waitedGroup(x); group != nil {
			if p, ok := engine.Origin(group).(*ssa.Parameter); ok {
				if users, known := c.signalers(p); known && len(users) == 0 {
					return p
				}
			}
			return nil
		}
		if once, fn, ok := onceFunc(x); ok {
			p, ok := once.(*ssa.Parameter)
			if ok && onlyUsedBy(p, x) && c.neverStops(fn) {
				return p
			}
			return nil
		}
		if !x.Call.IsInvoke() {
			p, _ := engine.Origin(x.Call.Value).(*ssa.Parameter)
			return p
		}
	}
	return nil
}

// onlyUsedBy reports whether user is the only instruction that uses v.
func onlyUsedBy(v ssa.Value, user ssa.Instruction) bool {
	return v.Referrers() != nil && !slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		_, debug := ref.(*ssa.DebugRef)
		return !debug && ref != user
	})
}

// neverStops reports whether fn is a function of the package that returns without a wait.
func (c *checker) neverStops(fn ssa.Value) bool {
	body := engine.FuncValue(fn)
	if body == nil || !c.isLocal(body) || len(body.Blocks) == 0 {
		return false
	}
	f := c.flow(body)
	return f != nil && f.through() == everySignal
}

func encodeAccess(fn *ssa.Function, retObjs map[ssa.Value]int, a access, enter signals, release channel) (facts.RaceAccess, bool) {
	if a.use == useWaitGroupDone {
		return facts.RaceAccess{}, false
	}
	var idx int
	var isResult bool
	if p, ok := a.loc.Root.(*ssa.Parameter); ok && p.Parent() == fn {
		idx = slices.Index(fn.Params, p)
		if idx < 0 {
			return facts.RaceAccess{}, false
		}
	} else if ridx, ok := retObjs[a.loc.Root]; ok {
		idx, isResult = ridx, true
	} else {
		return facts.RaceAccess{}, false
	}
	ra := facts.RaceAccess{
		AppendLen: a.appendLen,
		ParamIdx:  idx,
		IsResult:  isResult,
		Path:      a.loc.Path,
		Use:       uint8(a.use),
		Write:     a.write,
		Atomic:    a.atomic,
		Enter:     uint16(a.enter & enter),
		Release:   uint8(a.release | release),
		Maybe:     a.maybe,
		Split:     a.split || len(a.splitOn) > 0,
		Once:      encodeOnce(fn, retObjs, a.once),
		Beside:    a.beside,
		Effect:    a.effect,
		Open:      a.open,
	}
	locks, unknown := encodeLocks(fn, retObjs, a.held.union(a.around))
	ra.Locks = locks
	for id := range unknown {
		ra.PossibleLock = ra.PossibleLock || id.possible
		ra.UnknownLock = ra.UnknownLock || !id.possible
	}
	return ra, true
}

// encodeLocks returns the form of held for a fact of fn. unknown has the locks that a caller cannot name.
func encodeLocks(fn *ssa.Function, retObjs map[ssa.Value]int, held heldLocks) (locks []facts.RaceLock, unknown heldLocks) {
	for id, excl := range held {
		if lp, ok := id.root.(*ssa.Parameter); ok && lp.Parent() == fn {
			locks = append(locks, facts.RaceLock{ParamIdx: slices.Index(fn.Params, lp), Path: id.path, Exclusive: excl, Possible: id.possible})
		} else if ridx, ok := retObjs[id.root]; ok {
			locks = append(locks, facts.RaceLock{ParamIdx: ridx, IsResult: true, Path: id.path, Exclusive: excl, Possible: id.possible})
		} else {
			unknown = unknown.union(heldLocks{id: excl})
		}
	}
	root := func(l facts.RaceLock) int {
		if l.IsResult {
			return -1 - l.ParamIdx
		}
		return l.ParamIdx
	}
	slices.SortFunc(locks, func(a, b facts.RaceLock) int {
		return cmp.Or(cmp.Compare(root(a), root(b)), strings.Compare(a.Path, b.Path), comparePossible(a, b))
	})
	return locks, unknown
}

// comparePossible puts a lock that is sure before the same lock that is only possible.
func comparePossible(a, b facts.RaceLock) int {
	switch {
	case a.Possible == b.Possible:
		return 0
	case b.Possible:
		return -1
	}
	return 1
}

// encodeOnce returns the form of a sync.Once for a fact of fn.
func encodeOnce(fn *ssa.Function, retObjs map[ssa.Value]int, once *engine.Location) *facts.RaceOnce {
	if once == nil {
		return nil
	}
	if p, ok := once.Root.(*ssa.Parameter); ok && p.Parent() == fn {
		if idx := slices.Index(fn.Params, p); idx >= 0 {
			return &facts.RaceOnce{ParamIdx: idx, Path: once.Path}
		}
	} else if idx, ok := retObjs[once.Root]; ok && once.Root != nil {
		return &facts.RaceOnce{ParamIdx: idx, IsResult: true, Path: once.Path}
	}
	return &facts.RaceOnce{Unknown: true}
}

// lookupFact returns the fact of a function of another package. It has
// no result for a package of onlyAccessFacts.
func (c *checker) lookupFact(fn *ssa.Function) (*facts.RaceSummary, bool) {
	return c.orders.lookupFact(fn, false)
}

// accessFact is as lookupFact, but it also has a result for a package of
// onlyAccessFacts. That result contains only accesses.
func (c *checker) accessFact(fn *ssa.Function) (*facts.RaceSummary, bool) {
	return c.orders.lookupFact(fn, true)
}

func (o *orders) lookupFact(fn *ssa.Function, accesses bool) (*facts.RaceSummary, bool) {
	if fn == nil || o.pass == nil {
		return nil, false
	}
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj == nil || obj.Pkg() == nil || obj.Pkg() == o.pass.Pkg || skipFactPkg(obj.Pkg().Path()) {
		return nil, false
	}
	accessOnly := onlyAccessFacts(obj.Pkg().Path())
	if accessOnly && !accesses {
		return nil, false
	}
	if cached, seen := o.foreignFacts[obj]; seen {
		return cached, cached != nil
	}
	var rs facts.RaceSummary
	var res *facts.RaceSummary
	if o.pass.ImportObjectFact(obj, &rs) {
		if accessOnly {
			rs = facts.RaceSummary{
				Through:           uint16(everySignal),
				TruncatedAccesses: rs.TruncatedAccesses,
				Accesses:          rs.Accesses,
			}
		}
		res = &rs
	}
	if o.foreignFacts == nil {
		o.foreignFacts = make(map[*types.Func]*facts.RaceSummary)
	}
	o.foreignFacts[obj] = res
	return res, res != nil
}

// importForeignFact imports a cross-package RaceSummary fact for call into s.
func (c *checker) importForeignFact(s *summary, call ssa.CallInstruction, held map[ssa.Instruction]heldLocks) {
	common := call.Common()
	callee := common.StaticCallee()
	args := common.Args
	if callee == nil && common.IsInvoke() {
		if sc := c.prog.SoleCallee(call); sc != nil {
			callee = sc
			args = append([]ssa.Value{common.Value}, args...)
		}
	}
	rs, ok := c.accessFact(callee)
	if !ok {
		return
	}
	if rs.TruncatedAccesses {
		s.factTruncatedAccesses = true
		c.meter.truncatedFact(call.Pos())
	}
	if rs.TruncatedSpawns {
		s.factTruncatedSpawns = true
		c.meter.truncatedFact(call.Pos())
	}
	_, isGo := call.(*ssa.Go)
	_, isDefer := call.(*ssa.Defer)
	ras := rs.Accesses
	if !isGo && rs.Ends {
		var fatals []facts.RaceAccess
		for _, ra := range rs.Accesses {
			if use(ra.Use) == useTestFatal {
				fatals = append(fatals, ra)
			}
		}
		if len(fatals) == 0 {
			return
		}
		ras = fatals
	}
	if !isGo && len(ras) == 0 && len(rs.Spawns) == 0 && len(rs.Onces) == 0 && len(rs.Callbacks) == 0 {
		return
	}
	lc := c.locatorFor(s.ctx)
	nResults := callee.Signature.Results().Len()
	resVal := func(ridx int) ssa.Value {
		cc, ok := call.(*ssa.Call)
		if !ok || ridx < 0 || ridx >= nResults {
			return nil
		}
		if nResults == 1 {
			return cc
		}
		if cc.Referrers() == nil {
			return nil
		}
		for _, ref := range *cc.Referrers() {
			if x, ok := ref.(*ssa.Extract); ok && x.Index == ridx {
				return x
			}
		}
		return nil
	}
	rootVal := func(idx int, isResult bool) ssa.Value {
		if isResult {
			return resVal(idx)
		}
		if idx < 0 || idx >= len(args) {
			return nil
		}
		return args[idx]
	}
	decodeOnce := func(once *facts.RaceOnce) *engine.Location {
		if once == nil {
			return nil
		}
		if !once.Unknown {
			if v := rootVal(once.ParamIdx, once.IsResult); v != nil {
				if loc, ok := lc.Rebase(engine.Location{Path: once.Path}, v); ok {
					return &loc
				}
			}
		}
		return unknownOnce
	}
	decodeLocks := func(locks []facts.RaceLock) heldLocks {
		var held heldLocks
		for _, rl := range locks {
			id := unknownLock
			if lv := rootVal(rl.ParamIdx, rl.IsResult); lv != nil {
				if loc, ok := lc.Rebase(engine.Location{Path: rl.Path}, lv); ok {
					id = newLockID(loc)
				}
			}
			id.possible = rl.Possible
			held = held.union(heldLocks{id: rl.Exclusive})
		}
		return held
	}
	callSplit := c.blockSplit(call.Block())
	open := !c.prog.KnowsCallees(call)
	decodeInto := func(dst []access, limit int, ras []facts.RaceAccess, callHeld heldLocks, extraRelease channel) []access {
		if len(ras) == 0 {
			return dst
		}
		added := 0
		for _, ra := range ras {
			v := rootVal(ra.ParamIdx, ra.IsResult)
			if v == nil {
				continue
			}
			loc, ok := lc.Rebase(engine.Location{Path: ra.Path}, v)
			if !ok {
				continue
			}
			once := decodeOnce(ra.Once)
			if !isGo && s.ranOnce(once, call) {
				continue
			}
			if added >= limit {
				s.markLocalTruncatedAccess(c, call.Pos())
				break
			}
			aHeld := callHeld.union(decodeLocks(ra.Locks))
			if ra.UnknownLock {
				aHeld = aHeld.union(heldLocks{unknownLock: true})
			}
			if ra.PossibleLock {
				aHeld = aHeld.union(heldLocks{{possible: true}: true})
			}
			a := access{
				at:        call,
				pos:       call.Pos(),
				loc:       loc,
				use:       use(ra.Use),
				appendLen: ra.AppendLen,
				write:     ra.Write,
				atomic:    ra.Atomic,
				held:      aHeld,
				enter:     signals(ra.Enter),
				release:   channel(ra.Release) | extraRelease,
				maybe:     ra.Maybe,
				split:     ra.Split,
				once:      once,
				beside:    ra.Beside,
				effect:    ra.Effect,
				open:      ra.Open || open,
			}
			if ra.Claimed {
				a.claimed = engine.Turn{Wait: engine.MayWait}
			}
			if a.maybe {
				a.steps = &accessStep{}
			}
			applyBlockSplit(&a, callSplit)
			dst = append(dst, a)
			added++
		}
		return dst
	}
	decode := func(ras []facts.RaceAccess, extraRelease channel) []access {
		return decodeInto(nil, c.accessLimit(), ras, nil, extraRelease)
	}
	// argsOf returns the arguments for the parameters that a fact names.
	argsOf := func(params []int) (out []ssa.Value) {
		for _, i := range params {
			if i < len(args) {
				out = append(out, args[i])
			}
		}
		return out
	}
	addSpawns := func() {
		for _, g := range rs.Spawns {
			if len(s.spawns) >= c.spawnLimit() {
				s.markLocalTruncatedSpawn(c, call.Pos())
				break
			}
			if ga := decode(g.Accesses, 0); len(ga) > 0 {
				starts, leaves := signals(g.Starts), signals(g.Leaves)
				var outer []launch
				if isGo {
					if starts != everySignal { // the goroutine of call waits before it starts this one
						outer = []launch{{library: &libraryOrder{enter: starts, waits: argsOf(g.Waits)}}}
						for i := range ga {
							ga[i].calleeEnter = ga[i].enter
							ga[i].enter &= starts
						}
					}
					starts, leaves = everySignal, everySignal
				}
				s.spawns = append(s.spawns, spawn{
					at: call, pos: call.Pos(), starts: starts, leaves: leaves, outer: outer,
					how:      factStarter(g),
					once:     decodeOnce(g.Once),
					accesses: ga,
				})
			}
		}
	}
	// Import callbacks passed to the foreign function.
	if !rs.Ends || isGo {
		for _, rcb := range rs.Callbacks {
			if rcb.ParamIdx < 0 || rcb.ParamIdx >= len(args) {
				continue
			}
			asked, given := c.asksFor(rcb.Needs, args, call)
			if asked == asksNot {
				continue
			}
			uncertain := rcb.Conditional || asked == asksMaybe
			cbVal := args[rcb.ParamIdx]
			if rcb.Field != "" {
				var ok bool
				cbVal, ok = c.resolveStructFieldCallbackArg(call, cbVal, rcb.Field, s.ctx)
				if !ok {
					continue
				}
			}
			t, ok := c.target(call, cbVal, nil, s.ctx)
			if !ok {
				continue
			}
			inner := c.summary(t.fn, t.ctx)
			if inner == nil {
				continue
			}
			s.inheritTruncation(inner)
			move := c.translator(s, call, inner, t)
			async := rcb.Async || isGo
			library := libraryOrder{enter: signals(rcb.Enter), release: channel(rcb.Release), waits: argsOf(rcb.Waits)}
			if len(rcb.Locks) > 0 || rcb.UnknownLock {
				library.release &^= byLock // the lock is for the callback, and not a signal; see relevant
			}
			starts, leaves := everySignal, everySignal
			if rcb.Async && isGo {
				library.enter &= signals(rcb.Starts) // the first goroutine waits before it starts the second one
			} else if rcb.Async {
				starts, leaves = signals(rcb.Starts), signals(rcb.Leaves)
			}
			var srcAccesses []access
			if async {
				srcAccesses = c.withGuards(inner, inner.accesses, call)
			} else {
				srcAccesses = c.certain(inner)
			}
			var cbAccesses []access
			for _, a := range srcAccesses {
				if uncertain && (a.use == useTest || a.use == useTestFatal) {
					continue
				}
				a.uncertain = false
				loc, ok := move(a.loc)
				if !ok {
					continue
				}
				if uncertain {
					a.maybe, a.steps = true, &accessStep{inner: a.steps}
				}
				if !c.cfg.FactsOnly {
					for _, v := range given {
						a.steps = &accessStep{given: v, to: call, inner: a.steps}
					}
				}
				a.once = movedOnce(a.once, nil, move)
				if !async && s.ranOnce(a.once, call) {
					continue
				}
				if len(cbAccesses) >= c.accessLimit() {
					s.markLocalTruncatedAccess(c, call.Pos())
					break
				}
				origAt := a.at
				origEnter := a.enter
				a.loc, a.at = loc, call
				a.enter &= inner.freeAt(origAt) & library.enter
				a.release |= inner.afterAt(origAt) | library.release
				a.inLibrary = a.inLibrary || library.orders()
				a.held = a.held.translated(move)
				if async {
					a.bodyAt = origAt
					a.claimed = a.claimed.And(c.claims(origAt))
					a.calleeEnter = origEnter
					a.release |= byIdle
				} else {
					a.held = a.held.union(held[call])
				}
				a.around = a.around.renamed(move).union(decodeLocks(rcb.Locks))
				if rcb.UnknownLock {
					a.around = a.around.union(heldLocks{unknownLock: rcb.UnknownExclusive})
				}
				if a.under == nil && len(a.around) > 0 {
					a.under = callee
				}
				translateSplitOn(&a, move)
				movedGuards(&a, move)
				c.noteSplit(&a, call)
				cbAccesses = append(cbAccesses, a)
			}
			if len(cbAccesses) == 0 {
				continue
			}
			if async {
				if len(s.spawns) < c.spawnLimit() {
					var outer []launch
					if library.orders() {
						outer = []launch{{fn: t.fn, library: &library}}
					}
					s.spawns = append(s.spawns, spawn{
						at: call, pos: call.Pos(), body: t.fn, ctx: t.ctx,
						starts: starts, leaves: leaves, outer: outer,
						accesses: cbAccesses,
					})
				} else {
					s.markLocalTruncatedSpawn(c, call.Pos())
				}
			} else if isDefer {
				s.addAtEnd(c, call.(*ssa.Defer), cbAccesses, held)
			} else {
				for _, a := range cbAccesses {
					s.add(c, a)
				}
			}
		}
	}
	if isGo {
		accesses := decode(rs.Accesses, byIdle)
		if len(accesses) > 0 {
			s.spawns = append(s.spawns, spawn{
				at: call, pos: call.Pos(), starts: everySignal, leaves: everySignal,
				accesses: accesses,
			})
		}
		addSpawns()
		return
	}
	if isDefer {
		s.addAtEnd(c, call.(*ssa.Defer), decode(ras, 0), held)
		return
	}
	s.accesses = decodeInto(s.accesses, 5*c.accessLimit()-len(s.accesses), ras, held[call], 0)
	if rs.Ends {
		return
	}
	if !open {
		for _, o := range rs.Onces {
			if once := decodeOnce(&o); once.Root != nil {
				s.onces = append(s.onces, onceCall{at: call, loc: *once})
			}
		}
	}
	addSpawns()
}

// resolveStructFieldCallbackArg resolves a callback stored in field of arg
// (either a pointer to a local struct alloc, a loaded value-struct complit,
// or a parameter whose field is bound in ctx), verifying that the field store
// dominates call and that the local struct does not escape to other code.
func (c *checker) resolveStructFieldCallbackArg(call ssa.CallInstruction, arg ssa.Value, field string, ctx context) (ssa.Value, bool) {
	checkAlloc := func(alloc *ssa.Alloc, directLoad *ssa.UnOp) (ssa.Value, bool) {
		if alloc.Referrers() == nil {
			return nil, false
		}
		_, st, ok := engine.SoleFieldStore(alloc, field)
		if !ok || !engine.Dominates(st, call) {
			return nil, false
		}
		for _, ref := range *alloc.Referrers() {
			switch r := ref.(type) {
			case *ssa.FieldAddr, *ssa.DebugRef:
			case *ssa.UnOp:
				if !isLoad(r) {
					return nil, false
				}
				if directLoad != nil && r == directLoad {
					continue
				}
			case *ssa.Store:
				if r.Addr == alloc {
					if k, ok := r.Val.(*ssa.Const); ok && k.Value == nil {
						continue
					}
				}
				return nil, false
			default:
				if ref == call {
					continue
				}
				return nil, false
			}
		}
		return st.Val, true
	}
	v := arg
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.Alloc:
			return checkAlloc(x, nil)
		case *ssa.Parameter:
			if cb, ok := ctx[ctxKey{param: x, field: field}]; ok && cb.fn != nil {
				if cb.closure != nil {
					return cb.closure, true
				}
				return cb.fn, true
			}
			return nil, false
		case *ssa.ChangeType:
			v = x.X
		case *ssa.UnOp:
			if isLoad(x) {
				if alloc, ok := x.X.(*ssa.Alloc); ok {
					return checkAlloc(alloc, x)
				}
				if val, ok := engine.SoleValue(x.X); ok {
					v = val
					continue
				}
			}
			return nil, false
		default:
			return nil, false
		}
	}
	return nil, false
}

// foreignHasSpawns reports whether a call targets a foreign function whose
// exported RaceSummary starts goroutines.
func (c *checker) foreignHasSpawns(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if callee == nil {
		callee = c.prog.SoleCallee(call)
	}
	rs, ok := c.lookupFact(callee)
	if !ok {
		return false
	}
	if len(rs.Spawns) > 0 {
		return true
	}
	for _, cb := range rs.Callbacks {
		if cb.Async {
			return true
		}
	}
	return false
}

// foreignFact returns the exported RaceSummary of a foreign function, if available.
func (o *orders) foreignFact(fn *ssa.Function) (facts.RaceSummary, bool) {
	if rs, ok := o.lookupFact(fn, false); ok {
		return *rs, true
	}
	return facts.RaceSummary{}, false
}

var _ = token.NoPos

// factStarter returns the starter of a goroutine of a fact.
func factStarter(g facts.RaceSpawn) starter {
	if g.ParallelSubtest {
		return byParallelSubtest
	}
	return byGoStatement
}
