package locks

import (
	"cmp"
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// maxTaken is the largest number of takenLock entries that the analysis follows
// out of one function to its callers.
const maxTaken = 32

// lockOrder is a place where a function gets one lock while it holds another
// one. The function takes the second lock itself, or a function that it calls
// does.
type lockOrder struct {
	from, to         ownedLock
	fromKey, toKey   engine.LockKey
	fromMode, toMode facts.LockMode
	paramIdx         int // >= 0 when both locks are fields of the same parameter; -1 otherwise
	// gates holds the other locks that are possibly held at the same time. Two
	// orders with a common gate cannot run at the same time.
	gates map[string]facts.LockMode
	fn    *ssa.Function
	instr ssa.Instruction
	// callee is the function that instr calls and that takes the second lock,
	// at position taken. It is nil if instr itself takes the lock.
	callee *ssa.Function
	taken  token.Pos
}

// ownedLock names a mutex by the struct type that contains it. Thus a lock has one
// name in the methods of its own type and in code that reaches it through a field.
type ownedLock struct{ id, name string }

// takenLock is a lock that a function takes, itself or in a function that it
// calls. key is in the frame of the function. It can also be a signal that the
// function waits for; then local is set for a signal in a local variable.
type takenLock struct {
	signal
	mode facts.LockMode
	pos  token.Pos
	// released holds the locks that the function possibly releases before.
	released []engine.LockKey
	// when holds the flags that callers must pass for the function to take the
	// lock.
	when []boolArg
	// owner names the lock if the function gets to it through an interface: key
	// then does not tell the type that has the lock.
	owner ownedLock
}

// ownerIn names the lock or the signal in the frame of fn.
func (t takenLock) ownerIn(fn *ssa.Function) (ownedLock, bool) {
	if t.owner.id != "" {
		return t.owner, true
	}
	return ownerOf(fn, t.key)
}

// boolArg is the value of a bool parameter of a function, such as haveLock.
type boolArg struct {
	param int
	value bool
}

// flagsFor returns the flags that a function needs to reach instr.
func flagsFor(instr ssa.Instruction) []boolArg {
	var out []boolArg
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		cond := branch.Cond
		if not, ok := cond.(*ssa.UnOp); ok && not.Op == token.NOT {
			cond, holds = not.X, !holds
		}
		// A parameter that a function literal uses is in a variable.
		if p, ok := engine.Origin(cond).(*ssa.Parameter); ok && p.Parent() == instr.Parent() {
			out = append(out, boolArg{slices.Index(p.Parent().Params, p), holds})
		}
	})
	return out
}

// passes reports whether a call can pass all the flags to callee.
func passes(call *ssa.CallCommon, callee *ssa.Function, flags []boolArg) bool {
	return !slices.ContainsFunc(flags, func(f boolArg) bool {
		arg, _ := lockset.CallArg(call, callee, f.param)
		c, ok := arg.(*ssa.Const)
		return ok && c.Value != nil && constant.BoolVal(c.Value) != f.value
	})
}

// covers reports whether t blocks each goroutine that o blocks.
func (t takenLock) covers(o takenLock) bool {
	return t.signal == o.signal && t.owner == o.owner && (t.mode == o.mode || t.mode == facts.LockExclusive) &&
		!slices.ContainsFunc(t.released, func(k engine.LockKey) bool { return !slices.Contains(o.released, k) }) &&
		!slices.ContainsFunc(t.when, func(f boolArg) bool { return !slices.Contains(o.when, f) })
}

// lockPair holds the ids of the two locks of a lockOrder.
type lockPair struct{ from, to string }

// checkLockOrderInversions reports pairs of locks that the package takes in both orders.
//
// Each finding carries an optional best-effort Deadlock claim naming one of the
// shared locks so package reach can attach a concrete concurrent trigger when
// two runs reach both orders without a caller lock. Because the claim names one
// lock (and does not track cross-package gate locks), it has Needs == claim.None
// and does not strip RuleLockOrder's two-lock assumption.
func (ds *deadlockState) checkLockOrderInversions(taken []blocking) {
	byPair := make(map[lockPair][]*lockOrder)
	outer := callerGates{ds.r.sched, make(map[*ssa.Function]map[string]facts.LockMode)}
	for _, o := range lockOrders(taken) {
		addGates(o.gates, outer.of(o.fn))
		delete(o.gates, o.from.id)
		delete(o.gates, o.to.id)
		k := lockPair{o.from.id, o.to.id}
		byPair[k] = append(byPair[k], o)
	}
	var pairs []lockPair
	for k := range byPair {
		if k.from < k.to {
			pairs = append(pairs, k)
		}
	}
	slices.SortFunc(pairs, func(a, b lockPair) int {
		return cmp.Or(strings.Compare(a.from, b.from), strings.Compare(a.to, b.to))
	})
	var reported [][]string
	for _, k := range pairs {
		if ds.reportInversion(byPair[k], byPair[lockPair{k.to, k.from}]) {
			reported = append(reported, []string{k.from, k.to})
		}
	}
	ds.checkLockCycles(byPair, reported)
}

// reportInversion reports the first two places that can block each other. It
// returns false if there are none.
func (ds *deadlockState) reportInversion(orders, opposite []*lockOrder) bool {
	for _, a := range orders {
		for _, b := range opposite {
			if !canBlockEachOther(ds.r.sched, a, b) {
				continue
			}
			by := b.by()
			msg := fmt.Sprintf("lock %s is acquired %swhile holding %s, opposite to the order at %s (%s before %s); this can cause a deadlock",
				b.to.name, by, b.from.name, ds.r.atPos(a.instr.Pos()), a.from.name, a.to.name)
			title := fmt.Sprintf("%s and %s are locked in opposite orders", a.from.name, a.to.name)
			ds.emitWithClaim(b.fn, report.RuleLockOrder, b.instr.Pos(), a.from.name+"<->"+a.to.name, title, msg, slices.Concat(a.evidence(), b.evidence()), lockOrderClaim(a, b))
			return true
		}
	}
	return false
}

// lockOrderClaim builds a whole-program concurrency claim for opposite lock
// orders a (L1->L2) and b (L2->L1) when both functions can name one of the
// shared locks.
func lockOrderClaim(a, b *lockOrder) *claim.Claim {
	var useKey, otherKey engine.LockKey
	switch {
	case isClaimableLockKey(b.fn, b.fromKey) && isClaimableLockKey(a.fn, a.toKey):
		useKey, otherKey = b.fromKey, a.toKey
	case isClaimableLockKey(b.fn, b.toKey) && isClaimableLockKey(a.fn, a.fromKey):
		useKey, otherKey = b.toKey, a.fromKey
	default:
		return nil
	}
	return &claim.Claim{
		Use:      claim.Access{Place: claim.PlaceAt(b.fn, useKey)},
		Changes:  []claim.Access{{Place: claim.PlaceAt(a.fn, otherKey)}},
		Deadlock: true,
	}
}

func isClaimableLockKey(fn *ssa.Function, k engine.LockKey) bool {
	if k.Origin == engine.LockOriginGlobal || k.Origin == engine.LockOriginGlobalField {
		return true
	}
	// ParamIdx on LockOriginParamField is relative to engine.Frame(fn), so only
	// emit parameter-based claims for top-level functions (not closures).
	return k.Origin == engine.LockOriginParamField && fn.Parent() == nil
}

// by names the called function that takes the second lock, for a message.
func (o *lockOrder) by() string {
	if o.callee == nil {
		return ""
	}
	return "in this call of " + o.callee.Name() + " "
}

func (o *lockOrder) evidence() []report.Evidence {
	out := []report.Evidence{{Pos: o.instr.Pos(), Label: fmt.Sprintf("%s acquired while holding %s", o.to.name, o.from.name), Kind: report.StepConflict}}
	if o.callee != nil {
		out[0].Label = fmt.Sprintf("%s called while holding %s", o.callee.Name(), o.from.name)
		out = append(out, report.Evidence{Pos: o.taken, Label: o.to.name + " acquired here", Kind: report.StepConflict})
	}
	return out
}

// canBlockEachOther reports whether two goroutines can wait for each other, one
// at a and one at b. The two places take the same two locks in opposite orders.
func canBlockEachOther(sched *schedule, a, b *lockOrder) bool {
	return canWaitFor(sched, a, b) && canWaitFor(sched, b, a) && canRunTogether(sched, a, b)
}

// canWaitFor reports whether the second lock of a can be the first lock of b, in
// modes that exclude each other. The two locks have the same name.
func canWaitFor(sched *schedule, a, b *lockOrder) bool {
	return (a.toMode == facts.LockExclusive || b.fromMode == facts.LockExclusive) && !distinctLockInstances(sched, a, b)
}

// canRunTogether reports whether one goroutine can be at a while another one is
// at b. No lock that both hold can then exclude them.
func canRunTogether(sched *schedule, a, b *lockOrder) bool {
	return !sharesGate(a.gates, b.gates) &&
		!sharesGate(a.gates, map[string]facts.LockMode{b.from.id: b.fromMode}) &&
		!sharesGate(b.gates, map[string]facts.LockMode{a.from.id: a.fromMode}) &&
		!(a.fn == b.fn && mutuallyExclusiveBranches(a.instr, b.instr)) &&
		!serializedInMain(sched, a.instr, b.instr)
}

// blocking is a place where a function can block: it takes a lock, or waits for a
// goroutine. The function does it itself, or a function that instr calls does.
type blocking struct {
	in    *lockset.FuncInfo
	at    lockset.Point // the lock state at instr
	on    takenLock     // in the frame of in
	instr ssa.Instruction
	// callee is nil if instr itself blocks.
	callee *ssa.Function
}

// lockOrders returns the places of the package that get a lock while they hold
// another one.
func lockOrders(taken []blocking) []*lockOrder {
	var out []*lockOrder
	for _, b := range taken {
		fn := b.in.Fn
		to, ok := b.on.ownerIn(fn)
		if _, again := b.at.Locks[b.on.key]; !ok || again {
			continue
		}
		for _, k := range b.ownLocks() {
			from, ok := ownerOf(fn, k)
			if !ok || from == to || !validOrderPair(k, b.on.key) {
				continue
			}
			o := &lockOrder{
				from: from, to: to, fromKey: k, toKey: b.on.key, fromMode: b.at.Locks[k], toMode: b.on.mode, paramIdx: -1,
				gates: gatesAt(b.in, b.at), fn: fn, instr: b.instr, callee: b.callee, taken: b.on.pos,
			}
			if i := k.ParamIdx; k.Origin == engine.LockOriginParamField && b.on.key.Origin == engine.LockOriginParamField &&
				isValueLockPath(fn, i, k.FieldPath) && isValueLockPath(fn, i, b.on.key.FieldPath) {
				o.paramIdx = i
			}
			out = append(out, o)
		}
	}
	return out
}

// ownLocks returns the locks that the function took itself and still holds when it
// blocks. The caller that took another lock has the same place at its call.
func (b *blocking) ownLocks() []engine.LockKey {
	var out []engine.LockKey
	for k := range b.at.Locks {
		if b.at.Held.MustLocal(k) && !slices.Contains(b.on.released, k) {
			out = append(out, k)
		}
	}
	slices.SortFunc(out, func(a, b engine.LockKey) int { return strings.Compare(a.String(), b.String()) })
	return out
}

// takenLocks returns the places of the package that take a lock.
func (ds *deadlockState) takenLocks() []blocking {
	return ds.blockings(func(fi *lockset.FuncInfo) []blocking {
		var out []blocking
		for _, acq := range fi.Acquires {
			if !acq.InInit && !acq.Private {
				at := lockset.Point{Locks: acq.Locks, Maybe: acq.Maybe, Held: acq.HeldState()}
				out = append(out, blocking{in: fi, at: at, on: takenLock{signal: signal{key: acq.Key}, mode: acq.Mode, pos: acq.Pos}, instr: acq.Instr})
			}
		}
		return out
	})
}

// blockings returns the places that direct finds in each function, and the calls
// in the package that lead to them.
func (ds *deadlockState) blockings(direct func(*lockset.FuncInfo) []blocking) []blocking {
	var out, work []blocking
	known := make(map[*ssa.Function][]takenLock)
	add := func(b blocking) {
		out = append(out, b)
		released, all := b.at.Held.MayRelease()
		if all {
			return
		}
		t := b.on
		t.released, t.when = append(t.released, released...), flagsFor(b.instr)
		if fn := b.in.Fn; len(known[fn]) < maxTaken && !slices.ContainsFunc(known[fn], func(k takenLock) bool { return k.covers(t) }) {
			known[fn] = append(known[fn], t)
			b.on = t
			work = append(work, b)
		}
	}
	examined := func(fi *lockset.FuncInfo) bool {
		// Generated mocks often have one lock for each method and one for the
		// list of all calls. Only tests use such an object.
		return !fi.Opaque && !fi.Entry.Init && !ds.r.inGeneratedFile(fi.Fn.Pos()) &&
			(ds.r.cfg.IncludeTests || !ds.r.inTestFile(fi.Fn.Pos()))
	}
	for _, fi := range ds.r.locks.Funcs {
		if examined(fi) {
			for _, b := range direct(fi) {
				add(b)
			}
		}
	}
	for len(work) > 0 {
		b := work[0]
		work = work[1:]
		fn := b.in.Fn
		for _, site := range ds.r.sched.callers[fn] {
			in := ds.r.sched.infos[site.Caller]
			// The state at a defer statement is not the one of its call.
			if _, ok := site.Instr.(*ssa.Call); !ok || !examined(in) {
				continue
			}
			call := site.Instr.Common()
			on, ok := b.on.signal, true
			if on.local != nil {
				ok = fn.Parent() != nil // a literal shares the variable
			} else {
				on.key, ok = lockset.KeyInCaller(on.key, call, fn, in.Fn)
			}
			if !ok || !passes(call, fn, b.on.when) {
				continue
			}
			t := takenLock{signal: on, mode: b.on.mode, pos: b.on.pos, owner: b.on.owner}
			if call.IsInvoke() && on.local == nil {
				if t.owner, ok = b.on.ownerIn(fn); !ok {
					continue
				}
			}
			for _, k := range b.on.released {
				if k, ok := lockset.KeyInCaller(k, call, fn, in.Fn); ok {
					t.released = append(t.released, k)
				}
			}
			add(blocking{in: in, at: in.AtCall(site), on: t, instr: site.Instr, callee: fn})
		}
	}
	return out
}

// ownerOf names the lock with key k in the frame of fn. A type that only embeds a
// mutex is not an owner: the owner is the struct that has a field of that type.
// In the methods of such a type itself, no other owner is known.
func ownerOf(fn *ssa.Function, k engine.LockKey) (ownedLock, bool) {
	id, name, ok := canonicalLockID(fn, k)
	lock := ownedLock{id, name}
	if !ok || k.Origin != engine.LockOriginParamField {
		return lock, ok
	}
	t := engine.Frame(fn).Params[k.ParamIdx].Type()
	path := k.FieldPath
	for path != "" {
		if ptr, ok := t.Underlying().(*types.Pointer); ok {
			t = ptr.Elem()
		}
		st, ok := t.Underlying().(*types.Struct)
		if !ok {
			break
		}
		if named, ok := types.Unalias(t).(*types.Named); ok && named.Obj().Pkg() != nil && (st.NumFields() != 1 || !st.Field(0).Embedded() || path == k.FieldPath) {
			obj := named.Origin().Obj()
			lock = ownedLock{obj.Pkg().Path() + "." + obj.Name() + "." + path, obj.Name() + "." + path}
		}
		var step string
		step, path, _ = strings.Cut(path, ".")
		if f := engine.FieldNamed(st, step); f != nil {
			t = f.Type()
		}
	}
	return lock, true
}

func mutuallyExclusiveBranches(a, b ssa.Instruction) bool {
	if a == nil || b == nil || a == b {
		return false
	}
	condsA := make(map[ssa.Value]bool)
	engine.Conditions(a, func(branch *ssa.If, holds bool) {
		condsA[branch.Cond] = holds
	})
	exclusive := false
	engine.Conditions(b, func(branch *ssa.If, holds bool) {
		if h, ok := condsA[branch.Cond]; ok && h != holds {
			exclusive = true
		}
	})
	return exclusive
}

// validOrderPair reports whether the object of one lock leads to the other lock,
// or one of the locks is global. Two unrelated parameters give no order.
func validOrderPair(a, b engine.LockKey) bool {
	isGlobal := func(o engine.LockOrigin) bool {
		return o == engine.LockOriginGlobal || o == engine.LockOriginGlobalField
	}
	if a.Origin == engine.LockOriginParamField && b.Origin == engine.LockOriginParamField {
		return a.ParamIdx == b.ParamIdx && a.FieldPath != b.FieldPath
	}
	return (a.Origin == engine.LockOriginParamField || isGlobal(a.Origin)) &&
		(b.Origin == engine.LockOriginParamField || isGlobal(b.Origin))
}

// gatesAt returns the locks that are possibly held at a point of fi. A lock that
// only some callers hold does not count. The mode of a lock that the function
// possibly holds is not known. It counts as exclusive, which accepts more code.
func gatesAt(fi *lockset.FuncInfo, at lockset.Point) map[string]facts.LockMode {
	out := make(map[string]facts.LockMode)
	for k, mode := range at.Locks {
		if lock, ok := ownerOf(fi.Fn, k); ok {
			addGates(out, map[string]facts.LockMode{lock.id: mode})
		}
	}
	for k := range at.Maybe {
		if lock, ok := ownerOf(fi.Fn, k); ok && !fi.Entry.Maybe[k] && out[lock.id] == facts.LockNone {
			out[lock.id] = facts.LockExclusive
		}
	}
	return out
}

func addGates(gates, more map[string]facts.LockMode) {
	for id, mode := range more {
		if gates[id] != facts.LockExclusive {
			gates[id] = mode
		}
	}
}

// callerGates finds the locks that every known caller of a function holds. It is
// used only to accept code, so callers in other packages do not matter.
type callerGates struct {
	sched *schedule
	known map[*ssa.Function]map[string]facts.LockMode
}

func (g callerGates) of(fn *ssa.Function) map[string]facts.LockMode {
	if out, ok := g.known[fn]; ok {
		return out
	}
	// The result of a function depends on all its direct and indirect callers.
	group := []*ssa.Function{fn}
	seen := map[*ssa.Function]bool{fn: true}
	for i := 0; i < len(group); i++ {
		if len(g.sched.starts[group[i]]) > 0 {
			g.known[group[i]] = nil
			continue
		}
		for _, site := range g.sched.callers[group[i]] {
			if _, ok := g.known[site.Caller]; !ok && !seen[site.Caller] {
				seen[site.Caller] = true
				group = append(group, site.Caller)
			}
		}
	}
	// Functions can call each other. Each round removes the locks that a caller
	// does not hold, until nothing changes.
	for changed := true; changed; {
		changed = false
		for _, fn := range slices.Backward(group) {
			if len(g.sched.starts[fn]) > 0 {
				continue
			}
			old, ok := g.known[fn]
			if now, ready := g.common(fn); ready && (!ok || !maps.Equal(old, now)) {
				g.known[fn] = now
				changed = true
			}
		}
	}
	return g.known[fn]
}

// common returns the locks that all the callers of fn with a known result hold.
// It returns false if fn has callers, but none has a result yet.
func (g callerGates) common(fn *ssa.Function) (map[string]facts.LockMode, bool) {
	var common map[string]facts.LockMode
	for _, site := range g.sched.callers[fn] {
		outer, ok := g.known[site.Caller]
		if !ok {
			continue
		}
		here := make(map[string]facts.LockMode)
		if in := g.sched.infos[site.Caller]; in != nil {
			here = gatesAt(in, in.AtCall(site))
			addGates(here, outer)
		}
		if common == nil {
			common = here
			continue
		}
		for id, mode := range common {
			if other, ok := here[id]; !ok {
				delete(common, id)
			} else if mode != facts.LockExclusive || other != facts.LockExclusive {
				common[id] = facts.LockShared
			}
		}
	}
	return common, common != nil || len(g.sched.callers[fn]) == 0
}

func sharesGate(a, b map[string]facts.LockMode) bool {
	for k, modeA := range a {
		if modeB, ok := b[k]; ok && (modeA == facts.LockExclusive || modeB == facts.LockExclusive) {
			return true
		}
	}
	return false
}

// isValueLockPath reports whether walking fieldPath from fn.Params[paramIdx]
// traverses only embedded/value fields (no pointer dereference after the root
// receiver pointer). This ensures two distinct struct allocations cannot share
// the same underlying mutex via a pointer field such as *sync.Mutex.
func isValueLockPath(fn *ssa.Function, paramIdx int, fieldPath string) bool {
	if fn == nil || fn.Parent() != nil || paramIdx < 0 || paramIdx >= len(fn.Params) || fieldPath == "" {
		return false
	}
	t := types.Unalias(fn.Params[paramIdx].Type())
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	for _, step := range strings.Split(fieldPath, ".") {
		fv := engine.FieldNamed(t, step)
		if fv == nil {
			return false
		}
		ft := types.Unalias(fv.Type())
		if _, isPtr := ft.(*types.Pointer); isPtr {
			return false
		}
		t = ft
	}
	return true
}

// hasExhaustiveDirectCallers reports whether every possible call to fn in the
// program is a known direct call/go site in sched (not exported, not a closure,
// not taken as a function value, not marked Entry.Unknown or Entry.Named).
func hasExhaustiveDirectCallers(sched *schedule, fn *ssa.Function) bool {
	if sched == nil || fn == nil || fn.Parent() != nil || sched.calledFromOutside(fn) {
		return false
	}
	if fi := sched.infos[fn]; fi == nil || fi.Entry.Unknown || fi.Entry.Named {
		return false
	}
	return !sched.taken[fn]
}

// isMainFunc reports whether fn is the single-execution main.main entry point.
func isMainFunc(fn *ssa.Function) bool {
	return fn != nil && fn.Parent() == nil && fn.Signature.Recv() == nil && fn.Name() == "main" && fn.Pkg != nil && fn.Pkg.Pkg.Name() == "main"
}

// serializedInMain reports whether both a and b are reachable only from the
// single-execution main.main entry point without any goroutine spawn.
func serializedInMain(sched *schedule, a, b ssa.Instruction) bool {
	if sched == nil || a == nil || b == nil {
		return false
	}
	if a.Parent() != nil && !isMainFunc(a.Parent()) && !hasExhaustiveDirectCallers(sched, a.Parent()) {
		return false
	}
	if b.Parent() != nil && !isMainFunc(b.Parent()) && !hasExhaustiveDirectCallers(sched, b.Parent()) {
		return false
	}
	rootsA := sched.roots(a, anyRoot)
	rootsB := sched.roots(b, anyRoot)
	if len(rootsA) != 1 || len(rootsB) != 1 {
		return false
	}
	ra, rb := rootsA[0], rootsB[0]
	return !ra.started && !rb.started && ra.fn == rb.fn && isMainFunc(ra.fn)
}

// distinctLockInstances reports whether e1 and e2 lock value fields of a
// parameter whose call/go arguments across all exhaustively known call sites
// resolve to completely disjoint local allocations.
func distinctLockInstances(sched *schedule, e1, e2 *lockOrder) bool {
	if sched == nil || e1.paramIdx < 0 || e2.paramIdx < 0 {
		return false
	}
	allocs1, ok1 := paramCallAllocs(sched, e1.fn, e1.paramIdx)
	if !ok1 {
		return false
	}
	allocs2, ok2 := paramCallAllocs(sched, e2.fn, e2.paramIdx)
	if !ok2 {
		return false
	}
	for a := range allocs1 {
		if allocs2[a] {
			return false
		}
	}
	return true
}

func paramCallAllocs(sched *schedule, fn *ssa.Function, paramIdx int) (map[*ssa.Alloc]bool, bool) {
	if !hasExhaustiveDirectCallers(sched, fn) {
		return nil, false
	}
	sites := append(slices.Clone(sched.callers[fn]), sched.starts[fn]...)
	if len(sites) == 0 {
		return nil, false
	}
	out := make(map[*ssa.Alloc]bool)
	for _, site := range sites {
		common := site.Instr.Common()
		if common.IsInvoke() || paramIdx >= len(common.Args) {
			return nil, false
		}
		arg := engine.Origin(common.Args[paramIdx])
		alloc, ok := arg.(*ssa.Alloc)
		if !ok {
			return nil, false
		}
		out[alloc] = true
	}
	return out, len(out) > 0
}
