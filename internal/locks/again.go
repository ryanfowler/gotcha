package locks

import (
	"fmt"
	"go/token"
	"go/types"
	"maps"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// reportUsedAgain reports access a if its function used the field with a
// lock held, released the lock, and then uses the field again:
//
//	b.mu.RLock()
//	if b.client != nil {
//		b.mu.RUnlock()
//		return b.client // another method can assign nil here
//	}
//
// Each write to the field holds the lock. Thus the field needs no guard by
// statistics: the function itself shows that the lock protects the field.
// It returns whether the access is such a defect, also if the rule is off.
// See usedAgain for the code of this form that is correct.
func (r *runner) reportUsedAgain(s *structStats, f *fieldStats, a *access, writeLocks map[guardID][]*access) bool {
	if !a.noLockHeld() || r.inGeneratedFile(a.touch.Pos) || r.inEventLoop(f, a) {
		return false
	}
	for _, g := range slices.SortedFunc(maps.Keys(writeLocks), compareGuards) {
		if !f.everyWriteHolds(g) {
			continue
		}
		first, write := r.usedAgain(s, f, a, g)
		when := "after the function released %s, which it held for the same field at line %d"
		title := "%s.%s is %s after %s was released"
		if first == nil {
			first, write = r.usedBefore(s, f, a, g)
			when = "before the function locks %s, which it holds for the same field at line %d"
			title = "%s.%s is %s before %s is locked"
		}
		if first == nil || r.loadsReference(s, f, a, g) || r.readsInWriter(f, a) {
			continue
		}
		symbol := r.symbol(a.touch.Fn, s, f)
		if r.again[symbol] {
			return true // one defect in one function
		}
		r.again[symbol] = true
		name := r.guardName(s, f, g)
		verb := "read"
		if a.touch.Kind == accessWrite {
			verb = "written"
		}
		examples, evidence := r.examples([]*access{write}, "writes with "+name+" held")
		evidence[0].Kind = report.StepConflict
		evidence = append(evidence,
			report.Evidence{Pos: first.touch.Pos, Label: "this function holds " + name + " here"})
		if release := r.releaseBefore(a, g); release != nil {
			evidence = append(evidence, report.Evidence{Pos: release.Pos, Label: "this function releases " + name + " here"})
		}
		evidence = append(evidence, report.Evidence{Pos: a.touch.Pos, Label: fmt.Sprintf("%s without %s", verb, name), Kind: report.StepConflict})
		finding := r.emit(s, report.RuleUnlockedFieldAccess, a.touch.Pos, symbol,
			fmt.Sprintf(title, s.obj.Name(), f.name, verb, name),
			fmt.Sprintf("field %s.%s is %s "+when+"; every write to the field holds this lock (e.g. %s)",
				s.obj.Name(), f.name, verb, name, r.pass.Fset.Position(first.touch.Pos).Line, examples), evidence, r.claim(a, writeLocks[g]))
		if finding != nil {
			finding.Consequence = consequence(f, a)
		}
		return true
	}
	return false
}

// inEventLoop reports whether a function that never returns does access a and every write
// to field f, itself or in the functions that it calls:
//
//	func (h *hub) Run() {
//		for {
//			select {
//			case c := <-h.register:
//				h.mu.Lock()
//				h.clients[c] = true
//				h.mu.Unlock()
//				log.Print(len(h.clients)) // no other goroutine writes the field
//			case message := <-h.broadcast:
//				h.deliver(message)
//			}
//		}
//	}
//
// A program runs such a loop one time for each object. The lock is for the readers in
// other goroutines.
func (r *runner) inEventLoop(f *fieldStats, a *access) bool {
	run, ok := r.sched.onlyRun(a.touch.Fn)
	return ok && !canReturn(run.fn) && r.ownWrites(f, a)
}

// canReturn reports whether fn has a return statement that it can reach without a panic.
func canReturn(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		if len(b.Instrs) == 0 || b == fn.Recover || b != fn.Blocks[0] && len(b.Preds) == 0 {
			return false
		}
		_, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		return ok
	})
}

// noLockHeld reports whether the access holds no lock. A caller that is not
// known can hold a lock, but not one that the function takes itself.
func (a *access) noLockHeld() bool {
	return !a.unrelated && len(a.guards) == 0 && len(a.maybe) == 0 && (!a.touch.Ambiguous || a.touch.OnlyCallersUnknown())
}

// usedAgain returns an access to f in the function of a that always comes
// before a, with lock g held, and a write to f in another function that can
// run between the two. It returns nil if the code can be correct:
//
//   - no other function writes the field, or each such write runs only for
//     some value of the struct. A field that gets its value one time does not
//     change after the function saw the value, and a flag such as s.started
//     can stop the writers;
//   - the only other writers are steps of the function that calls this one, as
//     in a loop that does all the work in one goroutine;
//   - a runs only if the field has a value, and no other function removes the
//     value. An error that closes the object stays, for example;
//   - the field is an array, and the functions can use different elements;
//   - the function writes another field of the struct before a. A flag such as
//     s.closed = true can stop all the writers;
//   - a runs only if another field of the struct has some value;
//   - the function can wait for another goroutine before a;
//   - the field is exported, and its documentation can give other rules.
func (r *runner) usedAgain(s *structStats, f *fieldStats, a *access, g guardID) (first, write *access) {
	if _, array := f.v.Type().Underlying().(*types.Array); array {
		return nil, nil
	}
	needReset := runsIfSet(s, f, a)
	if f.v.Exported() || !a.touch.BaseOK || a.touch.Pointee || r.releaseBefore(a, g) == nil || writesOther(s, f, a) || r.gatedByOther(s, f, a) {
		return nil, nil
	}
	for _, o := range f.accesses {
		h, holds := o.guards[g]
		switch {
		case !holds || o.touch.Pointee || o.touch.Private || o.touch.InTest && !r.cfg.IncludeTests:
		case o.touch.Fn == a.touch.Fn:
			if o.touch.BaseOK && o.touch.Base == a.touch.Base && engine.Dominates(o.touch.At(), a.touch.At()) &&
				(first == nil || r.byPosition(o, first) > 0) {
				first = o // the last one
			}
		case engine.Frame(o.touch.Fn) == engine.Frame(a.touch.Fn) || r.sameCaller(o.touch.Fn, a.touch.Fn):
		case write == nil && o.touch.Kind == accessWrite && h.mode == facts.LockExclusive && !o.touch.Element &&
			!conditional(s, o) && (!needReset || storesZero(o)):
			write = o
		}
	}
	if first == nil || write == nil || r.waitsBetween(first.touch.At(), a.touch.At()) {
		return nil, nil
	}
	return first, write
}

// usedBefore is like usedAgain for a read that comes before the lock:
//
//	if a.peers == nil {
//		return false
//	}
//	a.mu.Lock()
//	defer a.mu.Unlock()
//	return a.peers.contains(host)
//
// It returns an access that the function makes later with lock g held. It
// returns nil if the function also writes the field, because the goroutine that
// does all the writes can read the field without the lock. It also returns nil
// for a pointer that the function does not compare: the pointer can have its
// value from before the object became shared, for a lock of a different object, and
// for a function that starts with the lock. A write in a goroutine that starts only
// after the read does not count; see startsLater. But other code can run a handler
// many times.
func (r *runner) usedBefore(s *structStats, f *fieldStats, a *access, g guardID) (locked, write *access) {
	if _, array := f.v.Type().Underlying().(*types.Array); array || a.touch.Kind == accessWrite || f.v.Exported() ||
		!a.touch.BaseOK || a.touch.Pointee || !mayChange(f, a) || writesOther(s, f, a) || r.gatedByOther(s, f, a) ||
		r.ofOtherObject(a, g) || r.callerHolds(a, g) {
		return nil, nil
	}
	for _, o := range f.accesses {
		h, holds := o.guards[g]
		switch {
		case !holds || o.touch.Pointee || o.touch.Private || o.touch.InTest && !r.cfg.IncludeTests:
		case engine.Frame(o.touch.Fn) == engine.Frame(a.touch.Fn) && o.touch.Kind == accessWrite:
			// The goroutine that writes the field can read it without the lock.
			return nil, nil
		case o.touch.Fn == a.touch.Fn:
			if o.touch.BaseOK && o.touch.Base == a.touch.Base && engine.Dominates(a.touch.At(), o.touch.At()) &&
				(locked == nil || r.byPosition(o, locked) < 0) {
				locked = o // the first one
			}
		case engine.Frame(o.touch.Fn) == engine.Frame(a.touch.Fn) || r.sameCaller(o.touch.Fn, a.touch.Fn):
		case write == nil && o.touch.Kind == accessWrite && h.mode == facts.LockExclusive && !o.touch.Element && !conditional(s, o) &&
			(!r.sched.startsLater(o.touch.At(), a.touch.At()) || r.sched.runsForOthers(a.touch.Fn)):
			write = o
		}
	}
	if locked == nil || write == nil {
		return nil, nil
	}
	return locked, write
}

// runsForOthers reports whether other code can run fn many times: fn or one of its callers
// is a handler of package net/http, or a function that the package gives to other code, as in
//
//	router.GET("/", w.Handle)
func (s *schedule) runsForOthers(fn *ssa.Function) bool {
	found := false
	s.aboveFuncs(fn, func(caller *ssa.Function) { found = found || takesRequest(caller) || s.isGiven(caller) })
	return found
}

// takesRequest reports whether fn is a handler of package net/http.
func takesRequest(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.Params, func(p *ssa.Parameter) bool { return engine.IsNamed(p.Type(), "net/http", "ResponseWriter") })
}

// callerHolds reports whether the function of a releases lock g when it did not take it:
//
//	// The caller holds the read lock.
//	func (c *cache) grow() {
//		if c.size > len(c.data) {
//			c.mu.RUnlock()
//			c.mu.Lock()
//			defer func() { c.mu.Unlock(); c.mu.RLock() }()
//			...
func (r *runner) callerHolds(a *access, g guardID) bool {
	return slices.ContainsFunc(r.releases[a.touch.Fn], func(l *lockset.LockRelease) bool {
		id, ok := guardOf(a.touch, l.Key)
		return ok && id == g && l.HeldState().DefinitelyNotLocal(l.Key)
	})
}

// sameCaller reports whether one function makes all the known calls of both a
// and b, and starts no goroutine for them.
func (r *runner) sameCaller(a, b *ssa.Function) bool {
	caller := func(fn *ssa.Function) *ssa.Function {
		sites := r.sched.callers[fn]
		if len(sites) == 0 || len(r.sched.starts[fn]) > 0 || fn.Object() != nil && fn.Object().Exported() ||
			slices.ContainsFunc(sites, func(s *lockset.CallSite) bool { return s.Caller != sites[0].Caller }) {
			return nil
		}
		return sites[0].Caller
	}
	c := caller(a)
	return c != nil && c == caller(b)
}

// mayChange reports whether the code of a read expects more than one value of
// the field: it compares a reference, or the field is not a reference.
func mayChange(f *fieldStats, a *access) bool {
	switch f.v.Type().Underlying().(type) {
	case *types.Pointer, *types.Interface, *types.Signature, *types.Chan:
	default:
		return true
	}
	load, ok := a.touch.At().(*ssa.UnOp)
	return ok && slices.ContainsFunc(*load.Referrers(), func(use ssa.Instruction) bool {
		_, compares := use.(*ssa.BinOp)
		return compares
	})
}

// writesOther reports whether the function of a writes another field of the
// struct than f before a.
func writesOther(s *structStats, f *fieldStats, a *access) bool {
	for _, g := range s.fields {
		if g != f && slices.ContainsFunc(g.accesses, func(o *access) bool {
			return o.touch.Fn == a.touch.Fn && o.touch.Kind == accessWrite && engine.MayPrecede(o.touch.At(), a.touch.At(), nil)
		}) {
			return true
		}
	}
	return false
}

// stopsWriters reports whether the function of a sets another field of the
// struct before a, and each write that another function makes runs only if that
// field has some value:
//
//	p.mu.Lock()
//	p.closed = true
//	p.mu.Unlock()
//	for _, c := range p.conns { // no other code changes p.conns now
//
// It stops nothing if only the function of a writes: two runs of it can compete.
func stopsWriters(s *structStats, f *fieldStats, a *access, writes []*access) bool {
	writes = slices.DeleteFunc(slices.Clone(writes), func(w *access) bool { return w.touch.Fn == a.touch.Fn })
	if len(writes) == 0 {
		return false
	}
	for name, flag := range s.fields {
		if flag == f || !slices.ContainsFunc(flag.accesses, func(o *access) bool {
			return o.touch.Fn == a.touch.Fn && o.touch.Kind == accessWrite && engine.Dominates(o.touch.At(), a.touch.At())
		}) {
			continue
		}
		isFlag := func(field string) bool { return field == name }
		if !slices.ContainsFunc(writes, func(w *access) bool { return !dependsOn(s, w, isFlag) }) {
			return true
		}
	}
	return false
}

// gatedByOther reports whether a runs only if another field of the struct
// than f has some value, or a call gives some result.
func (r *runner) gatedByOther(s *structStats, f *fieldStats, a *access) bool {
	gated := false
	engine.Conditions(a.touch.At(), func(branch *ssa.If, _ bool) {
		for _, source := range engine.Sources(branch.Cond) {
			name, ok := fieldOfStruct(s, source)
			if _, load := source.(*ssa.UnOp); !load || ok && name != f.name {
				gated = true
			}
		}
	})
	return gated
}

// runsIfSet reports whether a runs only if f is not zero.
func runsIfSet(s *structStats, f *fieldStats, a *access) bool { return runsIf(s, f, a, false) }

// runsIf reports whether a runs only after a test of f that shows that its value is
// zero, or that it is not zero.
func runsIf(s *structStats, f *fieldStats, a *access, zero bool) bool {
	found := false
	engine.Conditions(a.touch.At(), func(branch *ssa.If, holds bool) {
		v, isZero, ok := zeroTest(branch.Cond, holds)
		if name, ofStruct := fieldOfStruct(s, v); ok && isZero == zero && ofStruct && name == f.name {
			found = true
		}
	})
	return found
}

// keepsValue reports whether a runs only after a test of f, and no write can then change
// the value that the test saw: no write removes a value, or each write needs one.
func keepsValue(s *structStats, f *fieldStats, a *access, writes []*access) bool {
	return runsIf(s, f, a, false) && !slices.ContainsFunc(writes, storesZero) ||
		runsIf(s, f, a, true) && !slices.ContainsFunc(writes, func(w *access) bool { return !runsIf(s, f, w, false) })
}

// zeroTest returns the value that cond compares with its zero value, or a boolean value
// that cond is. zero tells whether the value is zero if cond has the result holds. ok is
// false if cond does not tell this.
func zeroTest(cond ssa.Value, holds bool) (v ssa.Value, zero, ok bool) {
	cond, holds = engine.PeelNot(cond, holds)
	test, ok := cond.(*ssa.BinOp)
	if !ok {
		return cond, !holds, true
	}
	v = test.X
	k, isConst := test.Y.(*ssa.Const)
	if !isConst {
		v = test.Y
		k, isConst = test.X.(*ssa.Const)
	}
	if !isConst || !isZero(k) {
		return nil, false, false
	}
	switch test.Op {
	case token.EQL:
		return v, holds, true
	case token.NEQ:
		return v, !holds, true
	case token.LSS, token.GTR:
		return v, false, holds
	case token.LEQ, token.GEQ:
		return v, false, !holds
	}
	return nil, false, false
}

// isZero reports whether c is the zero value of its type.
func isZero(c *ssa.Const) bool {
	if c.Value == nil {
		return true
	}
	switch c.Value.ExactString() {
	case `""`, "0", "false":
		return true
	}
	return false
}

// storesZero reports whether write w assigns the zero value.
func storesZero(w *access) bool {
	store, ok := w.touch.At().(*ssa.Store)
	if !ok {
		return false
	}
	c, ok := store.Val.(*ssa.Const)
	return ok && isZero(c)
}

// conditional reports whether a runs only if one of the fields of the struct
// has some value.
func conditional(s *structStats, a *access) bool {
	return dependsOn(s, a, func(string) bool { return true })
}

// dependsOn reports whether a runs only if a field that match accepts has some
// value.
func dependsOn(s *structStats, a *access, match func(field string) bool) bool {
	found := false
	engine.Conditions(a.touch.At(), func(branch *ssa.If, _ bool) {
		for _, source := range engine.Sources(branch.Cond) {
			if name, ok := fieldOfStruct(s, source); ok && match(name) {
				found = true
			}
		}
	})
	return found
}

// fieldOfStruct returns the name of the field of s that v loads.
func fieldOfStruct(s *structStats, v ssa.Value) (string, bool) {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return "", false
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok {
		return "", false
	}
	key, ok := engine.ResolveFieldKey(addr)
	if !ok || key.TypeName != s.obj.Name() || key.PkgPath != s.obj.Pkg().Path() {
		return "", false
	}
	return key.FieldName, true
}

// waitsBetween reports whether the function can wait for another goroutine,
// other than for a lock, after a and before b.
func (r *runner) waitsBetween(a, b ssa.Instruction) bool {
	return engine.AnyInstr(a.Parent(), func(instr ssa.Instruction) bool {
		return r.waits.CanWait(instr) && engine.MayPrecede(a, instr, nil) && engine.MayPrecede(instr, b, a)
	})
}
