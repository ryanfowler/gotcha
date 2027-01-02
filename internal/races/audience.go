package races

import (
	"go/token"
	"go/types"
	"maps"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// An audience answers the question "who can hear a goroutine" from the side
// of the goroutine. A goroutine tells other code that it reached a point
// only through a synchronization object: it sends on a channel, calls Done
// on a wait group, or releases a mutex. If each such object is confined,
// then the analysis knows all the code that can wait for the goroutine. Any
// other wait is deaf to it, whatever it waits on: a field, a parameter, or
// the inside of a function that the analysis cannot see.
//
// The hearing of hear.go starts from the wait instead, and must know all
// the code that can signal on the object of the wait. The two views
// complete each other; a wait is deaf if one of them says so.

// maxConfined bounds the objects of one function that the analysis follows.
const maxConfined = 32

// confined holds the synchronization objects that one function makes and
// that only known code can use. The analysis sees each use of such an
// object: the object does not go into a field, a channel, an interface, a
// result, or a function that the package does not contain.
type confined struct {
	// alias maps each value that holds an object, or its address, to the
	// object. A value that is not in the map does not hold an object.
	alias map[ssa.Value]ssa.Value
	// uses maps an instruction to the objects that it signals on or waits
	// for. A deferred call is the use, and not the end of its function.
	uses map[ssa.Instruction][]ssa.Value
	// inFunc gives the objects that have a use in a function.
	inFunc map[*ssa.Function][]ssa.Value
	// holders are the other functions that get an object, as a variable
	// that they capture or as an argument.
	holders map[*ssa.Function]bool
	// starts are the instructions that start a holder as a goroutine.
	starts map[ssa.CallInstruction]*ssa.Function
}

// confinedIn returns the confined objects that fn makes.
func (c *checker) confinedIn(fn *ssa.Function) *confined {
	if conf, ok := c.confinedObjs[fn]; ok {
		return conf
	}
	conf := &confined{
		alias:   make(map[ssa.Value]ssa.Value),
		uses:    make(map[ssa.Instruction][]ssa.Value),
		inFunc:  make(map[*ssa.Function][]ssa.Value),
		holders: make(map[*ssa.Function]bool),
		starts:  make(map[ssa.CallInstruction]*ssa.Function),
	}
	n := 0
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if v, ok := instr.(ssa.Value); ok && makesSyncObject(v) && n < maxConfined {
				n++
				c.confine(conf, v)
			}
		}
	}
	if c.confinedObjs == nil {
		c.confinedObjs = make(map[*ssa.Function]*confined)
	}
	c.confinedObjs[fn] = conf
	return conf
}

// makesSyncObject reports whether v is a new synchronization object: a
// channel, a variable of a type of package sync, sync/atomic, errgroup, or
// semaphore, or a new semaphore.
//
// The result of errgroup.WithContext is not such an object: the group
// also signals through its context, which other code can hold.
func makesSyncObject(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.MakeChan:
		return true
	case *ssa.Alloc:
		return isSyncType(x.Type().(*types.Pointer).Elem())
	case *ssa.Call:
		p, ok := x.Type().Underlying().(*types.Pointer)
		return ok && engine.IsNamed(p.Elem(), "golang.org/x/sync/semaphore", "Weighted")
	}
	return false
}

// isSyncType reports whether t is a type whose methods the analysis knows
// as signals and waits.
func isSyncType(t types.Type) bool {
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj().Pkg() == nil {
		return false
	}
	switch named.Obj().Pkg().Path() {
	case "sync":
		switch named.Obj().Name() {
		case "WaitGroup", "Mutex", "RWMutex":
			return true
		}
	case "sync/atomic":
		return true
	case "golang.org/x/sync/errgroup":
		return named.Obj().Name() == "Group"
	case "golang.org/x/sync/semaphore":
		return named.Obj().Name() == "Weighted"
	}
	return false
}

// confine adds object to conf if all its uses are known.
func (c *checker) confine(conf *confined, object ssa.Value) {
	var aliases []ssa.Value
	var uses []ssa.Instruction
	starts := make(map[ssa.CallInstruction]*ssa.Function)
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value) bool
	visit = func(v ssa.Value) bool {
		if seen[v] {
			return true
		}
		seen[v] = true
		aliases = append(aliases, v)
		if v.Referrers() == nil {
			return false
		}
		for _, ref := range *v.Referrers() {
			ok := false
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
				ok = true
			case *ssa.Send:
				uses = append(uses, x)
				ok = x.X != v
			case *ssa.Select:
				uses = append(uses, x)
				ok = !slices.ContainsFunc(x.States, func(st *ssa.SelectState) bool { return st.Send == v })
			case *ssa.UnOp:
				if x.Op == token.ARROW {
					uses = append(uses, x)
					ok = true
				} else {
					ok = visit(x) // the value of the variable v
				}
			case *ssa.ChangeType:
				ok = visit(x)
			case *ssa.Store:
				if ok = x.Addr == v && x.Val != v; !ok {
					// The object becomes the one value of a variable.
					if value, sole := soleValueOf(x.Addr); sole && value == v {
						ok = visit(x.Addr)
					}
				}
			case *ssa.MakeClosure:
				fn := x.Fn.(*ssa.Function)
				ok = c.isLocal(fn)
				for i, b := range x.Bindings {
					if b == v {
						ok = ok && visit(fn.FreeVars[i])
					}
				}
			case ssa.CallInstruction:
				var use bool
				if use, ok = c.syncCall(x, v, visit); use {
					uses = append(uses, x)
				} else if _, isGo := x.(*ssa.Go); isGo && ok {
					starts[x] = x.Common().StaticCallee()
				}
			}
			if !ok {
				return false
			}
		}
		return true
	}
	if !visit(object) {
		return
	}
	root := object.Parent()
	for _, v := range aliases {
		// A function literal that gets the object must run only where the
		// analysis sees it. Unknown code that calls it would use the object.
		fn := v.Parent()
		if fn == root || fn.Parent() == nil {
			continue
		}
		sites, ok := directCalls(fn)
		if !ok {
			return
		}
		for _, site := range sites {
			if startsGoroutine(site) {
				starts[site] = fn
			}
		}
	}
	for site, fn := range starts {
		conf.starts[site] = fn
	}
	for _, v := range aliases {
		conf.alias[v] = object
		if fn := v.Parent(); fn != root {
			conf.holders[fn] = true
		}
	}
	for _, instr := range uses {
		if !slices.Contains(conf.uses[instr], object) {
			conf.uses[instr] = append(conf.uses[instr], object)
		}
		if fn := instr.Parent(); !slices.Contains(conf.inFunc[fn], object) {
			conf.inFunc[fn] = append(conf.inFunc[fn], object)
		}
	}
}

// soleValueOf is engine.SoleValue for the address of a local variable. A
// variable that a function literal captures has an address in the literal
// too. A store there does not show the other uses of the variable.
func soleValueOf(addr ssa.Value) (ssa.Value, bool) {
	if _, ok := addr.(*ssa.Alloc); !ok {
		return nil, false
	}
	return engine.SoleValue(addr)
}

// syncCall handles a call that gets the object v; see confine. use is true
// if the call signals on the object or waits for it. ok is false if the
// call can give the object to code that is not known.
func (c *checker) syncCall(call ssa.CallInstruction, v ssa.Value, visit func(ssa.Value) bool) (use, ok bool) {
	common := call.Common()
	if b, isBuiltin := common.Value.(*ssa.Builtin); isBuiltin {
		return b.Name() == "close", true // len and cap do not wait
	}
	callee := common.StaticCallee()
	if callee == nil || common.IsInvoke() || common.Value == v {
		return false, false
	}
	if m, isFunc := callee.Object().(*types.Func); isFunc && isSyncFunc(m) {
		// The object is the receiver, and no other argument.
		if len(common.Args) == 0 || common.Args[0] != v || slices.Contains(common.Args[1:], v) {
			return false, false
		}
		if m.Name() == "Go" || m.Name() == "TryGo" {
			// The new goroutine must be known: it signals when it ends.
			if len(common.Args) != 2 {
				return false, false
			}
			if _, known := c.resolve(common.Args[1], nil); !known {
				return false, false
			}
		}
		return true, true
	}
	if !c.isLocal(callee) || len(common.Args) != len(callee.Params) {
		return false, false
	}
	for i, arg := range common.Args {
		if arg == v && !visit(callee.Params[i]) {
			return false, false
		}
	}
	return false, true
}

// isSyncFunc reports whether m is a function of package sync/atomic, or a
// method that signals or waits on its receiver and does nothing else with
// it.
func isSyncFunc(m *types.Func) bool {
	if m.Pkg() == nil {
		return false
	}
	if _, ok := engine.MutexOpOf(m); ok {
		return true
	}
	switch name := m.Name(); {
	case m.Pkg().Path() == "sync/atomic":
		return true
	case isWaitGroupMethod(m):
		return name == "Add" || name == "Done" || name == "Wait" || name == "Go"
	case isGroupMethod(m):
		return name == "Go" || name == "TryGo" || name == "Wait" || name == "SetLimit"
	case isSemaphoreMethod(m):
		return name == "Acquire" || name == "TryAcquire" || name == "Release"
	}
	return false
}

// directCalls returns the instructions that run the function literal fn.
// ok is false if a value of fn has another use: unknown code can then run
// fn. A use is direct if it calls the value, starts it with a go statement,
// defers it, or gives it to a group that starts it.
func directCalls(fn *ssa.Function) (sites []ssa.CallInstruction, ok bool) {
	for _, b := range fn.Parent().Blocks {
		for _, instr := range b.Instrs {
			mc, isClosure := instr.(*ssa.MakeClosure)
			if !isClosure || mc.Fn != fn {
				continue
			}
			if mc.Referrers() == nil {
				return nil, false
			}
			for _, ref := range *mc.Referrers() {
				switch x := ref.(type) {
				case *ssa.DebugRef:
				case ssa.CallInstruction:
					common := x.Common()
					if common.Value == mc && !slices.Contains(common.Args, ssa.Value(mc)) {
						sites = append(sites, x)
						continue
					}
					call, isCall := x.(*ssa.Call)
					if !isCall {
						return nil, false
					}
					if arg, isGroup := groupFunc(call); !isGroup || arg != mc || common.Args[0] == mc {
						return nil, false
					}
					sites = append(sites, x)
				default:
					return nil, false
				}
			}
		}
	}
	return sites, len(sites) > 0
}

// startsGoroutine reports whether a call instruction is a go statement or
// a call of a group that starts a goroutine.
func startsGoroutine(site ssa.CallInstruction) bool {
	switch x := site.(type) {
	case *ssa.Go:
		return true
	case *ssa.Call:
		_, ok := groupFunc(x)
		return ok
	}
	return false
}

// calls returns the functions of the package that fn runs in its own
// goroutine, through calls and deferred calls whose target is certain,
// including fn.
func (c *checker) calls(fn *ssa.Function) map[*ssa.Function]bool {
	if out, ok := c.called[fn]; ok {
		return out
	}
	out := make(map[*ssa.Function]bool)
	var visit func(fn *ssa.Function)
	visit = func(fn *ssa.Function) {
		if out[fn] {
			return
		}
		out[fn] = true
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch instr.(type) {
				case *ssa.Call, *ssa.Defer:
					if callee := c.callee(instr.(ssa.CallInstruction)); callee != nil {
						visit(callee)
					}
				}
			}
		}
	}
	visit(fn)
	if c.called == nil {
		c.called = make(map[*ssa.Function]map[*ssa.Function]bool)
	}
	c.called[fn] = out
	return out
}

// audience holds the confined objects on which a goroutine, or a goroutine
// that can hear it, can signal. Only a wait for one of these objects can
// hear the goroutine.
type audience struct {
	conf    *confined
	objects map[ssa.Value]bool
}

type audienceKey struct {
	s    *summary
	at   ssa.Instruction
	body summaryKey
}

// audience returns the audience of the goroutine speaker of s. It returns
// nil if code that is not known can hear the speaker: the speaker, or a
// goroutine that hears it, can signal on an object that is not confined.
func (c *checker) audience(s *summary, speaker spawn) *audience {
	key := audienceKey{s, speaker.at, summaryKey{speaker.body, speaker.ctx.key()}}
	if a, ok := c.audiences[key]; ok {
		return a
	}
	a := c.newAudience(s, speaker)
	if c.audiences == nil {
		c.audiences = make(map[audienceKey]*audience)
	}
	c.audiences[key] = a
	return a
}

func (c *checker) newAudience(s *summary, speaker spawn) *audience {
	if speaker.body == nil || s.spawnsTruncated() || c.waitsForIdle() {
		return nil
	}
	conf := c.confinedIn(s.fn)
	if !c.followed(s, conf) {
		return nil
	}
	a := &audience{conf: conf, objects: make(map[ssa.Value]bool)}
	if !a.addSignals(c, speaker) {
		return nil
	}
	heard := make([]bool, len(s.spawns))
	for changed := true; changed; {
		changed = false
		for i, g := range s.spawns {
			if heard[i] || g.body == nil || !a.hearsIn(c, c.runs(g)) {
				continue
			}
			heard[i], changed = true, true
			if !a.addSignals(c, g) {
				return nil
			}
		}
	}
	return a
}

// followed reports whether the summary s has all the code that gets an object of conf, which is of the function of s. The checker keeps the
// result: it is the same for each speaker of s.
func (c *checker) followed(s *summary, conf *confined) bool {
	if known, ok := c.allFollowed[s]; ok {
		return known
	}
	type start struct {
		body *ssa.Function
		pos  token.Pos
	}
	runs, starts := maps.Clone(c.calls(s.fn)), make(map[start]bool)
	for _, g := range s.spawns {
		if g.body != nil {
			maps.Copy(runs, c.runs(g))
			starts[start{g.body, g.pos}] = true
		}
	}
	all := true
	// Each function that gets an object must run in the function of s or
	// in one of its goroutines. Other code that runs it is not known.
	for fn := range conf.holders {
		all = all && runs[fn]
	}
	// Each goroutine that gets an object must be one of the goroutines of
	// s. The summary leaves out a goroutine that is not certain to start.
	for site, fn := range conf.starts {
		all = all && starts[start{fn, site.Pos()}]
	}
	if c.allFollowed == nil {
		c.allFollowed = make(map[*summary]bool)
	}
	c.allFollowed[s] = all
	return all
}

// waitsForIdle reports whether code of the package can wait until other
// goroutines end or block, as testing/synctest does. Such a wait hears a
// goroutine without an object, in each goroutine that makes it. The
// audience then does not know who can hear.
func (c *checker) waitsForIdle() bool {
	if c.idle == nil {
		idle := slices.ContainsFunc(c.pass.Pkg.Imports(), func(pkg *types.Package) bool {
			return pkg.Path() == "testing/synctest"
		})
		idle = idle || c.orders.acquires(byIdle)
		c.idle = &idle
	}
	return *c.idle
}

// addSignals adds the objects on which the goroutine g can signal. It
// returns false if g can signal on an object that is not confined.
func (a *audience) addSignals(c *checker, g spawn) bool {
	if !g.quiet {
		// The group that starts the goroutine signals when it ends.
		call, ok := g.at.(*ssa.Call)
		if !ok {
			return false
		}
		if _, ok := groupFunc(call); !ok {
			return false
		}
		group := a.conf.alias[call.Call.Args[0]]
		if group == nil {
			return false
		}
		a.objects[group] = true
	}
	fns := c.runs(g)
	for fn := range fns {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if c.signalOf(instr).release == 0 {
					continue
				}
				if call, ok := instr.(ssa.CallInstruction); ok && c.runsOnly(call, fns) {
					continue // the instructions of the callee have their own check
				}
				objects, ok := a.conf.usedBy(instr)
				if !ok {
					return false
				}
				for _, object := range objects {
					a.objects[object] = true
				}
			}
		}
	}
	return true
}

// signalOf returns the order of an instruction, where a deferred call
// counts at its defer statement and not at the end of the function.
func (c *checker) signalOf(instr ssa.Instruction) order {
	switch x := instr.(type) {
	case *ssa.RunDefers:
		return order{}
	case *ssa.Defer:
		return c.orders.call(x)
	}
	return c.orders.of(instr)
}

// runsOnly reports whether a call runs functions of fns and nothing else.
func (c *checker) runsOnly(call ssa.CallInstruction, fns map[*ssa.Function]bool) bool {
	if _, isGo := call.(*ssa.Go); !isGo {
		callee := c.callee(call)
		return callee != nil && fns[callee]
	}
	callees := c.prog.Callees(call)
	return len(callees) > 0 && !slices.ContainsFunc(callees, func(fn *ssa.Function) bool { return !fns[fn] })
}

// usedBy returns the confined objects that an instruction signals on or
// waits for. ok is false if the instruction can also use another object.
func (conf *confined) usedBy(instr ssa.Instruction) (objects []ssa.Value, ok bool) {
	objects = conf.uses[instr]
	if sel, isSelect := instr.(*ssa.Select); isSelect {
		for _, st := range sel.States {
			if conf.alias[st.Chan] == nil && !engine.IsTimerChannel(st.Chan) && !isContextDone(st.Chan) {
				return objects, false
			}
		}
	}
	return objects, len(objects) > 0
}

// hearsIn reports whether a wait in one of the functions can hear the
// speaker.
func (a *audience) hearsIn(c *checker, fns map[*ssa.Function]bool) bool {
	for fn := range fns {
		for _, object := range a.conf.inFunc[fn] {
			if !a.objects[object] {
				continue
			}
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if c.signalOf(instr).acquire != 0 && slices.Contains(a.conf.uses[instr], object) {
						return true
					}
				}
			}
		}
	}
	return false
}

// hears reports whether an instruction can wait for the speaker: it uses
// an object of the audience, or it calls a function that does.
func (a *audience) hears(c *checker, instr ssa.Instruction) bool {
	if _, ok := instr.(*ssa.RunDefers); ok {
		return engine.AnyInstr(instr.Parent(), func(d ssa.Instruction) bool {
			_, ok := d.(*ssa.Defer)
			return ok && a.hears(c, d)
		})
	}
	if c.signalOf(instr).acquire&byIdle != 0 {
		return true // a wait for idle goroutines needs no object
	}
	for _, object := range a.conf.uses[instr] {
		if a.objects[object] {
			return true
		}
	}
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return false
	}
	callee := c.callee(call)
	if callee == nil {
		return false
	}
	for fn := range c.calls(callee) {
		for _, object := range a.conf.inFunc[fn] {
			if a.objects[object] {
				return true
			}
		}
	}
	return false
}

// unheard reports whether an instruction of the function of the summary
// cannot wait for the speaker, by the audience of the speaker.
func (h *hearing) unheard(instr ssa.Instruction) bool {
	if call, ok := instr.(*ssa.Call); ok && !h.c.passes(call).has(0) {
		return false // the call does not return
	}
	a := h.c.audience(h.s, h.speaker)
	return a != nil && !a.hears(h.c, instr)
}

// unheardCase is unheard for one case of a select statement.
func (h *hearing) unheardCase(st *ssa.SelectState) bool {
	a := h.c.audience(h.s, h.speaker)
	return a != nil && !a.objects[a.conf.alias[st.Chan]]
}
