package races

import (
	"cmp"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the accesses of a goroutine that are no evidence,
// because the function that starts the goroutine can know that they do
// not run.
//
// An access under a condition is evidence only if the condition can
// hold. The starter can make it false for all time:
//
//	s.closed = true
//	go func() {
//		if !s.closed {
//			s.n++
//		}
//	}()
//
// The summary of a goroutine body keeps, for each access, the memory
// that the conditions around the access read: its guards. An access is
// "decided" if the starter can change a guard before it starts the
// goroutine. An access is "blind" if a condition reads something that
// the analysis cannot name. Neither is evidence.
//
// Before falling back to this rule, launchGuard tries to establish a
// boolean or nil condition from a direct launch and a single private
// caller. Other callers can still make the access unreachable.

// maxHidden limits the hidden writes that one summary keeps.
const maxHidden = 64

// hiddenWrite is a write that a call can make on some paths of the
// callee. It is no evidence for a race, but it can decide a guard.
type hiddenWrite struct {
	at  ssa.Instruction // the call
	loc engine.Location
}

// withGuards returns the accesses of a goroutine body, each with its
// guards. It does not change the slice of the summary.
func (c *checker) withGuards(body *summary, accesses []access, call ssa.CallInstruction) []access {
	start, _ := call.(*ssa.Go)
	return c.guarded(body, accesses, false, start)
}

// guarded is withGuards for a function that a goroutine or a caller
// runs. A caller chooses the arguments of each call, so with strict set
// a condition on a parameter makes the access blind.
func (c *checker) guarded(body *summary, accesses []access, strict bool, start *ssa.Go) []access {
	r := guardReader{c: c, body: body, locator: c.locatorFor(body.ctx), strict: strict}
	guardedDefer := engine.AnyInstr(body.fn, func(instr ssa.Instruction) bool {
		d, ok := instr.(*ssa.Defer)
		return ok && hasGuards(d)
	})
	// Two branches can make the same access, so that the body makes it
	// on every path. Such an access needs no condition.
	covered := make(map[coverKey]bool)
	for _, a := range c.certain(body) {
		covered[keyOf(&a)] = true
	}
	type result struct {
		locs  []engine.Location
		blind bool
	}
	found := make(map[*ssa.BasicBlock]result)
	var out []access
	for i, a := range accesses {
		var ok bool
		if a.at == nil || a.at.Parent() != body.fn || (a.uncertain && covered[keyOf(&a)]) {
			continue
		}
		var res result
		if _, atEnd := a.at.(*ssa.RunDefers); atEnd {
			// A defer statement makes the access. The access does not
			// tell which. Without a condition around a defer statement,
			// the access runs when the function ends on any path.
			res.blind = guardedDefer
		} else if res, ok = found[a.at.Block()]; !ok {
			r.locs, r.blind, r.seen = nil, false, nil
			visitGuards(a.at, func(g guard) bool {
				if g.after {
					return true // the loop has ended
				}
				if g.loop && !strict {
					if g.counts() {
						return true
					}
					// Code that the analysis cannot follow can end the
					// loop. Only memory with a name can tell that the
					// loop does not run.
					sub := guardReader{c: c, body: body, locator: r.locator, strict: strict}
					sub.read(g)
					r.locs = append(r.locs, sub.locs...)
					return true
				}
				if runs, known := c.launchGuard(start, body.fn, g); known {
					if !runs {
						r.blind = true
					}
					return runs
				}
				if runs, known, reason := c.evalInitInvariant(a.at, g); known {
					if !runs {
						if c.cfg.Trace != nil {
							c.traceAt(a.pos, "goroutine-race: branch excluded (%s)", reason)
						}
						r.blind = true
					}
					return runs
				}
				r.read(g)
				return !r.blind
			})
			res = result{r.locs, r.blind}
			found[a.at.Block()] = res
		}
		if len(res.locs) == 0 && !res.blind {
			continue
		}
		if out == nil {
			out = slices.Clone(accesses)
		}
		out[i].guards = append(slices.Clip(out[i].guards), res.locs...)
		out[i].blind = out[i].blind || res.blind
		out[i].nilField = cmp.Or(out[i].nilField, c.nilField(a.at, a.loc))
	}
	if out == nil {
		return accesses
	}
	return out
}

// nilField names a field that must be nil for instr to run, or returns "". Such a branch can be
// there only for safety: possibly, the program always sets the field. A test of the memory at loc
// does not count, as in the first use of a value.
func (c *checker) nilField(instr ssa.Instruction, loc engine.Location) string {
	name := ""
	visitGuards(instr, func(g guard) bool {
		field, ok := engine.NilField(g.cond, g.holds)
		if !ok || g.after {
			return true
		}
		// The caller can know a longer path to the same memory.
		if tested, ok := c.locator().Locate(field); ok && strings.HasSuffix(loc.Path, tested.Path) {
			return true
		}
		if key, ok := engine.ResolveFieldKey(field); ok {
			name = key.String()
		}
		return name == ""
	})
	return name
}

// guardReader collects the memory that the conditions of one block read.
type guardReader struct {
	c       *checker
	body    *summary
	locator engine.Locator
	strict  bool // a parameter in a condition is state
	locs    []engine.Location
	blind   bool
	seen    map[ssa.Value]bool
}

// counts reports whether the condition of a loop compares a counter to
// a limit, or asks an iterator for the next element. The analysis takes
// it that such a loop runs: a container has elements.
func (g guard) counts() bool {
	switch cond := g.cond.(type) {
	case *ssa.BinOp:
		switch cond.Op {
		case token.LSS, token.LEQ, token.GTR, token.GEQ:
			return true
		}
	case *ssa.Extract:
		_, next := cond.Tuple.(*ssa.Next)
		return next
	}
	return false
}

// read adds the memory that one condition reads.
func (r *guardReader) read(g guard) {
	if g.isSelect() {
		return // the flow knows when a case can run
	}
	if r.strict && !holdsAtZero(g) {
		r.blind = true
		return
	}
	if g.comparesToNil(r.c.stable) {
		// The check rejects a missing value or an error. It reads the
		// state only if it loads the value from memory.
		cond := g.cond.(*ssa.BinOp)
		for _, v := range []ssa.Value{cond.X, cond.Y} {
			if isLoad(v) {
				r.value(v)
			}
		}
		return
	}
	r.value(g.cond)
}

// holdsAtZero reports whether the condition has the result that the
// instruction needs when each piece of memory that it reads holds its
// zero value. A new object is in that state until code sets it. With
// another result, the instruction possibly never runs:
//
//	g := &gate{}
//	go func() { g.run() }() // run does "if g.ready { g.n++ }"
//
// The function fails for a condition that it cannot compute.
func holdsAtZero(g guard) bool {
	result, ok := resultAtZero(g.cond)
	return ok && result == g.holds
}

func resultAtZero(cond ssa.Value) (result, ok bool) {
	switch x := cond.(type) {
	case *ssa.UnOp:
		if x.Op == token.NOT {
			result, ok = resultAtZero(x.X)
			return !result, ok
		}
		if v, isNil, ok := valueAtZero(x); ok && !isNil && v.Kind() == constant.Bool {
			return constant.BoolVal(v), true
		}
	case *ssa.BinOp:
		switch x.Op {
		case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
		default:
			return false, false
		}
		a, aNil, ok1 := valueAtZero(x.X)
		b, bNil, ok2 := valueAtZero(x.Y)
		if !ok1 || !ok2 || aNil != bNil {
			return false, false
		}
		if aNil {
			switch x.Op {
			case token.EQL:
				return true, true
			case token.NEQ:
				return false, true
			}
			return false, false
		}
		if a.Kind() != b.Kind() || a.Kind() == constant.Unknown {
			return false, false
		}
		if a.Kind() == constant.Bool && x.Op != token.EQL && x.Op != token.NEQ {
			return false, false
		}
		return constant.Compare(a, x.Op, b), true
	}
	return false, false
}

// valueAtZero returns the value of a constant, or the zero value of the
// memory that v loads. isNil is true for a nil value.
func valueAtZero(v ssa.Value) (value constant.Value, isNil, ok bool) {
	switch x := v.(type) {
	case *ssa.Const:
		return x.Value, x.Value == nil, x.Value != nil || !isBasic(x.Type())
	case *ssa.UnOp:
		if x.Op != token.MUL {
			break
		}
		basic, ok := x.Type().Underlying().(*types.Basic)
		if !ok {
			switch x.Type().Underlying().(type) {
			case *types.Pointer, *types.Map, *types.Slice, *types.Chan, *types.Signature, *types.Interface:
				return nil, true, true
			}
			break
		}
		switch info := basic.Info(); {
		case info&types.IsBoolean != 0:
			return constant.MakeBool(false), false, true
		case info&types.IsInteger != 0:
			return constant.MakeInt64(0), false, true
		case info&types.IsString != 0:
			return constant.MakeString(""), false, true
		}
	}
	return nil, false, false
}

func isBasic(t types.Type) bool {
	_, ok := t.Underlying().(*types.Basic)
	return ok
}

// value adds the memory from which the code computes v.
func (r *guardReader) value(v ssa.Value) {
	if r.blind || r.seen[v] {
		return
	}
	if r.seen == nil {
		r.seen = make(map[ssa.Value]bool)
	}
	r.seen[v] = true
	switch x := v.(type) {
	case *ssa.Const, *ssa.Function, *ssa.Builtin, *ssa.Global, *ssa.Alloc, *ssa.FieldAddr, *ssa.IndexAddr,
		*ssa.MakeChan, *ssa.MakeMap, *ssa.MakeSlice, *ssa.MakeClosure, *ssa.Select:
		// A constant, an address, or a new object is not state.
	case *ssa.Parameter, *ssa.FreeVar:
		// The goroutine got the value when it started.
		r.blind = r.strict
	case *ssa.UnOp:
		switch x.Op {
		case token.MUL:
			l, ok := r.locator.Locate(x.X)
			r.add(l, ok)
		case token.ARROW:
			// A channel gives the value. The flow knows the order.
		default:
			r.value(x.X)
		}
	case *ssa.BinOp, *ssa.Convert, *ssa.ChangeType, *ssa.ChangeInterface, *ssa.MakeInterface,
		*ssa.TypeAssert, *ssa.Field, *ssa.Extract, *ssa.Phi, *ssa.Index, *ssa.Next:
		for _, op := range x.(ssa.Instruction).Operands(nil) {
			r.value(*op)
		}
	case *ssa.Slice:
		r.value(x.X)
	case *ssa.Lookup:
		if _, isMap := x.X.Type().Underlying().(*types.Map); isMap {
			l, ok := r.locator.Contents(x.X)
			r.add(l, ok)
		} else {
			r.value(x.X)
		}
		r.value(x.Index)
	case *ssa.Range:
		if _, isMap := x.X.Type().Underlying().(*types.Map); isMap {
			l, ok := r.locator.Contents(x.X)
			r.add(l, ok)
		} else {
			r.value(x.X)
		}
	case *ssa.Call:
		r.call(x)
	default:
		r.blind = true
	}
}

// add records one piece of memory that a condition reads.
func (r *guardReader) add(l engine.Location, ok bool) {
	if !ok {
		r.blind = true
		return
	}
	if alloc, local := l.Root.(*ssa.Alloc); local && alloc.Parent() == r.body.fn {
		return // only this goroutine and its children know the variable
	}
	r.locs = append(r.locs, l)
}

// call adds the memory that decides the result of a call.
func (r *guardReader) call(call *ssa.Call) {
	common := call.Common()
	if _, builtin := common.Value.(*ssa.Builtin); !builtin {
		callee := common.StaticCallee()
		if callee == nil || callee.Pkg == nil {
			r.blind = true
			return
		}
		switch path := callee.Pkg.Pkg.Path(); {
		case isPurePackage(path):
		case path == "sync/atomic" || r.c.readsPlainly(call, callee, r.body.ctx):
			// The summary has the memory that the call reads.
			n := len(r.locs)
			for _, a := range r.body.accesses {
				if a.at == call {
					r.locs = append(r.locs, a.loc)
				}
			}
			if path == "sync/atomic" && len(r.locs) == n {
				r.blind = true
				return
			}
		default:
			r.blind = true
			return
		}
	}
	for _, arg := range common.Args {
		r.value(arg)
	}
}

// readsPlainly reports whether the summary of the caller has all the
// memory that a call of fn reads: fn is a function of the package that
// makes each access on every path and that calls nothing else that can
// read state.
func (c *checker) readsPlainly(call *ssa.Call, fn *ssa.Function, ctx context) bool {
	common := call.Common()
	target, known := c.target(call, common.Value, common.Args, ctx)
	if !known || target.fn != fn || len(fn.Blocks) == 0 {
		return false
	}
	inner := c.summary(fn, target.ctx)
	if inner == nil || len(c.certain(inner)) != len(inner.accesses) {
		return false
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			site, ok := instr.(ssa.CallInstruction)
			if !ok {
				continue
			}
			if _, builtin := site.Common().Value.(*ssa.Builtin); builtin {
				continue
			}
			callee := site.Common().StaticCallee()
			if callee == nil || callee.Pkg == nil {
				return false
			}
			if path := callee.Pkg.Pkg.Path(); path != "sync" && path != "sync/atomic" && !isPurePackage(path) {
				return false
			}
		}
	}
	return true
}

// movedGuards translates the guards of an access to the view of a
// caller. The access becomes blind if the caller cannot name a guard.
func movedGuards(a *access, move func(engine.Location) (engine.Location, bool)) {
	var out []engine.Location
	for _, l := range a.guards {
		if l, ok := move(l); ok {
			out = append(out, l)
		} else {
			a.blind = true
		}
	}
	a.guards = out
}

// importHidden adds to s the writes that a call of inner can make but
// does not make on every path.
func (c *checker) importHidden(s *summary, call ssa.CallInstruction, inner *summary, t target) {
	if len(inner.opaque) > 0 {
		// The call passes its arguments on to code without a summary.
		s.opaque = append(s.opaque, call)
	}
	s.hiddenFull = s.hiddenFull || inner.hiddenFull
	c.markCertainAccesses(inner)
	var move func(engine.Location) (engine.Location, bool)
	add := func(l engine.Location) {
		if move == nil {
			move = c.translator(s, call, inner, t)
		}
		if l, ok := move(l); ok {
			s.addHidden(call, l)
		}
	}
	for _, a := range inner.accesses {
		if a.uncertain && a.write && a.use == useMemory {
			add(a.loc)
		}
	}
	for _, h := range inner.hidden {
		add(h.loc)
	}
}

func (s *summary) addHidden(at ssa.Instruction, l engine.Location) {
	for _, h := range s.hidden {
		if h.at == at && h.loc.Same(l) {
			return
		}
	}
	if len(s.hidden) == maxHidden {
		s.hiddenFull = true
		return
	}
	s.hidden = append(s.hidden, hiddenWrite{at: at, loc: l})
}

// undecided returns the accesses of the goroutine g that can be evidence
// in the function of s. It drops each blind access, and each access with
// a guard that the function can change before it starts g.
func (c *checker) undecided(s *summary, g spawn) []access {
	guarded := false
	for _, x := range g.accesses {
		if x.blind || len(x.guards) > 0 {
			guarded = true
			break
		}
	}
	if !guarded {
		return g.accesses
	}
	if s.hiddenFull {
		// The function can change memory that the summary does not hold.
		var out []access
		for _, x := range g.accesses {
			if !x.blind && len(x.guards) == 0 {
				out = append(out, x)
			} else if c.meter != nil {
				c.meter.guarded[x.pos] = true
			}
		}
		return out
	}
	changed := c.changedBefore(s, g.at)
	out := make([]access, 0, len(g.accesses))
	for _, x := range g.accesses {
		if !x.blind && !slices.ContainsFunc(x.guards, func(l engine.Location) bool {
			if x.nested && !created(l, s.fn) {
				return true
			}
			return slices.ContainsFunc(changed, func(w engine.Location) bool { return canDecide(w, l) })
		}) {
			out = append(out, x)
		} else if c.meter != nil {
			c.meter.guarded[x.pos] = true
		}
	}
	return out
}

// changedBefore returns the memory that the function of s can change before the
// instruction start, which starts a goroutine.
func (c *checker) changedBefore(s *summary, start ssa.Instruction) []engine.Location {
	before := func(at ssa.Instruction) bool {
		return at == start || engine.MayPrecede(at, start, nil)
	}
	// changed holds the memory that the function can change before start.
	var changed []engine.Location
	for _, w := range s.accesses {
		if w.write && w.use == useMemory && before(w.at) && !keepsParameter(w.at) {
			changed = append(changed, w.loc)
		}
	}
	for _, h := range s.hidden {
		if before(h.at) {
			changed = append(changed, h.loc)
		}
	}
	// Code without a summary can change the memory that it gets.
	locator := c.locatorFor(s.ctx)
	for _, call := range s.opaque {
		if call == start || !engine.MayPrecede(call, start, nil) {
			continue
		}
		common := call.Common()
		values := common.Args
		if common.IsInvoke() {
			values = append([]ssa.Value{common.Value}, values...)
		}
		for _, v := range values {
			if l, ok := locator.Locate(unwrapMakeInterface(v)); ok {
				changed = append(changed, l)
			}
		}
	}
	return changed
}

// stoppedBy reports whether the function can make a guard of the access x false
// before the instruction start, which starts another goroutine:
//
//	go b.afterTimeout() // if !b.closing { close(b.done) }
//	if full && !b.closing {
//		b.closing = true
//		go b.end() // close(b.done)
//	}
func (c *checker) stoppedBy(s *summary, start ssa.Instruction, x access) bool {
	if len(x.guards) == 0 {
		return false
	}
	changed := c.changedBefore(s, start)
	return slices.ContainsFunc(x.guards, func(l engine.Location) bool {
		return slices.ContainsFunc(changed, func(w engine.Location) bool { return canDecide(w, l) })
	})
}

// created reports whether the location is in an object that fn makes.
// No code before fn can set the state of such an object.
func created(l engine.Location, fn *ssa.Function) bool {
	alloc, ok := l.Root.(*ssa.Alloc)
	if !ok || alloc.Parent() != fn {
		return false
	}
	if !strings.HasPrefix(l.Path, "*") {
		return true
	}
	// The root is a variable that holds a pointer to the object.
	v, ok := engine.SoleValue(alloc)
	if !ok {
		return false
	}
	_, made := v.(*ssa.Alloc)
	return made
}

// keepsParameter reports whether an instruction only puts a parameter
// in its variable. The caller made the state behind the parameter.
func keepsParameter(instr ssa.Instruction) bool {
	store, ok := instr.(*ssa.Store)
	if !ok {
		return false
	}
	_, param := store.Val.(*ssa.Parameter)
	_, variable := store.Addr.(*ssa.Alloc)
	return param && variable
}

// canDecide reports whether a write to w can change the value that a
// load of the guard gives. It is true if one location contains the
// other. Two elements of one container count as the same memory, because
// the analysis cannot tell that they differ.
func canDecide(w, guard engine.Location) bool {
	if w.Root != guard.Root {
		return false
	}
	long, short := container(w.Path), container(guard.Path)
	if len(long) < len(short) {
		long, short = short, long
	}
	rest, ok := strings.CutPrefix(long, short)
	return ok && (rest == "" || rest[0] == '.' || rest[0] == '*' || strings.HasSuffix(short, "*"))
}

// container cuts a path before its first step into a container or into
// unnamed state.
func container(path string) string {
	if i := strings.IndexByte(path, '['); i >= 0 {
		path = path[:i]
	}
	if i := strings.Index(path, engine.SomeState); i >= 0 {
		path = path[:i]
	}
	return path
}
