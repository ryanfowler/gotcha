package races

import (
	"fmt"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

func (c *checker) traceAt(pos token.Pos, format string, args ...any) {
	if c.cfg.Trace != nil && !c.cfg.FactsOnly && pos.IsValid() {
		c.cfg.Trace.Record(c.pass.Fset.Position(pos), fmt.Sprintf(format, args...))
	}
}

// checkAtomics implements mixed-atomic-access: a plain read or write of
// a struct field that other code uses with the functions of sync/atomic.
func (c *checker) checkAtomics() {
	atomics, plain := c.collectAtomicTouches(false)
	keys := slices.SortedFunc(maps.Keys(atomics), func(a, b engine.FieldKey) int {
		return c.before(atomics[a][0].Pos, atomics[b][0].Pos)
	})
	for _, key := range keys {
		sortBy(c, atomics[key], func(t *lockset.Touch) token.Pos { return t.Pos })
		for _, p := range plain[key] {
			if c.mayBePrivate(p) {
				c.traceAt(p.Pos, "mixed-atomic-access: %s silent (private or init-only)", key)
				continue
			}
			if c.startsAtomics(p, atomics[key]) {
				c.traceAt(p.Pos, "mixed-atomic-access: %s silent (only the same goroutine uses the field later)", key)
				continue
			}
			if c.isDead(p.At()) {
				c.traceAt(p.Pos, "mixed-atomic-access: %s silent (no run gets here)", key)
				continue
			}
			reported := false
			hasWrite := p.Kind == facts.AccessWrite
			for _, a := range atomics[key] {
				if a.Kind == facts.AccessWrite {
					hasWrite = true
				}
				if !c.conflictsWithAtomic(p, a) || c.isDead(a.At()) {
					continue
				}
				c.reportMixed(p, a, c.mixedClaim(p, atomics[key], plain[key]))
				reported = true
				break
			}
			if !reported {
				if !hasWrite {
					c.traceAt(p.Pos, "mixed-atomic-access: %s silent (read-only)", key)
				} else {
					c.traceAt(p.Pos, "mixed-atomic-access: %s silent (possible common lock)", key)
				}
			}
		}
	}
	c.checkAtomicGlobals()
	if !c.cfg.enabled(report.RuleMixedAtomic) {
		// The other checks need the facts of the dependencies. A run has them only if
		// the rule is enabled. The program cannot support a finding of these checks.
		return
	}
	if len(atomics) > 0 {
		c.checkAtomicStructDerefs(atomics)
	}
	c.exportAtomicFields(atomics, keys, plain)
	c.checkForeignAtomics()
}

// mixedClaim states that the plain access p runs while other code does one of the
// atomic writes that conflict with it. It returns nil if the code does not name the
// object, or if there is no such write.
func (c *checker) mixedClaim(p *lockset.Touch, atomics, plain []*lockset.Touch) *claim.Claim {
	if !p.BaseOK || p.Private {
		return nil
	}
	about := &claim.Claim{Use: claim.Access{Place: claim.PlaceAt(p.Fn, p.Base), Write: p.Kind == facts.AccessWrite, After: c.prog.WaitsBefore(p.At()), Tests: c.prog.TestsBefore(p.At()), Doubt: c.doubtOfClaim(p.At())}}
	for _, t := range slices.Concat(atomics, plain) {
		if t.Kind == facts.AccessWrite && !t.Private {
			about.Writers = append(about.Writers, claim.FuncID(t.Fn))
		}
	}
	for _, a := range atomics {
		if a.Kind == facts.AccessWrite && a.BaseOK && !a.Private && !c.isDead(a.At()) && c.conflictsWithAtomic(p, a) {
			about.Changes = append(about.Changes, claim.Access{Place: claim.PlaceAt(a.Fn, a.Base), Write: true, Atomic: true, After: c.prog.WaitsBefore(a.At()), Tests: c.prog.TestsBefore(a.At()), Doubt: c.doubtOfClaim(a.At())})
		}
	}
	if len(about.Changes) == 0 {
		return nil
	}
	return about
}

func (c *checker) collectAtomicTouches(exportedOnly bool) (map[engine.FieldKey][]*lockset.Touch, map[engine.FieldKey][]*lockset.Touch) {
	atomics := make(map[engine.FieldKey][]*lockset.Touch)
	plain := make(map[engine.FieldKey][]*lockset.Touch)
	var structPlain []*lockset.Touch
	var privatePlain []*lockset.Touch
	for _, fn := range c.prog.Funcs {
		fi := c.locks[fn]
		if fi == nil {
			continue
		}
		for _, t := range fi.Touches {
			if t.Field.PkgPath != c.pass.Pkg.Path() || t.Once || c.skip(t.Pos) {
				continue
			}
			if exportedOnly {
				r, _ := utf8.DecodeRuneInString(t.Field.FieldName)
				if r == utf8.RuneError || !unicode.IsUpper(r) {
					continue
				}
			}
			if t.Private {
				if !t.Atomic && isDirect(t.Addr) && (isWord(t.Var.Type()) || (!exportedOnly && isAggregate(t.Var.Type()))) {
					privatePlain = append(privatePlain, t)
				}
				continue
			}
			switch {
			case isWord(t.Var.Type()):
				if t.Atomic {
					atomics[t.Field] = append(atomics[t.Field], t)
				} else if isDirect(t.Addr) {
					plain[t.Field] = append(plain[t.Field], t)
				}
			case t.Atomic && isTypedAtomic(t.Var.Type()) != "":
				atomics[t.Field] = append(atomics[t.Field], t)
			case !exportedOnly && !t.Atomic && isDirect(t.Addr) && isAggregate(t.Var.Type()):
				structPlain = append(structPlain, t)
			}
		}
	}
	if len(atomics) > 0 {
		for _, t := range structPlain {
			for _, key := range containedFieldKeys(t.Field, t.Var.Type()) {
				if len(atomics[key]) > 0 {
					plain[key] = append(plain[key], t)
				}
			}
		}
		var escCache map[paramEscapeKey]bool
		for _, t := range privatePlain {
			if t.Fn.Name() == "init" || strings.HasPrefix(t.Fn.Name(), "init#") {
				continue
			}
			var keys []engine.FieldKey
			if isWord(t.Var.Type()) {
				if len(atomics[t.Field]) > 0 {
					keys = []engine.FieldKey{t.Field}
				}
			} else {
				for _, key := range containedFieldKeys(t.Field, t.Var.Type()) {
					if len(atomics[key]) > 0 {
						keys = append(keys, key)
					}
				}
			}
			if len(keys) == 0 {
				continue
			}
			if escCache == nil {
				escCache = make(map[paramEscapeKey]bool)
			}
			if c.escapedViaCallBefore(t, escCache) {
				for _, key := range keys {
					plain[key] = append(plain[key], t)
				}
			}
		}
	}
	return atomics, plain
}

func (c *checker) hasPrecedingSignal(fn *ssa.Function, instr ssa.Instruction) bool {
	f := c.flow(fn)
	if !f.freeAt(instr).has(bySignal) {
		return true
	}
	// A preceding call that can acquire bySignal (e.g. waitTimeout(done))
	// or a phi merging paths that differ in bySignal (e.g. ok := false; select
	// { case <-done: ok = true; ... }; if ok { ... }) may have already
	// synchronized this path.
	guarded := false
	engine.Conditions(instr, func(branch *ssa.If, _ bool) {
		if c.condDependsOnSignal(f, branch.Cond, 0) {
			guarded = true
		}
	})
	return guarded
}

func (c *checker) condDependsOnSignal(f *flow, v ssa.Value, depth int) bool {
	if v == nil || depth > 4 {
		return false
	}
	switch x := v.(type) {
	case *ssa.Call:
		return c.orders.of(x).acquire&bySignal != 0
	case *ssa.Extract:
		return c.condDependsOnSignal(f, x.Tuple, depth+1)
	case *ssa.BinOp:
		return c.condDependsOnSignal(f, x.X, depth+1) || c.condDependsOnSignal(f, x.Y, depth+1)
	case *ssa.UnOp:
		return c.condDependsOnSignal(f, x.X, depth+1)
	case *ssa.Phi:
		for _, e := range x.Edges {
			if c.condDependsOnSignal(f, e, depth+1) {
				return true
			}
		}
		seenFree, seenSynced := false, false
		for _, pred := range x.Block().Preds {
			if len(pred.Instrs) == 0 {
				continue
			}
			last := pred.Instrs[len(pred.Instrs)-1]
			s := f.freeAt(last) & f.passes(last) & without(f.left(pred, x.Block(), nil, nil)|acquiredBy(engine.SelectedCase(pred, x.Block())))
			if s.has(bySignal) {
				seenFree = true
			} else {
				seenSynced = true
			}
		}
		return seenFree && seenSynced
	}
	return false
}

type paramEscapeKey struct {
	fn  *ssa.Function
	idx int
}

// escapedViaCallBefore reports whether the local allocation behind t was
// passed to a package-local callee that escapes that parameter before t.Addr.
func (c *checker) escapedViaCallBefore(t *lockset.Touch, cache map[paramEscapeKey]bool) bool {
	root := engine.ObjectRoot(t.Addr.X)
	alloc, ok := root.(*ssa.Alloc)
	if !ok || alloc.Parent() != t.Fn {
		return false
	}
	escapes := engine.CallEscapes(alloc, func(call *ssa.Call, argIdx int) bool {
		return c.callArgEscapes(call, argIdx, cache, 0)
	})
	for _, esc := range escapes {
		if engine.MayPrecede(esc, t.Addr, alloc) {
			return true
		}
	}
	return false
}

func (c *checker) callArgEscapes(call *ssa.Call, argIdx int, cache map[paramEscapeKey]bool, depth int) bool {
	if depth > 8 {
		return false
	}
	callees := c.prog.Callees(call)
	if len(callees) == 0 && (call.Call.IsInvoke() || argIdx > 0) && c.prog.CanResolveDynamic(call) {
		callees = wrappedCallees(c.prog.CallGraph(), call)
	}
	if len(callees) == 0 {
		return false
	}
	paramIdx := argIdx
	if call.Call.IsInvoke() {
		paramIdx++
	}
	for _, callee := range callees {
		if callee.Pkg != c.prog.SSA.Pkg || len(callee.Blocks) == 0 || paramIdx >= len(callee.Params) {
			continue
		}
		key := paramEscapeKey{callee, paramIdx}
		if res, ok := cache[key]; ok {
			if res {
				return true
			}
			continue
		}
		cache[key] = false // break cycles conservatively
		res := len(engine.CallEscapes(callee.Params[paramIdx], func(inner *ssa.Call, innerArg int) bool {
			return c.callArgEscapes(inner, innerArg, cache, depth+1)
		})) > 0
		cache[key] = res
		if res {
			return true
		}
	}
	return false
}

// verb returns the past participle used in mixed-atomic-access messages.
func verb(write bool) string {
	if write {
		return "written"
	}
	return "read"
}

// reportMixed reports the plain access p and the atomic access a.
func (c *checker) reportMixed(p, a *lockset.Touch, about *claim.Claim) {
	pVerb := verb(p.Kind == facts.AccessWrite)
	aVerb := verb(a.Kind == facts.AccessWrite)
	hint := fmt.Sprintf("use sync/atomic for every access, or the type atomic.%s", atomicType(a.Var.Type()))
	if ta := isTypedAtomic(a.Var.Type()); ta != "" {
		hint = fmt.Sprintf("do not copy a struct containing atomic.%s by value", ta)
	}
	msg := fmt.Sprintf("field %s is %s without sync/atomic, but it is %s atomically at %s; %s",
		p.Field, pVerb, aVerb, c.at(a.Pos), hint)
	if p.Field != a.Field {
		msg = fmt.Sprintf("field %s (containing %s) is %s without sync/atomic, but %s is %s atomically at %s; %s",
			p.Field, a.Field, pVerb, a.Field, aVerb, c.at(a.Pos), hint)
	}
	var fixes []analysis.SuggestedFix
	if p.Field == a.Field {
		fixes = c.mixedAtomicFix(p.Pos, p.Var, p.Var.Type(), p.Kind == facts.AccessWrite)
	}
	c.emitClaim(p.Fn, report.RuleMixedAtomic, p.Pos, a.Field.String(), fmt.Sprintf("%s is accessed with and without sync/atomic", a.Field), msg,
		[]report.Evidence{
			{Pos: a.Pos, Label: fmt.Sprintf("%s %s atomically", a.Field, aVerb), Kind: report.StepConflict},
			{Pos: p.Pos, Label: fmt.Sprintf("%s %s without sync/atomic", p.Field, pVerb), Kind: report.StepConflict},
		}, fixes, about)
}

func isAggregate(t types.Type) bool {
	switch t.Underlying().(type) {
	case *types.Struct, *types.Array:
		return true
	}
	return false
}

// containedFieldKeys returns the canonical keys of all fields embedded by
// value inside a struct or array field of type t.
func containedFieldKeys(owner engine.FieldKey, t types.Type) []engine.FieldKey {
	var out []engine.FieldKey
	visitContainedFields(nil, owner, t, func(_ *types.Package, key engine.FieldKey) { out = append(out, key) })
	return out
}

// visitContainedFields calls yield for each key of containedFieldKeys, with the
// package that key names. ownerPkg is the package of owner.
func visitContainedFields(ownerPkg *types.Package, owner engine.FieldKey, t types.Type, yield func(*types.Package, engine.FieldKey)) {
	var visit func(pkg *types.Package, parent engine.FieldKey, hasParent bool, typ types.Type)
	visit = func(pkg *types.Package, parent engine.FieldKey, hasParent bool, typ types.Type) {
		switch u := typ.Underlying().(type) {
		case *types.Array:
			visit(pkg, parent, false, u.Elem())
		case *types.Struct:
			named, isNamed := types.Unalias(typ).(*types.Named)
			var base engine.FieldKey
			var ok bool
			if isNamed {
				obj := named.Origin().Obj()
				if obj.Pkg() != nil && obj.Parent() == obj.Pkg().Scope() {
					base = engine.FieldKey{PkgPath: obj.Pkg().Path(), TypeName: obj.Name()}
					pkg = obj.Pkg()
					ok = true
				}
			} else if hasParent {
				base = parent
				ok = true
			}
			for i := range u.NumFields() {
				f := u.Field(i)
				var fkey engine.FieldKey
				if ok {
					fkey = base
					if fkey.FieldName == "" {
						fkey.FieldName = f.Name()
					} else {
						fkey.FieldName += "." + f.Name()
					}
					if isWord(f.Type()) || isTypedAtomic(f.Type()) != "" {
						yield(pkg, fkey)
					}
				}
				if isTypedAtomic(f.Type()) == "" && isAggregate(f.Type()) {
					visit(pkg, fkey, ok, f.Type())
				}
			}
		}
	}
	visit(ownerPkg, owner, true, t)
}

// conflictsWithAtomic reports whether a plain access p and an atomic
// access a of one field can race. Two reads do not. Two accesses that
// can both hold a lock are assumed to hold the same one: a common design
// changes a field under a mutex and lets other code load it atomically.
func (c *checker) conflictsWithAtomic(p, a *lockset.Touch) bool {
	if p.Kind != facts.AccessWrite && a.Kind != facts.AccessWrite {
		return false
	}
	if !c.mayHoldLock(p) || !c.mayHoldLock(a) {
		return true
	}
	// If one side holds only unexported package-local locks (and no unknown
	// caller locks) while the other side is a closure that only escapes to
	// external packages and holds no locks itself, the external caller cannot
	// hold those unexported locks.
	if c.externalClosureCannotShareLock(a, p) || c.externalClosureCannotShareLock(p, a) {
		return true
	}
	return false
}

// mayBePrivate reports whether a plain access can be one that no other
// goroutine can disturb: the object can be new, or the code before the
// access can wait for the goroutines that use the field.
func (c *checker) mayBePrivate(t *lockset.Touch) bool {
	if t.MaybePrivate || (t.Ambiguous && t.Fn.Parent() != nil) {
		return true
	}
	shared := c.blindAdd(t)
	start := shared
	if start == nil && len(t.Fn.Blocks) > 0 && len(t.Fn.Blocks[0].Instrs) > 0 {
		start = t.Fn.Blocks[0].Instrs[0]
	}
	if start == nil || start == t.Addr {
		return false
	}
	if start != shared && c.orders.of(start).acquire&bySignal != 0 {
		return true
	}
	// Only suppress when every path from start (entry or blindAdd) to t.Addr
	// passes through a synchronizing signal (e.g. <-done, wg.Wait). A signal
	// that occurs only after t.Addr inside a loop body (such as
	// `for { if r.ended < r.started { cond.Wait() } }`) has not run on
	// iteration 0.
	stop := func(instr ssa.Instruction) bool {
		return instr != shared && instr != t.Addr && c.orders.of(instr).acquire&bySignal != 0
	}
	return !engine.Reaches(start, t.Addr, stop, nil)
}

// startsAtomics reports whether the write p comes before all atomic accesses of its field,
// in the same goroutine: only the function of p calls the functions with these accesses,
// and it does so after p.
//
//	p.offset = 0
//	p.scan() // the only function that uses p.offset
func (c *checker) startsAtomics(p *lockset.Touch, atomics []*lockset.Touch) bool {
	if p.Kind != facts.AccessWrite || token.IsExported(p.Field.FieldName) {
		return false
	}
	scans, names := make(map[*ssa.Function]bool), make(map[string]bool)
	for _, a := range atomics {
		obj := a.Fn.Object()
		if obj == nil || obj.Exported() || a.Fn == p.Fn {
			return false
		}
		scans[a.Fn], names[a.Fn.Name()] = true, true
	}
	var operands []*ssa.Value
	called := make(map[*ssa.Function]bool)
	for _, fn := range c.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if dynamic, ok := instr.(ssa.CallInstruction); ok && dynamic.Common().IsInvoke() && names[dynamic.Common().Method.Name()] {
					return false // an interface can have the method
				}
				operands = instr.Operands(operands[:0])
				if !slices.ContainsFunc(operands, func(v *ssa.Value) bool {
					callee, ok := (*v).(*ssa.Function)
					return ok && scans[callee]
				}) {
					continue
				}
				call, ok := instr.(*ssa.Call)
				if !ok || fn != p.Fn || call.Call.StaticCallee() == nil || !scans[call.Call.StaticCallee()] || !engine.Dominates(p.Addr, call) {
					return false
				}
				called[call.Call.StaticCallee()] = true
			}
		}
	}
	return len(called) == len(scans)
}

// blindAdd returns an atomic addition to the field of t that always runs
// before t and whose result is not used, as in
//
//	atomic.AddUint32(&r.next, 1)
//	return pool[r.next%n]
//
// The addition shows that other goroutines can use the field at that
// point, and it does not tell the function what they did. Thus a wait
// before the addition does not matter. It returns nil if there is none.
//
// The result of an addition can tell that this goroutine is the last one,
// as for a reference count. Such an addition does not count.
func (c *checker) blindAdd(t *lockset.Touch) ssa.Instruction {
	for _, o := range c.locks[t.Fn].Touches {
		if !o.Atomic || o.Field != t.Field || !sameObject(o, t) {
			continue
		}
		for _, ref := range *o.Addr.Referrers() {
			call, ok := ref.(*ssa.Call)
			if !ok || len(*call.Referrers()) > 0 || !engine.Dominates(call, t.Addr) {
				continue
			}
			if fn := call.Call.StaticCallee(); fn != nil && fn.Pkg != nil && fn.Pkg.Pkg.Path() == "sync/atomic" && strings.HasPrefix(fn.Name(), "Add") {
				return call
			}
		}
	}
	return nil
}

// sameObject reports whether two accesses in one function use a field of
// the same struct.
func sameObject(a, b *lockset.Touch) bool {
	return a.Addr.X == b.Addr.X || a.BaseOK && b.BaseOK && a.Base == b.Base
}

// isDirect reports whether the code only loads from and stores to a
// field address. An address that the code passes on can be used
// atomically elsewhere.
func isDirect(addr *ssa.FieldAddr) bool {
	for _, ref := range *addr.Referrers() {
		switch r := ref.(type) {
		case *ssa.UnOp, *ssa.DebugRef:
		case *ssa.Store:
			if r.Addr != addr {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// isWord reports whether the functions of sync/atomic work on type t.
func isWord(t types.Type) bool { return wordAtomicType(t) != "" }

// isTypedAtomic returns the sync/atomic type name (e.g. "Int64", "Bool",
// "Pointer", "Value") if t is a typed atomic struct from sync/atomic.
func isTypedAtomic(t types.Type) string {
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Origin().Obj().Pkg() == nil || named.Origin().Obj().Pkg().Path() != "sync/atomic" {
		return ""
	}
	switch named.Origin().Obj().Name() {
	case "Int32", "Int64", "Uint32", "Uint64", "Uintptr", "Bool", "Pointer", "Value":
		return named.Origin().Obj().Name()
	}
	return ""
}

// atomicType returns the name of the type of sync/atomic that replaces a
// field of type t (or the typed atomic name itself), or "" if there is none.
func atomicType(t types.Type) string {
	if name := isTypedAtomic(t); name != "" {
		return name
	}
	return wordAtomicType(t)
}

func wordAtomicType(t types.Type) string {
	basic, ok := t.Underlying().(*types.Basic)
	if !ok {
		return ""
	}
	switch basic.Kind() {
	case types.Int32:
		return "Int32"
	case types.Int64:
		return "Int64"
	case types.Uint32:
		return "Uint32"
	case types.Uint64:
		return "Uint64"
	case types.Uintptr:
		return "Uintptr"
	case types.UnsafePointer:
		return "Pointer"
	}
	return ""
}
