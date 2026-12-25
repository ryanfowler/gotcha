package races

import (
	"fmt"
	"go/ast"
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
	"github.com/ryanfowler/gotcha/internal/reach"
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
			reported := false
			hasWrite := p.Kind == facts.AccessWrite
			for _, a := range atomics[key] {
				if a.Kind == facts.AccessWrite {
					hasWrite = true
				}
				if !c.conflictsWithAtomic(p, a) {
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
	about := &claim.Claim{Use: claim.Access{Place: claim.PlaceAt(p.Fn, p.Base), Write: p.Kind == facts.AccessWrite, Ordered: reach.WaitsBefore(p.At())}}
	for _, t := range slices.Concat(atomics, plain) {
		if t.Kind == facts.AccessWrite && !t.Private {
			about.Writers = append(about.Writers, claim.FuncID(t.Fn))
		}
	}
	for _, a := range atomics {
		if a.Kind == facts.AccessWrite && a.BaseOK && !a.Private && c.conflictsWithAtomic(p, a) {
			about.Changes = append(about.Changes, claim.Access{Place: claim.PlaceAt(a.Fn, a.Base), Write: true, Atomic: true})
		}
	}
	if len(about.Changes) == 0 {
		return nil
	}
	return about
}

// exportAtomicsOnly collects only exported struct-field atomic/plain touches
// needed to export the package's AtomicFields fact, skipping all diagnostic
// reporting and foreign/global checks.
func (c *checker) exportAtomicsOnly() {
	if skipAtomicFacts(c.pass.Pkg.Path()) {
		return
	}
	atomics, plain := c.collectAtomicTouches(true)
	keys := slices.SortedFunc(maps.Keys(atomics), func(a, b engine.FieldKey) int {
		return c.before(atomics[a][0].Pos, atomics[b][0].Pos)
	})
	c.exportAtomicFields(atomics, keys, plain)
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

func (c *checker) exportAtomicFields(atomics map[engine.FieldKey][]*lockset.Touch, keys []engine.FieldKey, plain map[engine.FieldKey][]*lockset.Touch) {
	if skipAtomicFacts(c.pass.Pkg.Path()) {
		return
	}
	var af facts.AtomicFields
	for _, key := range keys {
		r, _ := utf8.DecodeRuneInString(key.FieldName)
		if r == utf8.RuneError || !unicode.IsUpper(r) {
			continue
		}
		var item facts.AtomicField
		item.Key = key
		for _, a := range atomics[key] {
			if item.AtomicType == "" {
				item.AtomicType = atomicType(a.Var.Type())
			}
			isWrite := a.Kind == facts.AccessWrite
			unlocked := !c.mayHoldLock(a)
			item.Write = item.Write || isWrite
			item.Unlocked = item.Unlocked || unlocked
			if isWrite && unlocked {
				item.UnlockedWrite = true
			}
		}
		af.Fields = append(af.Fields, item)
	}
	plainKeys := slices.SortedFunc(maps.Keys(plain), func(a, b engine.FieldKey) int {
		return strings.Compare(a.String(), b.String())
	})
	for _, key := range plainKeys {
		r, _ := utf8.DecodeRuneInString(key.FieldName)
		if r == utf8.RuneError || !unicode.IsUpper(r) {
			continue
		}
		var item facts.PlainField
		item.Key = key
		hasAny := false
		for _, p := range plain[key] {
			if p.Field != key || c.mayBePrivate(p) {
				continue
			}
			hasAny = true
			isWrite := p.Kind == facts.AccessWrite
			unlocked := !c.mayHoldLock(p)
			item.Write = item.Write || isWrite
			item.Unlocked = item.Unlocked || unlocked
			if isWrite && unlocked {
				item.UnlockedWrite = true
			}
		}
		if hasAny {
			af.Plain = append(af.Plain, item)
		}
	}
	if len(af.Fields) > 0 || len(af.Plain) > 0 {
		c.pass.ExportPackageFact(&af)
	}
}

// foreignAtomics holds the AtomicFields facts of the packages that declare the
// fields that this package uses. It imports the fact of a package on its first
// use: a program has many more packages than this package uses fields of.
type foreignAtomics struct {
	pass   *analysis.Pass
	loaded map[*types.Package]bool
	fields map[engine.FieldKey]facts.AtomicField
	plains map[engine.FieldKey]facts.PlainField
}

func (f *foreignAtomics) load(pkg *types.Package) {
	if pkg == nil || pkg == f.pass.Pkg || f.loaded[pkg] {
		return
	}
	f.loaded[pkg] = true
	var af facts.AtomicFields
	if skipAtomicFacts(pkg.Path()) || !f.pass.ImportPackageFact(pkg, &af) {
		return
	}
	for _, field := range af.Fields {
		f.fields[field.Key] = field
	}
	for _, field := range af.Plain {
		f.plains[field.Key] = field
	}
}

// atomic returns how pkg uses its field key with sync/atomic.
func (f *foreignAtomics) atomic(pkg *types.Package, key engine.FieldKey) (facts.AtomicField, bool) {
	f.load(pkg)
	field, ok := f.fields[key]
	return field, ok
}

// plain returns how pkg uses its field key without sync/atomic.
func (f *foreignAtomics) plain(pkg *types.Package, key engine.FieldKey) (facts.PlainField, bool) {
	f.load(pkg)
	field, ok := f.plains[key]
	return field, ok
}

// fieldOwner returns the package of the named struct type that
// engine.ResolveFieldKey gives for fa, or nil.
func fieldOwner(fa *ssa.FieldAddr) *types.Package {
	for fa != nil {
		if named, ok := types.Unalias(fa.X.Type().Underlying().(*types.Pointer).Elem()).(*types.Named); ok {
			return named.Origin().Obj().Pkg()
		}
		// The struct has no name: it is a field of another struct.
		fa, _ = fa.X.(*ssa.FieldAddr)
	}
	return nil
}

func (c *checker) checkForeignAtomics() {
	foreign := &foreignAtomics{
		pass:   c.pass,
		loaded: make(map[*types.Package]bool),
		fields: make(map[engine.FieldKey]facts.AtomicField),
		plains: make(map[engine.FieldKey]facts.PlainField),
	}
	verb := func(k facts.AccessKind) string {
		if k == facts.AccessWrite {
			return "written"
		}
		return "read"
	}
	for _, fn := range c.prog.Funcs {
		fi := c.locks[fn]
		if fi == nil {
			continue
		}
		for _, t := range fi.Touches {
			if t.Field.PkgPath == c.pass.Pkg.Path() || t.Private || t.Once || c.skip(t.Pos) {
				continue
			}
			if t.Atomic {
				if !isWord(t.Var.Type()) {
					continue
				}
				if pf, ok := foreign.plain(fieldOwner(t.Addr), t.Field); ok {
					aLocked := c.mayHoldLock(t)
					var conflict bool
					if t.Kind == facts.AccessWrite {
						conflict = !aLocked || pf.Unlocked
					} else {
						conflict = pf.Write && (!aLocked || pf.UnlockedWrite)
					}
					if conflict {
						c.emit(t.Fn, report.RuleMixedAtomic, t.Pos, t.Field.String(), fmt.Sprintf("%s is accessed with and without sync/atomic", t.Field),
							fmt.Sprintf("field %s is %s atomically here, but it is accessed without sync/atomic in %s; use sync/atomic for every access, or the type atomic.%s",
								t.Field, verb(t.Kind), pf.Key.PkgPath, atomicType(t.Var.Type())),
							[]report.Evidence{
								{Pos: t.Pos, Label: fmt.Sprintf("%s %s atomically", t.Field, verb(t.Kind)), Kind: report.StepConflict},
							})
					}
				}
				continue
			}
			if !isDirect(t.Addr) {
				continue
			}
			var matched []facts.AtomicField
			if isWord(t.Var.Type()) {
				if fa, ok := foreign.atomic(fieldOwner(t.Addr), t.Field); ok {
					matched = []facts.AtomicField{fa}
				}
			} else if isAggregate(t.Var.Type()) {
				visitContainedFields(fieldOwner(t.Addr), t.Field, t.Var.Type(), func(pkg *types.Package, key engine.FieldKey) {
					if fa, ok := foreign.atomic(pkg, key); ok {
						matched = append(matched, fa)
					}
				})
			}
			if len(matched) == 0 || c.mayBePrivate(t) {
				continue
			}
			pLocked := c.mayHoldLock(t)
			for _, fa := range matched {
				var conflict bool
				if t.Kind == facts.AccessWrite {
					conflict = !pLocked || fa.Unlocked
				} else {
					conflict = fa.Write && (!pLocked || fa.UnlockedWrite)
				}
				if !conflict {
					continue
				}
				msg := fmt.Sprintf("field %s is %s without sync/atomic, but it is accessed atomically in %s; use sync/atomic for every access, or the type atomic.%s",
					t.Field, verb(t.Kind), fa.Key.PkgPath, fa.AtomicType)
				if t.Field != fa.Key {
					msg = fmt.Sprintf("field %s (containing %s) is %s without sync/atomic, but %s is accessed atomically in %s; use sync/atomic for every access, or the type atomic.%s",
						t.Field, fa.Key, verb(t.Kind), fa.Key, fa.Key.PkgPath, fa.AtomicType)
				}
				var fixes []analysis.SuggestedFix
				if t.Field == fa.Key {
					fixes = c.mixedAtomicFix(t.Pos, t.Var, t.Var.Type(), t.Kind == facts.AccessWrite)
				}
				c.emitClaim(t.Fn, report.RuleMixedAtomic, t.Pos, fa.Key.String(), fmt.Sprintf("%s is accessed with and without sync/atomic", fa.Key), msg,
					[]report.Evidence{
						{Pos: t.Pos, Label: fmt.Sprintf("%s %s without sync/atomic", t.Field, verb(t.Kind)), Kind: report.StepConflict},
					}, fixes, nil)
				break
			}
		}
	}
}

type globalAccess struct {
	fn      *ssa.Function
	instr   ssa.Instruction
	pos     token.Pos
	write   bool
	mayLock bool
}

// checkAtomicGlobals implements mixed-atomic-access for package-level
// variables of atomic word types.
func (c *checker) checkAtomicGlobals() {
	atomics := make(map[*ssa.Global][]globalAccess)
	plain := make(map[*ssa.Global][]globalAccess)
	for _, fn := range c.prog.Funcs {
		if fn.Signature.Recv() == nil && (fn.Name() == "init" || strings.HasPrefix(fn.Name(), "init#")) {
			continue
		}
		fi := c.locks[fn]
		if fi != nil && fi.Entry.Once {
			continue
		}
		var held map[ssa.Instruction]heldLocks
		entryLock := fi != nil && (len(fi.Entry.Locks) > 0 || len(fi.Entry.Maybe) > 0 || fi.Entry.Unknown || fi.Opaque)
		mayLockAt := func(instr ssa.Instruction) bool {
			if entryLock {
				return true
			}
			if held == nil {
				held = c.heldIn(fn)
			}
			return len(held[instr]) > 0
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if c.skip(engine.PosOf(instr)) {
					continue
				}
				switch x := instr.(type) {
				case *ssa.Call:
					callee := x.Call.StaticCallee()
					if callee == nil || callee.Signature.Recv() != nil || len(x.Call.Args) == 0 ||
						callee.Object() == nil || callee.Object().Pkg() == nil || callee.Object().Pkg().Path() != "sync/atomic" {
						continue
					}
					g, ok := x.Call.Args[0].(*ssa.Global)
					if !ok || g.Pkg != c.prog.SSA.Pkg {
						continue
					}
					ptr, ok := g.Type().Underlying().(*types.Pointer)
					if !ok || !isWord(ptr.Elem()) {
						continue
					}
					atomics[g] = append(atomics[g], globalAccess{
						fn: fn, instr: instr, pos: engine.PosOf(instr),
						write:   !strings.HasPrefix(callee.Name(), "Load"),
						mayLock: mayLockAt(instr),
					})
				case *ssa.Store:
					g, ok := x.Addr.(*ssa.Global)
					if !ok || g.Pkg != c.prog.SSA.Pkg {
						continue
					}
					ptr, ok := g.Type().Underlying().(*types.Pointer)
					if !ok || !isWord(ptr.Elem()) {
						continue
					}
					plain[g] = append(plain[g], globalAccess{
						fn: fn, instr: instr, pos: engine.PosOf(instr),
						write:   true,
						mayLock: mayLockAt(instr),
					})
				case *ssa.UnOp:
					if x.Op != token.MUL {
						continue
					}
					g, ok := x.X.(*ssa.Global)
					if !ok || g.Pkg != c.prog.SSA.Pkg {
						continue
					}
					ptr, ok := g.Type().Underlying().(*types.Pointer)
					if !ok || !isWord(ptr.Elem()) {
						continue
					}
					plain[g] = append(plain[g], globalAccess{
						fn: fn, instr: instr, pos: engine.PosOf(instr),
						write:   false,
						mayLock: mayLockAt(instr),
					})
				}
			}
		}
	}
	globals := slices.SortedFunc(maps.Keys(atomics), func(a, b *ssa.Global) int {
		return c.before(atomics[a][0].pos, atomics[b][0].pos)
	})
	verb := func(write bool) string {
		if write {
			return "written"
		}
		return "read"
	}
	for _, g := range globals {
		if len(plain[g]) == 0 {
			continue
		}
		sortBy(c, atomics[g], func(a globalAccess) token.Pos { return a.pos })
		// When a load and a store share one position (e.g. g++), process
		// the write first so the finding reports the write and can be fixed.
		slices.SortStableFunc(plain[g], func(a, b globalAccess) int {
			if cmpPos := c.before(a.pos, b.pos); cmpPos != 0 {
				return cmpPos
			}
			if a.write != b.write {
				if a.write {
					return -1
				}
				return 1
			}
			return 0
		})
		elemType := g.Type().Underlying().(*types.Pointer).Elem()
		for _, p := range plain[g] {
			if c.hasPrecedingSignal(p.fn, p.instr) {
				c.traceAt(p.pos, "mixed-atomic-access: %s silent (preceding signal)", g.Name())
				continue
			}
			reported := false
			hasWrite := p.write
			for _, a := range atomics[g] {
				if a.write {
					hasWrite = true
				}
				if (!p.write && !a.write) || (p.mayLock && a.mayLock) {
					continue
				}
				fixes := c.mixedAtomicFix(p.pos, g.Object(), elemType, p.write)
				c.emitClaim(p.fn, report.RuleMixedAtomic, p.pos, g.Name(), fmt.Sprintf("%s is accessed with and without sync/atomic", g.Name()),
					fmt.Sprintf("variable %s is %s without sync/atomic, but it is %s atomically at %s; use sync/atomic for every access, or the type atomic.%s",
						g.Name(), verb(p.write), verb(a.write), c.at(a.pos), atomicType(elemType)),
					[]report.Evidence{
						{Pos: a.pos, Label: fmt.Sprintf("%s %s atomically", g.Name(), verb(a.write)), Kind: report.StepConflict},
						{Pos: p.pos, Label: fmt.Sprintf("%s %s without sync/atomic", g.Name(), verb(p.write)), Kind: report.StepConflict},
					}, fixes, c.globalClaim(g, p, atomics[g], plain[g]))
				reported = true
				break
			}
			if !reported {
				if !hasWrite {
					c.traceAt(p.pos, "mixed-atomic-access: %s silent (read-only)", g.Name())
				} else {
					c.traceAt(p.pos, "mixed-atomic-access: %s silent (possible common lock)", g.Name())
				}
			}
		}
	}
}

// globalClaim is like mixedClaim, for the package variable g.
func (c *checker) globalClaim(g *ssa.Global, p globalAccess, atomics, plain []globalAccess) *claim.Claim {
	object := claim.Object{Global: g.RelString(nil)}
	about := &claim.Claim{Use: claim.Access{Place: claim.Place{Func: claim.FuncID(p.fn), Object: object}, Write: p.write, Ordered: reach.WaitsBefore(p.instr)}}
	for _, a := range slices.Concat(atomics, plain) {
		if a.write {
			about.Writers = append(about.Writers, claim.FuncID(a.fn))
		}
	}
	for _, a := range atomics {
		if a.write && !(p.mayLock && a.mayLock) {
			about.Changes = append(about.Changes, claim.Access{Place: claim.Place{Func: claim.FuncID(a.fn), Object: object}, Write: true, Atomic: true})
		}
	}
	if len(about.Changes) == 0 {
		return nil
	}
	return about
}

// checkAtomicStructDerefs reports plain whole-struct loads and stores (*p,
// *p = v) of a struct type that has a field accessed with sync/atomic.
func (c *checker) checkAtomicStructDerefs(atomics map[engine.FieldKey][]*lockset.Touch) {
	verb := func(write bool) string {
		if write {
			return "written"
		}
		return "read"
	}
	callSites, escapedFns, ifaceTypes := c.collectAtomicInitCallInfo()
	for _, fn := range c.prog.Funcs {
		if fn.Signature.Recv() == nil && (fn.Name() == "init" || strings.HasPrefix(fn.Name(), "init#")) {
			continue
		}
		fi := c.locks[fn]
		if fi != nil && (fi.Entry.Once || fi.Opaque) {
			continue
		}
		var fresh engine.Freshness
		var held map[ssa.Instruction]heldLocks
		entryLock := fi != nil && (len(fi.Entry.Locks) > 0 || len(fi.Entry.Maybe) > 0 || fi.Entry.Unknown)
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if c.skip(engine.PosOf(instr)) {
					continue
				}
				var addr ssa.Value
				var write bool
				switch x := instr.(type) {
				case *ssa.Store:
					if engine.IsSelfStore(x) {
						continue
					}
					addr, write = x.Addr, true
				case *ssa.UnOp:
					if x.Op != token.MUL {
						continue
					}
					addr, write = x.X, false
				default:
					continue
				}
				if _, isField := addr.(*ssa.FieldAddr); isField {
					continue // handled via structPlain in checkAtomics
				}
				ptr, ok := addr.Type().Underlying().(*types.Pointer)
				if !ok || !isAggregate(ptr.Elem()) {
					continue
				}
				named, ok := types.Unalias(ptr.Elem()).(*types.Named)
				if !ok || named.Origin().Obj().Pkg() == nil || named.Origin().Obj().Pkg().Path() != c.pass.Pkg.Path() {
					continue
				}
				var matched []engine.FieldKey
				for _, key := range containedFieldKeys(engine.FieldKey{}, ptr.Elem()) {
					if len(atomics[key]) > 0 {
						matched = append(matched, key)
					}
				}
				if len(matched) == 0 || fresh.Private(addr, instr) || c.hasPrecedingSignal(fn, instr) {
					continue
				}
				if st, ok := instr.(*ssa.Store); ok && isPrivateInitStructWrite(fn, st, named, matched, callSites, escapedFns, ifaceTypes) {
					continue
				}
				if held == nil {
					held = c.heldIn(fn)
				}
				mayLock := entryLock || len(held[instr]) > 0
				for _, key := range matched {
					for _, a := range atomics[key] {
						aWrite := a.Kind == facts.AccessWrite
						if (!write && !aWrite) || (mayLock && c.mayHoldLock(a)) {
							continue
						}
						typeName := named.Origin().Obj().Name()
						hint := fmt.Sprintf("use sync/atomic for every access, or the type atomic.%s", atomicType(a.Var.Type()))
						if ta := isTypedAtomic(a.Var.Type()); ta != "" {
							hint = fmt.Sprintf("do not copy a struct containing atomic.%s by value", ta)
						}
						c.emit(fn, report.RuleMixedAtomic, engine.PosOf(instr), a.Field.String(), fmt.Sprintf("%s is accessed with and without sync/atomic", a.Field),
							fmt.Sprintf("struct %s (containing %s) is %s without sync/atomic, but %s is %s atomically at %s; %s",
								typeName, a.Field, verb(write), a.Field, verb(aWrite), c.at(a.Pos), hint),
							[]report.Evidence{
								{Pos: a.Pos, Label: fmt.Sprintf("%s %s atomically", a.Field, verb(aWrite)), Kind: report.StepConflict},
								{Pos: engine.PosOf(instr), Label: fmt.Sprintf("%s %s without sync/atomic", typeName, verb(write)), Kind: report.StepConflict},
							})
						break
					}
				}
			}
		}
	}
}

// collectAtomicInitCallInfo gathers direct synchronous call sites, escaped or
// goroutine-spawned functions, and receiver named types converted to interfaces
// across the package so isPrivateInitStructWrite can prove exhaustive caller
// visibility and receiver privacy.
func (c *checker) collectAtomicInitCallInfo() (
	callSites map[*ssa.Function][]*ssa.Call,
	escapedFns map[*ssa.Function]bool,
	ifaceTypes map[*types.TypeName]bool,
) {
	callSites = make(map[*ssa.Function][]*ssa.Call)
	escapedFns = make(map[*ssa.Function]bool)
	ifaceTypes = make(map[*types.TypeName]bool)
	markEscaped := func(fn *ssa.Function) {
		if fn == nil {
			return
		}
		escapedFns[fn] = true
		if orig := fn.Origin(); orig != nil {
			escapedFns[orig] = true
		}
	}
	for _, f := range c.prog.Funcs {
		for _, b := range f.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Call:
					if callee := x.Common().StaticCallee(); callee != nil {
						callSites[callee] = append(callSites[callee], x)
						if orig := callee.Origin(); orig != nil && orig != callee {
							callSites[orig] = append(callSites[orig], x)
						}
					}
					for _, arg := range x.Call.Args {
						if fnVal, ok := arg.(*ssa.Function); ok {
							markEscaped(fnVal)
						}
					}
				case *ssa.Go:
					if callee := x.Common().StaticCallee(); callee != nil {
						markEscaped(callee)
					}
					if mc, ok := x.Call.Value.(*ssa.MakeClosure); ok {
						if fnVal, ok := mc.Fn.(*ssa.Function); ok {
							markEscaped(fnVal)
						}
					}
				case *ssa.Defer:
					if callee := x.Common().StaticCallee(); callee != nil {
						markEscaped(callee)
					}
				case *ssa.MakeClosure:
					if fnVal, ok := x.Fn.(*ssa.Function); ok {
						markEscaped(fnVal)
						// Bound method wrapper: mark the wrapped target method escaped too.
						if strings.HasPrefix(fnVal.Synthetic, "bound method wrapper") && fnVal.Object() != nil {
							if objFn, ok := fnVal.Object().(*types.Func); ok {
								if target := c.prog.SSA.Pkg.Prog.FuncValue(objFn); target != nil {
									markEscaped(target)
								}
							}
						}
					}
				case *ssa.MakeInterface:
					t := x.X.Type()
					if ptr, ok := t.Underlying().(*types.Pointer); ok {
						t = ptr.Elem()
					}
					if named, ok := types.Unalias(t).(*types.Named); ok {
						ifaceTypes[named.Origin().Obj()] = true
					}
				default:
					for _, op := range instr.Operands(nil) {
						if op != nil {
							if fnVal, ok := (*op).(*ssa.Function); ok {
								markEscaped(fnVal)
							}
						}
					}
				}
			}
		}
	}
	return callSites, escapedFns, ifaceTypes
}

// isPrivateInitStructWrite reports whether store is a whole-struct zero or
// fresh composite-literal initialization (`*s = T{...}`) on the receiver of a
// package-private method whose callers are exhaustively known and all pass a
// freshly allocated, unpublished receiver before any goroutine launch.
func isPrivateInitStructWrite(
	fn *ssa.Function,
	store *ssa.Store,
	recvNamed *types.Named,
	matched []engine.FieldKey,
	callSites map[*ssa.Function][]*ssa.Call,
	escapedFns map[*ssa.Function]bool,
	ifaceTypes map[*types.TypeName]bool,
) bool {
	if fn == nil || fn.Parent() != nil || fn.Signature.Recv() == nil || len(fn.Params) == 0 {
		return false
	}
	if store.Addr != fn.Params[0] || escapedFns[fn] {
		return false
	}
	orig := fn
	if o := fn.Origin(); o != nil {
		orig = o
		if escapedFns[orig] {
			return false
		}
	}
	// Require exhaustive caller visibility: either the method is unexported, or
	// the receiver type is unexported and never converted to an interface.
	if ast.IsExported(orig.Name()) {
		if ast.IsExported(recvNamed.Origin().Obj().Name()) || ifaceTypes[recvNamed.Origin().Obj()] {
			return false
		}
	}
	// Require a fresh zero value or composite literal with no whole-struct copy
	// from another instance.
	if !isFreshZeroOrLiteral(store.Val, fn, matched) {
		return false
	}
	// No goroutine launch or call may precede store within fn.
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch instr.(type) {
			case *ssa.Go, *ssa.Call:
				if engine.MayPrecede(instr, store, nil) {
					return false
				}
			}
		}
	}
	// Every call site in the package must be a synchronous call from a
	// non-closure, non-spawned caller passing a freshly allocated receiver.
	sites := callSites[fn]
	if len(sites) == 0 {
		return false
	}
	for _, site := range sites {
		caller := site.Parent()
		if caller == nil || caller.Parent() != nil || escapedFns[caller] {
			return false
		}
		if len(site.Call.Args) == 0 || !isFreshInitReceiver(caller, site.Call.Args[0], site) {
			return false
		}
	}
	return true
}

// isFreshZeroOrLiteral reports whether val is a zero constant or a load from a
// local struct allocation in fn that was only zero-initialized and populated
// via non-atomic field stores (never copied wholesale from another struct).
func isFreshZeroOrLiteral(val ssa.Value, fn *ssa.Function, matched []engine.FieldKey) bool {
	switch v := val.(type) {
	case *ssa.Const:
		return true
	case *ssa.UnOp:
		if v.Op != token.MUL {
			return false
		}
		alloc, ok := v.X.(*ssa.Alloc)
		if !ok || alloc.Parent() != fn || alloc.Referrers() == nil {
			return false
		}
		for _, ref := range *alloc.Referrers() {
			switch r := ref.(type) {
			case *ssa.DebugRef:
			case *ssa.UnOp:
				if r.Op != token.MUL {
					return false
				}
			case *ssa.Store:
				if r.Addr != alloc {
					return false
				}
				if _, isConst := r.Val.(*ssa.Const); !isConst {
					return false
				}
			case *ssa.FieldAddr:
				if r.X != alloc || r.Referrers() == nil {
					return false
				}
				// Reject if this field itself contains an atomic field and is
				// written from a non-const value.
				if fv, ok := engine.FieldVar(r); ok {
					for _, mk := range matched {
						if mk.FieldName == fv.Name() || strings.HasPrefix(mk.FieldName, fv.Name()+".") {
							return false
						}
					}
				}
				for _, fref := range *r.Referrers() {
					switch fr := fref.(type) {
					case *ssa.DebugRef:
					case *ssa.Store:
						if fr.Addr != r {
							return false
						}
					default:
						return false
					}
				}
			default:
				return false
			}
		}
		return true
	default:
		return false
	}
}

// isFreshInitReceiver reports whether recv passed to site in caller is either
// a fresh unpublished local allocation (not previously passed to any call or
// preceded by a go statement) or an element &s[i] of a freshly allocated slice
// in caller with no preceding go statement.
func isFreshInitReceiver(caller *ssa.Function, recv ssa.Value, site *ssa.Call) bool {
	for _, b := range caller.Blocks {
		for _, instr := range b.Instrs {
			if _, isGo := instr.(*ssa.Go); isGo && engine.MayPrecede(instr, site, nil) {
				return false
			}
		}
	}
	var fresh engine.Freshness
	if fresh.Private(recv, site) {
		// Also reject if recv's allocation was already passed to another call
		// before site (e.g. repeated s.Init(); s.Init() or helper(s); s.Init()).
		root := engine.ObjectRoot(recv)
		if alloc, ok := root.(*ssa.Alloc); ok && alloc.Parent() == caller {
			for _, b := range caller.Blocks {
				for _, instr := range b.Instrs {
					if instr == site {
						continue
					}
					if call, ok := instr.(*ssa.Call); ok && engine.MayPrecede(call, site, alloc) {
						for _, arg := range call.Call.Args {
							if engine.ObjectRoot(arg) == alloc {
								return false
							}
						}
					}
				}
			}
		}
		return true
	}
	// Element &slice[i] of a fresh MakeSlice in caller (e.g. Cache.Init
	// initializing c.shards[i] immediately after c.shards = make([]shard, n)).
	idx, ok := recv.(*ssa.IndexAddr)
	if !ok {
		return false
	}
	ms := freshMakeSliceSource(caller, idx.X, site)
	if ms == nil {
		return false
	}
	// Ensure no other call in caller uses ms before site (only site itself in a
	// range/index loop is permitted).
	for _, b := range caller.Blocks {
		for _, instr := range b.Instrs {
			if instr == site {
				continue
			}
			if call, ok := instr.(*ssa.Call); ok && engine.MayPrecede(call, site, ms) {
				for _, arg := range call.Call.Args {
					if engine.ObjectRoot(arg) == ms {
						return false
					}
				}
			}
		}
	}
	return true
}

func freshMakeSliceSource(caller *ssa.Function, sliceVal ssa.Value, site *ssa.Call) *ssa.MakeSlice {
	if ms, ok := sliceVal.(*ssa.MakeSlice); ok && ms.Parent() == caller {
		return ms
	}
	load, ok := sliceVal.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return nil
	}
	fa, ok := load.X.(*ssa.FieldAddr)
	if !ok || fa.Parent() != caller || fa.Referrers() == nil {
		return nil
	}
	// Look for a dominating store of a local *ssa.MakeSlice to the same field
	// on the same base object in caller.
	var found *ssa.MakeSlice
	for _, b := range caller.Blocks {
		for _, instr := range b.Instrs {
			st, ok := instr.(*ssa.Store)
			if !ok {
				continue
			}
			sfa, ok := st.Addr.(*ssa.FieldAddr)
			if !ok || sfa.Field != fa.Field || sfa.X != fa.X {
				continue
			}
			if !engine.Dominates(st, site) {
				return nil
			}
			ms, ok := st.Val.(*ssa.MakeSlice)
			if !ok || ms.Parent() != caller || found != nil {
				return nil
			}
			found = ms
		}
	}
	return found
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

// reportMixed reports the plain access p and the atomic access a.
func (c *checker) reportMixed(p, a *lockset.Touch, about *claim.Claim) {
	verb := func(t *lockset.Touch) string {
		if t.Kind == facts.AccessWrite {
			return "written"
		}
		return "read"
	}
	hint := fmt.Sprintf("use sync/atomic for every access, or the type atomic.%s", atomicType(a.Var.Type()))
	if ta := isTypedAtomic(a.Var.Type()); ta != "" {
		hint = fmt.Sprintf("do not copy a struct containing atomic.%s by value", ta)
	}
	msg := fmt.Sprintf("field %s is %s without sync/atomic, but it is %s atomically at %s; %s",
		p.Field, verb(p), verb(a), c.at(a.Pos), hint)
	if p.Field != a.Field {
		msg = fmt.Sprintf("field %s (containing %s) is %s without sync/atomic, but %s is %s atomically at %s; %s",
			p.Field, a.Field, verb(p), a.Field, verb(a), c.at(a.Pos), hint)
	}
	var fixes []analysis.SuggestedFix
	if p.Field == a.Field {
		fixes = c.mixedAtomicFix(p.Pos, p.Var, p.Var.Type(), p.Kind == facts.AccessWrite)
	}
	c.emitClaim(p.Fn, report.RuleMixedAtomic, p.Pos, a.Field.String(), fmt.Sprintf("%s is accessed with and without sync/atomic", a.Field), msg,
		[]report.Evidence{
			{Pos: a.Pos, Label: fmt.Sprintf("%s %s atomically", a.Field, verb(a)), Kind: report.StepConflict},
			{Pos: p.Pos, Label: fmt.Sprintf("%s %s without sync/atomic", p.Field, verb(p)), Kind: report.StepConflict},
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

func (c *checker) externalClosureCannotShareLock(clTouch, lockedTouch *lockset.Touch) bool {
	if clTouch.Fn == nil || clTouch.Fn.Parent() == nil {
		return false
	}
	if len(clTouch.Locks) > 0 || len(clTouch.Maybe) > 0 || clTouch.MaybePrivate || len(c.heldIn(clTouch.Fn)[clTouch.Addr]) > 0 {
		return false
	}
	extPkg := c.closureExternalPkg(clTouch.Fn)
	if extPkg == nil {
		return false
	}
	return c.holdsOnlyUnexportedLocalLocks(lockedTouch, extPkg)
}

// closureExternalPkg returns the single external package that closure fn
// exclusively escapes to (via a returned external struct or an unlocked call
// to an external function), or nil if fn can be invoked locally or while its
// enclosing function holds a lock.
func (c *checker) closureExternalPkg(fn *ssa.Function) *types.Package {
	parent := fn.Parent()
	if parent == nil {
		return nil
	}
	if parentFI := c.locks[parent]; parentFI != nil && (len(parentFI.Entry.Locks) > 0 || len(parentFI.Entry.Maybe) > 0) {
		return nil
	}
	held := c.heldIn(parent)
	var extPkg *types.Package
	for _, b := range parent.Blocks {
		for _, instr := range b.Instrs {
			mc, ok := instr.(*ssa.MakeClosure)
			if !ok || mc.Fn != fn {
				continue
			}
			if mc.Referrers() == nil {
				return nil
			}
			for _, ref := range *mc.Referrers() {
				var targetPkg *types.Package
				switch r := ref.(type) {
				case *ssa.DebugRef:
					continue
				case *ssa.Store:
					if r.Val != mc || len(held[r]) > 0 {
						return nil
					}
					fa, ok := r.Addr.(*ssa.FieldAddr)
					if !ok {
						return nil
					}
					t := fa.X.Type()
					if ptr, ok := t.Underlying().(*types.Pointer); ok {
						t = ptr.Elem()
					}
					named, ok := types.Unalias(t).(*types.Named)
					if !ok || named.Origin().Obj().Pkg() == nil || named.Origin().Obj().Pkg() == c.pass.Pkg {
						return nil
					}
					// Verify the external struct itself only escapes via Return
					// or unlocked external calls (never invoked locally).
					if !c.externalStructNotInvokedLocally(fa.X, held, 0) {
						return nil
					}
					targetPkg = named.Origin().Obj().Pkg()
				case *ssa.Call:
					if r.Call.IsInvoke() || len(held[r]) > 0 {
						return nil
					}
					pkg := calleePkg(r.Call.StaticCallee())
					if pkg == nil || pkg == c.pass.Pkg {
						return nil
					}
					targetPkg = pkg
				default:
					return nil
				}
				if extPkg != nil && extPkg != targetPkg {
					return nil
				}
				extPkg = targetPkg
			}
		}
	}
	return extPkg
}

// externalStructNotInvokedLocally reports whether a local external struct
// allocation (such as `h := ext.Hooks{...}`) is only populated via field
// stores and then returned or passed to unlocked external calls, never having
// its fields loaded or invoked locally.
func (c *checker) externalStructNotInvokedLocally(structAddr ssa.Value, held map[ssa.Instruction]heldLocks, depth int) bool {
	if depth > 2 {
		return false
	}
	alloc, ok := structAddr.(*ssa.Alloc)
	if !ok || alloc.Referrers() == nil {
		return false
	}
	for _, ref := range *alloc.Referrers() {
		switch r := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.Store:
			if r.Addr != alloc {
				return false
			}
		case *ssa.FieldAddr:
			if r.X != alloc || r.Referrers() == nil {
				return false
			}
			for _, fref := range *r.Referrers() {
				switch fr := fref.(type) {
				case *ssa.DebugRef:
				case *ssa.Store:
					if fr.Addr != r {
						return false
					}
				default:
					// Field is loaded or has its address taken -> may be invoked locally.
					return false
				}
			}
		case *ssa.UnOp:
			if r.Op != token.MUL || r.Referrers() == nil {
				return false
			}
			for _, lref := range *r.Referrers() {
				switch lr := lref.(type) {
				case *ssa.DebugRef:
				case *ssa.Return:
				case *ssa.Store:
					if lr.Val != r || !c.externalStructNotInvokedLocally(lr.Addr, held, depth+1) {
						return false
					}
				case *ssa.Call:
					if lr.Call.IsInvoke() || len(held[lr]) > 0 {
						return false
					}
					pkg := calleePkg(lr.Call.StaticCallee())
					if pkg == nil || pkg == c.pass.Pkg {
						return false
					}
				default:
					return false
				}
			}
		case *ssa.Return:
		case *ssa.Call:
			if r.Call.IsInvoke() || len(held[r]) > 0 {
				return false
			}
			pkg := calleePkg(r.Call.StaticCallee())
			if pkg == nil || pkg == c.pass.Pkg {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func calleePkg(fn *ssa.Function) *types.Package {
	if fn == nil {
		return nil
	}
	if fn.Pkg != nil && fn.Pkg.Pkg != nil {
		return fn.Pkg.Pkg
	}
	if obj := fn.Object(); obj != nil {
		return obj.Pkg()
	}
	return nil
}

func (c *checker) holdsOnlyUnexportedLocalLocks(t *lockset.Touch, otherExtPkg *types.Package) bool {
	if len(t.Maybe) > 0 || t.MaybePrivate || len(t.Locks) == 0 {
		return false
	}
	if t.Fn.Parent() != nil {
		// If t is also inside a closure that escapes to the same external
		// package (or unknown caller), that package could hold a shared lock.
		if p := c.closureExternalPkg(t.Fn); p == nil || p == otherExtPkg {
			return false
		}
	}
	for k := range t.Locks {
		if k.IsGlobal() {
			if k.PkgPath != c.pass.Pkg.Path() || ast.IsExported(k.Symbol) {
				return false
			}
			continue
		}
		// Require at least one unexported field along the lock path so external
		// packages cannot directly name or acquire the lock.
		hasUnexported := false
		for _, seg := range strings.Split(k.FieldPath, ".") {
			if seg != "" && !ast.IsExported(seg) {
				hasUnexported = true
				break
			}
		}
		if !hasUnexported {
			return false
		}
	}
	return true
}

func (c *checker) mayHoldLock(t *lockset.Touch) bool {
	if len(t.Locks) > 0 || len(t.Maybe) > 0 || t.MaybePrivate {
		return true
	}
	fi := c.locks[t.Fn]
	if t.Ambiguous && (fi == nil || fi.Opaque || t.Fn.Parent() != nil || t.Fn.Object() == nil || !t.Fn.Object().Exported()) {
		return true
	}
	if len(c.heldIn(t.Fn)[t.Addr]) > 0 {
		return true
	}
	for _, fn := range c.prog.Funcs {
		var held map[ssa.Instruction]heldLocks
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(ssa.CallInstruction)
				if !ok || !c.mayCallMethod(call, t.Fn) {
					continue
				}
				if held == nil {
					held = c.heldIn(fn)
				}
				if len(held[call]) > 0 {
					return true
				}
				if cfi := c.locks[fn]; cfi != nil && (len(cfi.Entry.Locks) > 0 || len(cfi.Entry.Maybe) > 0) {
					return true
				}
			}
		}
	}
	return false
}

func (c *checker) mayCallMethod(call ssa.CallInstruction, fn *ssa.Function) bool {
	if slices.Contains(c.prog.Callees(call), fn) {
		return true
	}
	common := call.Common()
	if !common.IsInvoke() || common.Method.Name() != fn.Name() || len(fn.Params) == 0 {
		return false
	}
	iface, ok := common.Value.Type().Underlying().(*types.Interface)
	return ok && types.Implements(fn.Params[0].Type(), iface)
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

// skipAtomicFacts reports whether the analysis uses no AtomicFields fact
// of a package.
func skipAtomicFacts(path string) bool {
	return skipFactPkg(path) || onlyAccessFacts(path)
}
