package races

import (
	"fmt"
	"go/types"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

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

// skipAtomicFacts reports whether the analysis uses no AtomicFields fact
// of a package.
func skipAtomicFacts(path string) bool {
	return skipFactPkg(path) || onlyAccessFacts(path)
}
