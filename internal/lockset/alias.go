package lockset

import (
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// aliasIndex finds the ReturnAlias facts of the functions of one package.
type aliasIndex struct {
	pkg *types.Package
	// mutated holds, for each field that has a map, a slice, or a pointer, the
	// classes of the locks under which the package changes the data behind the
	// field.
	mutated map[string]map[string]bool
	// written holds the fields that each function stores to. A function gets its
	// entry on the first use; see writes.
	written map[*ssa.Function]map[string]bool
}

// findMutated fills mutated from all functions of the package.
func (ix *aliasIndex) findMutated(infos []*FuncInfo) {
	ix.mutated = make(map[string]map[string]bool)
	record := func(datum, lockName string) {
		if ix.mutated[datum] == nil {
			ix.mutated[datum] = make(map[string]bool)
		}
		ix.mutated[datum][lockName] = true
	}
	for _, fi := range infos {
		if fi == nil || len(fi.Fn.Blocks) == 0 {
			continue
		}
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				var container ssa.Value
				switch x := instr.(type) {
				case *ssa.MapUpdate:
					container = x.Map
				case *ssa.Call:
					if b, ok := x.Call.Value.(*ssa.Builtin); ok && (b.Name() == "delete" || b.Name() == "clear") && len(x.Call.Args) > 0 {
						container = x.Call.Args[0]
					}
				case *ssa.Store:
					if ia, ok := x.Addr.(*ssa.IndexAddr); ok {
						if _, isSlice := ia.X.Type().Underlying().(*types.Slice); isSlice {
							container = ia.X
						}
					}
				}
				if container == nil {
					continue
				}
				datum, _, _ := resolveFieldDatum(container)
				if datum == "" || ix.writes(fi.Fn, datum) {
					continue
				}
				pt, ok := fi.PointAt(instr)
				if !ok || len(pt.Locks) == 0 {
					continue
				}
				for lk := range pt.Locks {
					if cls, ok := ix.className(fi.Fn, lk); ok {
						record(datum, cls)
					}
				}
			}
		}
	}
}

// returned computes the ReturnAlias facts of fi: both pure
// parameter-to-result pass-throughs and protected field getters.
func (ix *aliasIndex) returned(fi *FuncInfo) []facts.ReturnAlias {
	if fi == nil || fi.Summary == nil || fi.Summary.Opaque || len(fi.Fn.Blocks) == 0 {
		return nil
	}
	numResults := fi.Fn.Signature.Results().Len()
	if numResults == 0 {
		return nil
	}
	var out []facts.ReturnAlias
	for i := range numResults {
		var candidate *facts.ReturnAlias
		consistent := true
		for _, b := range fi.Fn.Blocks {
			if len(b.Instrs) == 0 || b == fi.Fn.Recover {
				continue
			}
			ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			if !ok || i >= len(ret.Results) {
				continue
			}
			v := engine.ReturnedValue(ret, i)
			if c, ok := v.(*ssa.Const); ok && c.IsNil() {
				continue
			}
			ra, ok := ix.trace(fi, v, i)
			if !ok {
				consistent = false
				break
			}
			if candidate == nil {
				cp := ra
				candidate = &cp
			} else if *candidate != ra {
				consistent = false
				break
			}
		}
		if consistent && candidate != nil {
			out = append(out, *candidate)
		}
	}
	return out
}

func isReferenceType(t types.Type) bool {
	if t == nil {
		return false
	}
	switch t.Underlying().(type) {
	case *types.Map, *types.Slice, *types.Pointer, *types.Interface:
		return true
	}
	return false
}

// trace finds the data that v, a value of result resultIdx of fi, refers to.
func (ix *aliasIndex) trace(fi *FuncInfo, v ssa.Value, resultIdx int) (facts.ReturnAlias, bool) {
	if !isReferenceType(v.Type()) {
		return facts.ReturnAlias{}, false
	}
	// Peel transparent conversions and sole-store allocs.
	for range 8 {
		switch x := v.(type) {
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.MakeInterface:
			v = x.X
			continue
		case *ssa.ChangeInterface:
			v = x.X
			continue
		case *ssa.Slice:
			v = x.X
			continue
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if alloc, ok := x.X.(*ssa.Alloc); ok {
					if val, ok := engine.SoleValue(alloc); ok {
						v = val
						continue
					}
				}
			}
		}
		break
	}

	// Case 1: direct parameter pass-through (e.g., generic identity/unwrap helpers).
	if param, ok := v.(*ssa.Parameter); ok {
		if idx := slices.Index(fi.Fn.Params, param); idx >= 0 {
			return facts.ReturnAlias{
				ResultIdx: resultIdx,
				ParamIdx:  idx,
			}, true
		}
		return facts.ReturnAlias{}, false
	}

	// Case 2: protected field read under a lock that fi acquires and releases.
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return facts.ReturnAlias{}, false
	}
	datum, paramIdx, fieldPath := resolveFieldDatum(load)
	if datum == "" || paramIdx < 0 {
		return facts.ReturnAlias{}, false
	}
	// If fi itself overwrites this field (e.g., Drain taking ownership), skip.
	if ix.writes(fi.Fn, datum) {
		return facts.ReturnAlias{}, false
	}
	pt, ok := fi.PointAt(load)
	if !ok || len(pt.Locks) == 0 {
		return facts.ReturnAlias{}, false
	}
	// Select an unambiguous guard lock that fi acquires and releases.
	// Prefer a lock that actually guards mutations of datum; suppress if ambiguous.
	var matchedLocks, allLocks []string
	for lk := range pt.Locks {
		if !pt.Held.MustLocal(lk) || lockHeldOnReturn(fi.Summary, lk) {
			continue
		}
		cls, ok := ix.className(fi.Fn, lk)
		if !ok {
			continue
		}
		if !slices.Contains(allLocks, cls) {
			allLocks = append(allLocks, cls)
		}
		if ix.mutated[datum][cls] && !slices.Contains(matchedLocks, cls) {
			matchedLocks = append(matchedLocks, cls)
		}
	}
	var guard string
	var isMut bool
	switch {
	case len(matchedLocks) == 1:
		guard = matchedLocks[0]
		isMut = true
	case len(matchedLocks) > 1:
		return facts.ReturnAlias{}, false
	case len(allLocks) == 1:
		guard = allLocks[0]
		isMut = false
	default:
		return facts.ReturnAlias{}, false
	}
	return facts.ReturnAlias{
		ResultIdx: resultIdx,
		ParamIdx:  paramIdx,
		FieldPath: fieldPath,
		Datum:     datum,
		GuardLock: guard,
		Mutated:   isMut,
	}, true
}

func fieldDatumName(fa *ssa.FieldAddr) (string, bool) {
	key, ok := engine.ResolveFieldKey(fa)
	if !ok || key.PkgPath == "" {
		return "", false
	}
	pkgName := ""
	if fv, ok := engine.FieldVar(fa); ok && fv != nil && fv.Pkg() != nil {
		pkgName = fv.Pkg().Name()
	}
	if pkgName == "" {
		pkgName = filepath.Base(key.PkgPath)
	}
	return pkgName + "." + key.TypeName + "." + key.FieldName, true
}

func resolveFieldDatum(v ssa.Value) (datum string, paramIdx int, fieldPath string) {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return "", -1, ""
	}
	fa, ok := load.X.(*ssa.FieldAddr)
	if !ok {
		return "", -1, ""
	}
	datum, ok = fieldDatumName(fa)
	if !ok {
		return "", -1, ""
	}

	// Walk back to the parameter root to record FieldPath and ParamIdx.
	var parts []string
	cur := ssa.Value(fa)
	paramIdx = -1
	for range 8 {
		switch x := cur.(type) {
		case *ssa.FieldAddr:
			if fk, ok := engine.ResolveFieldKey(x); ok {
				parts = append(parts, fk.FieldName)
			}
			cur = x.X
			continue
		case *ssa.UnOp:
			if x.Op == token.MUL {
				cur = x.X
				continue
			}
		case *ssa.Parameter:
			if fn := x.Parent(); fn != nil {
				paramIdx = slices.Index(fn.Params, x)
			}
		}
		break
	}
	slices.Reverse(parts)
	return datum, paramIdx, strings.Join(parts, ".")
}

// writes reports whether fn stores to the field that datum names.
func (ix *aliasIndex) writes(fn *ssa.Function, datum string) bool {
	fields, ok := ix.written[fn]
	if !ok {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				st, ok := instr.(*ssa.Store)
				if !ok {
					continue
				}
				fa, ok := st.Addr.(*ssa.FieldAddr)
				if !ok {
					continue
				}
				if name, ok := fieldDatumName(fa); ok {
					if fields == nil {
						fields = make(map[string]bool)
					}
					fields[name] = true
				}
			}
		}
		if ix.written == nil {
			ix.written = make(map[*ssa.Function]map[string]bool)
		}
		ix.written[fn] = fields
	}
	return fields[datum]
}

// className returns the class of the lock k of fn for a fact.
func (ix *aliasIndex) className(fn *ssa.Function, k engine.LockKey) (string, bool) {
	name, _, ok := LockClassName(fn, k, ix.pkg, (*types.Named).Obj)
	return name, ok
}

func lockHeldOnReturn(s *facts.LockSummary, k engine.LockKey) bool {
	for _, t := range s.Acquires {
		if t.Lock == k {
			return true
		}
	}
	for _, u := range s.Uncertain {
		if u.Lock == k {
			return true
		}
	}
	return false
}

// LockClassName names the lock k of function fn by its declaration, for all
// instances: "pkg.Type.field", or "pkg.global" and "pkg.global.field". The
// exported facts and the analyzers that read them use the same names, so
// GuardLock of a facts.ReturnAlias is such a name too.
//
// pkg is the package of fn. declared gives the declaration that names a struct
// type; (*types.Named).Obj is the usual one. lock is the type of the lock, or nil
// if the name comes from the key alone. ok is false if the lock has no such name.
func LockClassName(fn *ssa.Function, k engine.LockKey, pkg *types.Package, declared func(*types.Named) *types.TypeName) (name string, lock types.Type, ok bool) {
	var path []string
	if k.FieldPath != "" {
		path = strings.Split(k.FieldPath, ".")
	}
	var t types.Type
	if k.IsGlobal() {
		name = filepath.Base(k.PkgPath) + "." + k.Symbol
		if k.PkgPath != pkg.Path() || len(path) == 0 {
			return strings.Join(append([]string{name}, path...), "."), nil, true
		}
		obj := pkg.Scope().Lookup(k.Symbol)
		if obj == nil {
			return "", nil, false
		}
		t = obj.Type()
	} else {
		// The key of a closure is relative to the function around it.
		params := engine.Frame(fn).Params
		if k.Origin != engine.LockOriginParamField || k.ParamIdx < 0 || k.ParamIdx >= len(params) || len(path) == 0 {
			return "", nil, false
		}
		t = params[k.ParamIdx].Type()
	}
	for _, step := range path {
		if ptr, ok := t.Underlying().(*types.Pointer); ok {
			t = ptr.Elem()
		}
		if named, ok := types.Unalias(t).(*types.Named); ok {
			name = declared(named).Name()
			if owner := named.Obj().Pkg(); owner != nil {
				name = owner.Name() + "." + name
			}
		}
		field := fieldNamed(t, step)
		if field == nil || name == "" {
			return "", nil, false
		}
		name += "." + step
		t = field.Type()
	}
	return name, t, true
}

// fieldNamed returns the field of the struct type t with this name, or nil.
func fieldNamed(t types.Type, name string) *types.Var {
	if st, ok := t.Underlying().(*types.Struct); ok {
		for f := range st.Fields() {
			if f.Name() == name {
				return f
			}
		}
	}
	return nil
}
