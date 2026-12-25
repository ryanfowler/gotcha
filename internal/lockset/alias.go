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

// mutatedUnderLock scans all functions in the package to find struct-field
// map/slice/pointer datums that are mutated while holding a lock class.
// Returns datum -> set of lock class names.
func mutatedUnderLock(infos []*FuncInfo, pkg *types.Package) map[string]map[string]bool {
	out := make(map[string]map[string]bool)
	record := func(datum, lockName string) {
		if datum == "" || lockName == "" {
			return
		}
		if out[datum] == nil {
			out[datum] = make(map[string]bool)
		}
		out[datum][lockName] = true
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
				if datum == "" || fiWritesField(fi.Fn, datum) {
					continue
				}
				pt, ok := fi.PointAt(instr)
				if !ok || len(pt.Locks) == 0 {
					continue
				}
				for lk := range pt.Locks {
					if cls := lockClassName(fi.Fn, lk, pkg); cls != "" {
						record(datum, cls)
					}
				}
			}
		}
	}
	return out
}

// computeReturnAliases computes ReturnAlias facts for fi (both pure
// parameter-to-result pass-throughs and protected field getters).
func computeReturnAliases(fi *FuncInfo, pkg *types.Package, mutated map[string]map[string]bool) []facts.ReturnAlias {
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
			ra, ok := traceReturnAlias(fi, v, i, pkg, mutated)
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

func traceReturnAlias(fi *FuncInfo, v ssa.Value, resultIdx int, pkg *types.Package, mutated map[string]map[string]bool) (facts.ReturnAlias, bool) {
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
	if fiWritesField(fi.Fn, datum) {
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
		if lockHeldOnReturn(fi.Summary, lk) || lockRequiredOnEntry(fi.Summary, lk) || fi.Entry.Locks[lk] != facts.LockNone {
			continue
		}
		cls := lockClassName(fi.Fn, lk, pkg)
		if cls == "" {
			continue
		}
		if !slices.Contains(allLocks, cls) {
			allLocks = append(allLocks, cls)
		}
		if mutated[datum][cls] && !slices.Contains(matchedLocks, cls) {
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

func fiWritesField(fn *ssa.Function, datum string) bool {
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
			if got, ok := fieldDatumName(fa); ok && got == datum {
				return true
			}
		}
	}
	return false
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

func lockRequiredOnEntry(s *facts.LockSummary, k engine.LockKey) bool {
	for _, t := range s.RequiredLocks {
		if t.Lock == k {
			return true
		}
	}
	return false
}

// lockClassName formats a LockKey as the canonical lockClass name
// ("pkg.Type.field" or "pkg.global") matching internal/locks/protected.go.
func lockClassName(fn *ssa.Function, k engine.LockKey, pkg *types.Package) string {
	path := strings.Split(k.FieldPath, ".")
	if k.FieldPath == "" {
		path = nil
	}
	var t types.Type
	name := ""
	if k.IsGlobal() {
		name = filepath.Base(k.PkgPath) + "." + k.Symbol
		if pkg == nil || k.PkgPath != pkg.Path() || len(path) == 0 {
			return name
		}
		obj := pkg.Scope().Lookup(k.Symbol)
		if obj == nil {
			return name
		}
		t = obj.Type()
	} else if k.Origin == engine.LockOriginParamField && k.ParamIdx >= 0 && k.ParamIdx < len(fn.Params) {
		t = fn.Params[k.ParamIdx].Type()
	} else {
		return ""
	}
	for _, step := range path {
		if p, ok := types.Unalias(t).(*types.Pointer); ok {
			t = p.Elem()
		}
		named, _ := types.Unalias(t).(*types.Named)
		st, ok := t.Underlying().(*types.Struct)
		if !ok {
			return ""
		}
		var fv *types.Var
		for i := range st.NumFields() {
			if f := st.Field(i); f.Name() == step {
				fv = f
				break
			}
		}
		if fv == nil {
			return ""
		}
		if named != nil && named.Obj().Pkg() != nil {
			name = named.Obj().Pkg().Name() + "." + named.Obj().Name() + "." + fv.Name()
		} else if name != "" {
			name += "." + fv.Name()
		} else {
			return ""
		}
		t = fv.Type()
	}
	return name
}
