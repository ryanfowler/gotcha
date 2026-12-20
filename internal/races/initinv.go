package races

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// fieldID identifies one field of a named struct type in the current package.
type fieldID struct {
	typ   *types.Named
	field int
}

// initInvariants holds conservatively proven constructor invariants for
// unexported struct types in the current package.
type initInvariants struct {
	nonNil    map[fieldID]bool
	constBool map[fieldID]bool
	// initStore records the dominating initializing store for each local *T
	// allocation so that reads before initialization in a constructor are not
	// assumed to satisfy the invariant.
	initStore map[*ssa.Alloc]map[int]*ssa.Store
}

func (c *checker) invariants() *initInvariants {
	if c.initInv == nil {
		c.initInv = c.computeInitInvariants()
	}
	return c.initInv
}

// evalInitInvariant evaluates guard g at instruction at using conservatively
// proven constructor invariants for unexported struct types.
// Returns (runs, known, reason).
func (c *checker) evalInitInvariant(at ssa.Instruction, g guard) (bool, bool, string) {
	if g.after || g.loop || at == nil {
		return false, false, ""
	}
	inv := c.invariants()
	if len(inv.nonNil) == 0 && len(inv.constBool) == 0 {
		return false, false, ""
	}

	// Case 1: field == nil / field != nil.
	if bin, ok := g.cond.(*ssa.BinOp); ok && (bin.Op == token.EQL || bin.Op == token.NEQ) {
		var loadVal ssa.Value
		if k, ok := bin.X.(*ssa.Const); ok && k.IsNil() {
			loadVal = bin.Y
		} else if k, ok := bin.Y.(*ssa.Const); ok && k.IsNil() {
			loadVal = bin.X
		}
		if loadVal != nil {
			if id, recv, name, ok := loadedStructField(loadVal); ok && inv.nonNil[id] {
				if !inv.holdsAt(recv, id.field, at) {
					return false, false, ""
				}
				cmpVal := bin.Op == token.NEQ
				runs := cmpVal == g.holds
				return runs, true, fmt.Sprintf("constructor invariant: %s.%s is always non-nil", id.typ.Obj().Name(), name)
			}
		}
	}

	// Case 2: boolean field guard (if se.flag / if !se.flag).
	if id, recv, name, ok := loadedStructField(g.cond); ok {
		if constVal, ok := inv.constBool[id]; ok {
			if !inv.holdsAt(recv, id.field, at) {
				return false, false, ""
			}
			runs := constVal == g.holds
			return runs, true, fmt.Sprintf("constructor invariant: %s.%s is always %v", id.typ.Obj().Name(), name, constVal)
		}
	}

	return false, false, ""
}

// holdsAt reports whether the invariant for field on receiver recv is already
// established at program point at. For a local *T allocation inside a
// constructor, at must be dominated by the initializing store.
func (inv *initInvariants) holdsAt(recv ssa.Value, field int, at ssa.Instruction) bool {
	if alloc, ok := recv.(*ssa.Alloc); ok && alloc.Parent() == at.Parent() {
		st := inv.initStore[alloc][field]
		return st != nil && engine.Dominates(st, at)
	}
	return true
}

func loadedStructField(v ssa.Value) (fieldID, ssa.Value, string, bool) {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return fieldID{}, nil, "", false
	}
	fa, ok := load.X.(*ssa.FieldAddr)
	if !ok {
		return fieldID{}, nil, "", false
	}
	ptr, ok := types.Unalias(fa.X.Type()).(*types.Pointer)
	if !ok {
		return fieldID{}, nil, "", false
	}
	named, ok := types.Unalias(ptr.Elem()).(*types.Named)
	if !ok {
		return fieldID{}, nil, "", false
	}
	st, ok := named.Underlying().(*types.Struct)
	if !ok || fa.Field < 0 || fa.Field >= st.NumFields() {
		return fieldID{}, nil, "", false
	}
	return fieldID{typ: named, field: fa.Field}, fa.X, st.Field(fa.Field).Name(), true
}

// collectAllPkgFuncs gathers every SSA function in the package, including the
// synthetic init function and all nested closures.
func collectAllPkgFuncs(prog *engine.Program) []*ssa.Function {
	seen := make(map[*ssa.Function]bool, len(prog.Funcs)+4)
	var out []*ssa.Function
	var add func(fn *ssa.Function)
	add = func(fn *ssa.Function) {
		if fn == nil || seen[fn] {
			return
		}
		seen[fn] = true
		out = append(out, fn)
		for _, anon := range fn.AnonFuncs {
			add(anon)
		}
	}
	for _, fn := range prog.Funcs {
		add(fn)
	}
	if prog.SSA != nil && prog.SSA.Pkg != nil {
		if initFn := prog.SSA.Pkg.Func("init"); initFn != nil {
			add(initFn)
		}
		for _, m := range prog.SSA.Pkg.Members {
			if fn, ok := m.(*ssa.Function); ok {
				add(fn)
			}
		}
	}
	return out
}

func (c *checker) computeInitInvariants() *initInvariants {
	inv := &initInvariants{
		nonNil:    make(map[fieldID]bool),
		constBool: make(map[fieldID]bool),
		initStore: make(map[*ssa.Alloc]map[int]*ssa.Store),
	}
	pkg := c.pass.Pkg
	if pkg == nil {
		return inv
	}
	// If the package imports reflect, reflection can zero or mutate unexported
	// struct fields dynamically; stay conservative and infer no invariants.
	for _, imp := range pkg.Imports() {
		if imp.Path() == "reflect" {
			return inv
		}
	}

	allFuncs := collectAllPkgFuncs(c.prog)

	// Step 1: find all allocations of unexported named struct types declared in
	// this package, and collect disqualifying type uses.
	allocsByType := make(map[*types.Named][]*ssa.Alloc)
	disqualified := make(map[*types.Named]bool)

	// Helper to disqualify a named unexported struct type (either T or *T).
	disqualifyNamed := func(t types.Type) {
		if t == nil {
			return
		}
		if ptr, ok := types.Unalias(t).(*types.Pointer); ok {
			t = ptr.Elem()
		}
		if named, ok := types.Unalias(t).(*types.Named); ok && named.Obj().Pkg() == pkg {
			disqualified[named] = true
		}
	}

	// Any unexported struct embedded/held by value inside another type (struct,
	// slice, array, map, chan) can be zero-initialized without an explicit Alloc
	// of *T. Disqualify all such types.
	var scanTypeForValueT func(t types.Type, seen map[types.Type]bool)
	scanTypeForValueT = func(t types.Type, seen map[types.Type]bool) {
		if t == nil || seen[t] {
			return
		}
		seen[t] = true
		switch u := types.Unalias(t).(type) {
		case *types.Named:
			if u.Obj().Pkg() == pkg && !u.Obj().Exported() {
				if _, isStruct := u.Underlying().(*types.Struct); isStruct {
					disqualified[u] = true
				}
			}
			scanTypeForValueT(u.Underlying(), seen)
		case *types.Pointer:
			if _, isNamed := types.Unalias(u.Elem()).(*types.Named); !isNamed {
				scanTypeForValueT(u.Elem(), seen)
			}
		case *types.Struct:
			for i := range u.NumFields() {
				scanTypeForValueT(u.Field(i).Type(), seen)
			}
		case *types.Slice:
			scanTypeForValueT(u.Elem(), seen)
		case *types.Array:
			scanTypeForValueT(u.Elem(), seen)
		case *types.Map:
			scanTypeForValueT(u.Key(), seen)
			scanTypeForValueT(u.Elem(), seen)
		case *types.Chan:
			scanTypeForValueT(u.Elem(), seen)
		}
	}

	// Check package-level types and globals.
	seenTypes := make(map[types.Type]bool)
	for _, name := range pkg.Scope().Names() {
		obj := pkg.Scope().Lookup(name)
		switch o := obj.(type) {
		case *types.TypeName:
			if named, ok := types.Unalias(o.Type()).(*types.Named); ok {
				if st, ok := named.Underlying().(*types.Struct); ok {
					for i := range st.NumFields() {
						scanTypeForValueT(st.Field(i).Type(), seenTypes)
					}
				}
			}
		case *types.Var:
			scanTypeForValueT(o.Type(), seenTypes)
		}
	}

	for _, fn := range allFuncs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Alloc:
					if ptr, ok := types.Unalias(x.Type()).(*types.Pointer); ok {
						if named, ok := types.Unalias(ptr.Elem()).(*types.Named); ok &&
							named.Obj().Pkg() == pkg && !named.Obj().Exported() {
							if _, isStruct := named.Underlying().(*types.Struct); isStruct {
								allocsByType[named] = append(allocsByType[named], x)
							}
						} else {
							scanTypeForValueT(ptr.Elem(), seenTypes)
						}
					}
				case *ssa.MakeSlice:
					scanTypeForValueT(x.Type(), seenTypes)
				case *ssa.MakeMap:
					scanTypeForValueT(x.Type(), seenTypes)
				case *ssa.MakeChan:
					scanTypeForValueT(x.Type(), seenTypes)
				case *ssa.Convert:
					// Disqualify conversions in either direction (e.g. unsafe.Pointer <-> *T).
					disqualifyNamed(x.Type())
					disqualifyNamed(x.X.Type())
				case *ssa.ChangeType:
					// Disqualify type conversions in either direction (e.g. (*twin)(x) <-> *T).
					disqualifyNamed(x.Type())
					disqualifyNamed(x.X.Type())
				case *ssa.Store:
					// Whole-struct assignment (*se = ...) can overwrite all fields.
					if ptr, ok := types.Unalias(x.Addr.Type()).(*types.Pointer); ok {
						if named, ok := types.Unalias(ptr.Elem()).(*types.Named); ok && named.Obj().Pkg() == pkg {
							if _, isStruct := named.Underlying().(*types.Struct); isStruct {
								disqualified[named] = true
							}
						}
					}
				case *ssa.Call:
					// If an instantiated generic function is called with T or *T
					// (e.g. zero[t]() returning new(T)), disqualify T because the
					// generic body can allocate a zero-valued T outside this scan.
					if callee := x.Call.StaticCallee(); callee != nil && callee.Origin() != nil {
						for _, ta := range callee.TypeArgs() {
							disqualifyNamed(ta)
						}
						disqualifyNamed(x.Type())
					}
				}
			}
		}
	}

	if len(allocsByType) == 0 {
		return inv
	}

	// Helper: prove that value v at instruction at is guaranteed non-nil.
	var isProvenNonNil func(v ssa.Value, at ssa.Instruction, depth int) bool
	isProvenNonNil = func(v ssa.Value, at ssa.Instruction, depth int) bool {
		if v == nil || depth > 2 {
			return false
		}
		if isKnownNonNil(v) {
			return true
		}
		switch x := v.(type) {
		case *ssa.MakeInterface:
			if isKnownNonNil(x.X) {
				return true
			}
			switch x.X.Type().Underlying().(type) {
			case *types.Basic, *types.Struct, *types.Array:
				return true
			}
			return isProvenNonNil(x.X, at, depth+1)
		case *ssa.ChangeInterface:
			return isProvenNonNil(x.X, at, depth+1)
		case *ssa.ChangeType:
			return isProvenNonNil(x.X, at, depth+1)
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if alloc, ok := x.X.(*ssa.Alloc); ok && alloc.Parent() == at.Parent() {
					if st := soleDominatingStore(alloc, at); st != nil {
						return isProvenNonNil(st.Val, st, depth+1)
					}
				}
			}
		}
		// Check if a dominating guard at `at` proves v != nil.
		if at != nil {
			guardedNonNil := false
			visitGuards(at, func(g guard) bool {
				if g.after || g.loop {
					return true
				}
				bin, ok := g.cond.(*ssa.BinOp)
				if !ok || (bin.Op != token.EQL && bin.Op != token.NEQ) {
					return true
				}
				var other ssa.Value
				if k, ok := bin.X.(*ssa.Const); ok && k.IsNil() {
					other = bin.Y
				} else if k, ok := bin.Y.(*ssa.Const); ok && k.IsNil() {
					other = bin.X
				}
				if other == v && ((bin.Op == token.NEQ && g.holds) || (bin.Op == token.EQL && !g.holds)) {
					guardedNonNil = true
					return false
				}
				return true
			})
			if guardedNonNil {
				return true
			}
		}
		return false
	}

	// Step 2: collect all FieldAddr uses per (T, fieldIdx) across all package funcs.
	fieldAddrs := make(map[fieldID][]*ssa.FieldAddr)
	for _, fn := range allFuncs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				fa, ok := instr.(*ssa.FieldAddr)
				if !ok {
					continue
				}
				ptr, ok := types.Unalias(fa.X.Type()).(*types.Pointer)
				if !ok {
					continue
				}
				named, ok := types.Unalias(ptr.Elem()).(*types.Named)
				if !ok || disqualified[named] || len(allocsByType[named]) == 0 {
					continue
				}
				id := fieldID{typ: named, field: fa.Field}
				fieldAddrs[id] = append(fieldAddrs[id], fa)
			}
		}
	}

	// Step 3: verify each candidate unexported field of each non-disqualified type.
	for named, allocs := range allocsByType {
		if disqualified[named] {
			continue
		}
		st := named.Underlying().(*types.Struct)
		for fIdx := range st.NumFields() {
			fv := st.Field(fIdx)
			if fv.Exported() {
				continue
			}
			isNillable := isNillableFieldType(fv.Type())
			isBool := isBoolFieldType(fv.Type())
			if !isNillable && !isBool {
				continue
			}
			id := fieldID{typ: named, field: fIdx}
			fas := fieldAddrs[id]
			if len(fas) == 0 {
				continue
			}

			// 3a. Every FieldAddr for (T, fIdx) must only be read or stored to
			// (no address escape), and every store must preserve the invariant.
			allStoresValid := true
			haveBool := false
			boolVal := false
			for _, fa := range fas {
				if fa.Referrers() == nil {
					continue
				}
				for _, ref := range *fa.Referrers() {
					switch x := ref.(type) {
					case *ssa.DebugRef:
					case *ssa.UnOp:
						if x.Op != token.MUL || x.X != fa {
							allStoresValid = false
						}
					case *ssa.Store:
						if x.Addr != fa {
							allStoresValid = false
							break
						}
						if isNillable {
							if !isProvenNonNil(x.Val, x, 0) {
								allStoresValid = false
							}
						} else if isBool {
							k, ok := x.Val.(*ssa.Const)
							if !ok || k.Value == nil || k.Value.Kind() != constant.Bool {
								allStoresValid = false
								break
							}
							bv := constant.BoolVal(k.Value)
							if !haveBool {
								haveBool, boolVal = true, bv
							} else if boolVal != bv {
								allStoresValid = false
							}
						}
					default:
						allStoresValid = false
					}
					if !allStoresValid {
						break
					}
				}
				if !allStoresValid {
					break
				}
			}
			if !allStoresValid || (isBool && !haveBool) {
				continue
			}

			// 3b. Every allocation of *T must initialize field fIdx before any
			// publication or read of the allocation.
			allAllocsInit := true
			allocInitStores := make(map[*ssa.Alloc]*ssa.Store, len(allocs))
			for _, alloc := range allocs {
				initSt := findDominatingFieldInit(alloc, fIdx)
				if initSt == nil || !allocSafeBeforeInit(alloc, fIdx, initSt) {
					allAllocsInit = false
					break
				}
				allocInitStores[alloc] = initSt
			}
			if !allAllocsInit {
				continue
			}

			// Invariant proven!
			for alloc, st := range allocInitStores {
				if inv.initStore[alloc] == nil {
					inv.initStore[alloc] = make(map[int]*ssa.Store)
				}
				inv.initStore[alloc][fIdx] = st
			}
			if isNillable {
				inv.nonNil[id] = true
			} else if isBool {
				inv.constBool[id] = boolVal
			}
		}
	}
	return inv
}

// soleDominatingStore returns the unique store into local alloc if alloc is
// only ever stored to once (not escaped by address) and that store dominates at.
func soleDominatingStore(alloc *ssa.Alloc, at ssa.Instruction) *ssa.Store {
	if alloc.Referrers() == nil || at == nil {
		return nil
	}
	var sole *ssa.Store
	for _, ref := range *alloc.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if x.Op != token.MUL || x.X != alloc {
				return nil
			}
		case *ssa.Store:
			if x.Addr != alloc || sole != nil {
				return nil
			}
			sole = x
		default:
			return nil
		}
	}
	if sole == nil || !engine.Dominates(sole, at) {
		return nil
	}
	return sole
}

func isNillableFieldType(t types.Type) bool {
	switch t.Underlying().(type) {
	case *types.Pointer, *types.Map, *types.Chan, *types.Signature, *types.Slice, *types.Interface:
		return true
	}
	return false
}

func isBoolFieldType(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.Bool
}

// findDominatingFieldInit finds a store to FieldAddr(alloc, fIdx) in alloc's
// function that dominates all uses of alloc.
func findDominatingFieldInit(alloc *ssa.Alloc, fIdx int) *ssa.Store {
	if alloc.Referrers() == nil {
		return nil
	}
	var candidate *ssa.Store
	for _, ref := range *alloc.Referrers() {
		fa, ok := ref.(*ssa.FieldAddr)
		if !ok || fa.X != alloc || fa.Field != fIdx || fa.Referrers() == nil {
			continue
		}
		for _, fref := range *fa.Referrers() {
			st, ok := fref.(*ssa.Store)
			if !ok || st.Addr != fa {
				continue
			}
			if candidate == nil || engine.Dominates(st, candidate) {
				candidate = st
			}
		}
	}
	return candidate
}

// allocSafeBeforeInit reports whether every use of alloc (other than storing
// into its own fields) is dominated by initSt.
func allocSafeBeforeInit(alloc *ssa.Alloc, fIdx int, initSt *ssa.Store) bool {
	if alloc.Referrers() == nil {
		return true
	}
	// Ensure initSt is not skipped on any path before a non-init use.
	var checked []ssa.Instruction
	for _, ref := range *alloc.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
			continue
		case *ssa.FieldAddr:
			if x.X != alloc {
				return false
			}
			if x.Referrers() == nil {
				continue
			}
			for _, fref := range *x.Referrers() {
				if _, isDbg := fref.(*ssa.DebugRef); isDbg {
					continue
				}
				if st, ok := fref.(*ssa.Store); ok && st.Addr == x {
					continue
				}
				checked = append(checked, fref)
			}
		default:
			checked = append(checked, ref)
		}
	}
	return !slices.ContainsFunc(checked, func(use ssa.Instruction) bool {
		return !engine.Dominates(initSt, use)
	})
}
