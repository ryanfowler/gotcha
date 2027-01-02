// Package engine holds the SSA layer that all gotcha modules share:
// canonical identity keys, the package-local call graph, and escape
// heuristics.
package engine

import (
	"go/token"
	"go/types"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// FieldKey identifies a field of a named struct type. It is stable across
// packages and safe to store in an analysis.Fact.
type FieldKey struct {
	PkgPath   string // e.g. "example.com/app/session"
	TypeName  string // named struct type, e.g. "Store"
	FieldName string // e.g. "sessions"; "inner.x" for a field of an unnamed struct field
}

// String returns the key in the form "Type.field".
func (k FieldKey) String() string { return k.TypeName + "." + k.FieldName }

// LockOrigin tells where the root of a LockKey lives.
type LockOrigin uint8

const (
	LockOriginUnknown     LockOrigin = iota
	LockOriginParamField             // param N, optionally followed by a field path
	LockOriginGlobal                 // package-level variable, e.g. globalMu
	LockOriginGlobalField            // field of a package-level variable, e.g. globalStore.mu
)

// LockKey is the canonical name of a memory location that is reachable from
// a function parameter or a package-level variable through struct fields.
//
// The name "LockKey" reflects the main use: naming a mutex. The same key
// form also names the struct that owns an accessed field and the object
// that a call argument points to. One key form for all three lets callers
// relate a held lock to an accessed field with a plain prefix comparison.
//
// A key is relative to a frame. The frame of a declared function is its own
// parameter list. An anonymous function uses the frame of its outermost
// enclosing function, so a closure and its parent name the same lock with
// the same key.
type LockKey struct {
	Origin    LockOrigin
	ParamIdx  int    // valid for LockOriginParamField (0 = receiver for methods)
	PkgPath   string // valid for Global / GlobalField
	Symbol    string // global variable name
	FieldPath string // dot-separated field path, e.g. "mu" or "inner.mu"
}

// String returns a short form for tests and debug output, e.g. "p0.mu".
func (k LockKey) String() string {
	var root string
	switch k.Origin {
	case LockOriginParamField:
		root = "p" + strconv.Itoa(k.ParamIdx)
	case LockOriginGlobal, LockOriginGlobalField:
		root = k.Symbol
	default:
		return "?"
	}
	if k.FieldPath == "" {
		return root
	}
	return root + "." + k.FieldPath
}

// LocationPath returns the path of a Location that leads from a variable of type t to the field path of k. A LockKey does not show the loads
// of pointers, but a Location does.
func (k LockKey) LocationPath(t types.Type) (path string, ok bool) {
	follow := func() {
		switch u := t.Underlying().(type) {
		case *types.Pointer:
			path, t = path+"*", u.Elem()
		case *types.Interface:
			path += "*"
		}
	}
	follow()
	if k.FieldPath == "" {
		return path, true
	}
	for name := range strings.SplitSeq(k.FieldPath, ".") {
		field := FieldNamed(t, name)
		if field == nil {
			return "", false
		}
		path, t = path+"."+name, field.Type()
		follow()
	}
	return path, true
}

// SameRoot reports whether k and o start at the same parameter or global.
func (k LockKey) SameRoot(o LockKey) bool {
	if k.isGlobal() && o.isGlobal() {
		return k.PkgPath == o.PkgPath && k.Symbol == o.Symbol
	}
	return k.Origin == LockOriginParamField && o.Origin == LockOriginParamField && k.ParamIdx == o.ParamIdx
}

func (k LockKey) isGlobal() bool {
	return k.Origin == LockOriginGlobal || k.Origin == LockOriginGlobalField
}

// IsGlobal reports whether the key is rooted at a package-level variable.
// A global key has the same meaning in every frame.
func (k LockKey) IsGlobal() bool { return k.isGlobal() }

// Append returns the key for the location at field path rel below k.
func (k LockKey) Append(rel string) LockKey {
	if rel == "" {
		return k
	}
	if k.FieldPath == "" {
		k.FieldPath = rel
	} else {
		k.FieldPath += "." + rel
	}
	if k.Origin == LockOriginGlobal {
		k.Origin = LockOriginGlobalField
	}
	return k
}

// Under reports whether k names a location at or below base. When it does,
// rel is the field path from base to k ("" when k equals base).
func (k LockKey) Under(base LockKey) (rel string, ok bool) {
	if !k.SameRoot(base) {
		return "", false
	}
	return trimPathPrefix(k.FieldPath, base.FieldPath)
}

// trimPathPrefix removes the dot-separated prefix from path.
func trimPathPrefix(path, prefix string) (string, bool) {
	switch {
	case prefix == "":
		return path, true
	case path == prefix:
		return "", true
	case strings.HasPrefix(path, prefix+"."):
		return path[len(prefix)+1:], true
	}
	return "", false
}

// ResolveLockKey returns the canonical key of the location that v points
// to. v is an address or a pointer value inside fn, for example the
// receiver argument of a Lock call or the X operand of a FieldAddr. The
// frame of the key comes from v itself; fn only documents the call site.
//
// The function follows FieldAddr chains, pointer-field loads, and loads of
// captured or spilled pointer variables back to a root. It succeeds only if
// the root is a parameter of the frame function or a package-level
// variable. Every other root is opaque and gives ok == false. Opaque roots
// include map lookups, slice or array indexing, call results, local
// allocations, parameters of anonymous functions, and Phi nodes whose
// edges do not agree.
func ResolveLockKey(v ssa.Value, _ *ssa.Function) (LockKey, bool) {
	return resolveKey(v, nil)
}

func resolveKey(v ssa.Value, seen map[*ssa.Phi]bool) (LockKey, bool) {
	// path collects field names from the leaf toward the root.
	var path []string
	// shared is true after the load of a field that has a reference, such as a pointer: the location is then outside the
	// struct that has the field, and a copy of the struct leads to the same location.
	shared := false
	finish := func(root LockKey) (LockKey, bool) {
		for _, name := range slices.Backward(path) {
			root = root.Append(name)
		}
		return root, true
	}
	for range MaxSteps {
		switch x := v.(type) {
		case *ssa.FieldAddr:
			name, ok := fieldAddrName(x)
			if !ok {
				return LockKey{}, false
			}
			path = append(path, name)
			v = x.X

		case *ssa.Parameter:
			idx, ok := frameParamIndex(x)
			if !ok {
				return LockKey{}, false
			}
			return finish(LockKey{Origin: LockOriginParamField, ParamIdx: idx})

		case *ssa.Global:
			return finish(globalKey(x))

		case *ssa.UnOp:
			// Only a pointer load can continue the chain.
			if !isLoad(x) {
				return LockKey{}, false
			}
			switch cell := x.X.(type) {
			case *ssa.FieldAddr:
				// Load of a pointer field. The FieldAddr case adds the name.
				v = cell
				shared = true
			case *ssa.Global:
				// Load of a pointer-typed global, e.g. var store *Store.
				return finish(globalKey(cell))
			case *ssa.Alloc, *ssa.FreeVar:
				if param, ok := structParam(cell); ok {
					v = param
					continue
				}
				val, ok := cellValue(cell)
				if !ok {
					return LockKey{}, false
				}
				v = val
			default:
				return LockKey{}, false
			}

		case *ssa.Alloc, *ssa.FreeVar:
			// A pointer field of a struct parameter, such as a value receiver.
			param, ok := structParam(x)
			if !ok || !shared {
				return LockKey{}, false
			}
			v = param

		case *ssa.ChangeType:
			v = x.X
		case *ssa.MakeInterface:
			// Lets a sync.Locker argument resolve to the wrapped mutex.
			v = x.X

		case *ssa.Phi:
			// A Phi resolves if all its inputs agree. An input that is a
			// Phi already under resolution is a loop back-edge: it adds
			// no new origin and is skipped. Reaching such a Phi through a
			// field (n = n.next) is a different location and fails here.
			if seen[x] {
				return LockKey{}, false
			}
			if seen == nil {
				seen = make(map[*ssa.Phi]bool)
			}
			seen[x] = true
			defer delete(seen, x)
			var agreed LockKey
			resolved := false
			for _, e := range x.Edges {
				if p, ok := e.(*ssa.Phi); ok && seen[p] {
					continue
				}
				k, ok := resolveKey(e, seen)
				if !ok || (resolved && k != agreed) {
					return LockKey{}, false
				}
				agreed, resolved = k, true
			}
			if !resolved {
				return LockKey{}, false
			}
			return finish(agreed)

		default:
			return LockKey{}, false
		}
	}
	return LockKey{}, false
}

func globalKey(g *ssa.Global) LockKey {
	k := LockKey{Origin: LockOriginGlobal, Symbol: g.Name()}
	if g.Pkg != nil && g.Pkg.Pkg != nil {
		k.PkgPath = g.Pkg.Pkg.Path()
	}
	return k
}

// frameParamIndex returns the index of p in its function's parameter list.
// It fails for a parameter of an anonymous function, because such a
// parameter is not part of the frame (see LockKey).
func frameParamIndex(p *ssa.Parameter) (int, bool) {
	fn := p.Parent()
	if fn == nil || fn.Parent() != nil {
		return 0, false
	}
	for i, q := range fn.Params {
		if q == p {
			return i, true
		}
	}
	return 0, false
}

// isLoad reports whether u is a pointer dereference.
func isLoad(u *ssa.UnOp) bool { return u.Op == token.MUL }

// cellValue returns the single value that the variable cell holds. cell is
// a local Alloc or a FreeVar that refers to an Alloc of an enclosing
// function.
//
// The lookup succeeds only for a pointer-typed variable that is assigned
// exactly once and whose address is not used for anything other than
// loads, that one store, and closure capture. Go spills a captured
// parameter into such a cell, so this rule lets a closure find the
// receiver of its enclosing method.
func cellValue(cell ssa.Value) (ssa.Value, bool) {
	if !isPointerCell(cell) {
		return nil, false
	}
	return SoleValue(cell)
}

// structParam returns the parameter whose value the struct variable cell always has. Go copies a
// struct parameter, such as a value receiver, into a variable. The lookup succeeds only if the
// function and its closures do no more than read the variable.
func structParam(cell ssa.Value) (*ssa.Parameter, bool) {
	if _, ok := structOf(cell.Type()); !ok {
		return nil, false
	}
	cell, ok := Variable(cell)
	if !ok {
		return nil, false
	}
	variable, ok := cell.(*ssa.Alloc)
	if !ok {
		return nil, false
	}
	var param *ssa.Parameter
	for _, ref := range *variable.Referrers() {
		store, ok := ref.(*ssa.Store)
		if !ok {
			continue
		}
		p, ok := store.Val.(*ssa.Parameter)
		if !ok || param != nil || store.Addr != variable {
			return nil, false
		}
		param = p
	}
	return param, param != nil && onlyRead(variable, true)
}

// onlyRead reports whether the code does no more than read the variable at addr. If stored is
// true, the code can also store to the complete variable.
func onlyRead(addr ssa.Value, stored bool) bool {
	for _, ref := range *addr.Referrers() {
		switch r := ref.(type) {
		case *ssa.UnOp, *ssa.DebugRef:
		case *ssa.Store:
			if !stored || r.Addr != addr {
				return false
			}
		case *ssa.FieldAddr:
			if !onlyRead(r, false) {
				return false
			}
		case *ssa.MakeClosure:
			closure, ok := r.Fn.(*ssa.Function)
			if !ok {
				return false
			}
			for i, bound := range r.Bindings {
				if bound == addr && (i >= len(closure.FreeVars) || !onlyRead(closure.FreeVars[i], false)) {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// freeVarBinding returns the value that the parent function binds to fv
// when it creates the closure.
func freeVarBinding(fv *ssa.FreeVar) (ssa.Value, bool) {
	fn := fv.Parent()
	idx := slices.Index(fn.FreeVars, fv)
	if closure := ClosureOf(fn); closure != nil && idx >= 0 && idx < len(closure.Bindings) {
		return closure.Bindings[idx], true
	}
	return nil, false
}

// ClosureOf returns the instruction of the parent function that creates the closure fn, or nil if fn captures no variable. The referrers
// of an anonymous function are the instructions of its parent that use it, so no search of the parent is necessary.
func ClosureOf(fn *ssa.Function) *ssa.MakeClosure {
	refs := fn.Referrers()
	if refs == nil {
		return nil
	}
	for _, ref := range *refs {
		if closure, ok := ref.(*ssa.MakeClosure); ok && closure.Fn == fn {
			return closure
		}
	}
	return nil
}

// soleStore returns the only Store that writes the variable cell. It fails
// if the cell has zero or several stores, including stores made by closures
// that capture the cell, or if the address of the cell escapes. It also fails
// if the store gives the variable a different value each time; see readsItself.
func soleStore(cell ssa.Value) (*ssa.Store, bool) {
	m := meterOf(cell.Parent())
	if m != nil {
		if v, ok := m.soleStores.Load(cell); ok {
			st, _ := v.(*ssa.Store)
			return st, st != nil
		}
	}
	var stores []*ssa.Store
	var st *ssa.Store
	if collectStoresLimit(cell, &stores, 1, false) && len(stores) == 1 && !readsItself(stores[0].Val, cell) {
		st = stores[0]
	}
	if m != nil {
		m.soleStores.Store(cell, st)
	}
	return st, st != nil
}

// readsItself reports whether the code computes v, the value of the only store to the variable cell, from an earlier value of the variable:
//
//	var all error
//	for _, file := range slices.Backward(files) { // the body is a function literal
//		all = errors.Join(all, file.Close())
//	}
//
// A search that takes v as the value of the variable has no end, because it finds the variable again in v. The value can also come through
// other variables. A function literal that uses its own variable is always the same function, so it does not count.
func readsItself(v, cell ssa.Value) bool {
	seen := make(map[ssa.Value]bool)
	var reads func(v ssa.Value) bool
	reads = func(v ssa.Value) bool {
		if variable, ok := Variable(v); ok {
			v = variable
		}
		if v == cell || seen[v] {
			return v == cell
		}
		seen[v] = true
		switch x := v.(type) {
		case *ssa.MakeClosure:
			return false
		case *ssa.Alloc:
			return readsIn(x, reads)
		case ssa.Instruction:
			return slices.ContainsFunc(x.Operands(nil), func(operand *ssa.Value) bool { return *operand != nil && reads(*operand) })
		}
		return false
	}
	return reads(v)
}

// readsIn reports whether reads is true for a value that the code stores to the variable, the object, or the list at addr, or to a part of it.
func readsIn(addr ssa.Value, reads func(v ssa.Value) bool) bool {
	return slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.Store:
			return x.Addr == addr && reads(x.Val)
		case *ssa.FieldAddr:
			return readsIn(x, reads)
		case *ssa.IndexAddr:
			return x.X == addr && readsIn(x, reads)
		case *ssa.MakeClosure:
			fn, ok := x.Fn.(*ssa.Function)
			i := slices.Index(x.Bindings, addr)
			return ok && i < len(fn.FreeVars) && readsIn(fn.FreeVars[i], reads)
		}
		return false
	})
}

// StoreNotNil returns the only Store that gives the variable cell a value that is not nil; see soleStore. A channel that is nil blocks
// each send and each receive, so an operation on the channel of such a variable has this one value.
func StoreNotNil(cell ssa.Value) (*ssa.Store, bool) {
	if _, ok := cell.(*ssa.Alloc); !ok {
		return nil, false
	}
	var stores []*ssa.Store
	if !collectStoresLimit(cell, &stores, 1, true) || len(stores) != 1 {
		return nil, false
	}
	return stores[0], true
}

// AssignedValues returns the values that the code gives to the local variable cell, also in closures. It returns nil if cell is not a local
// variable, or if other code has its address.
func AssignedValues(cell ssa.Value) (values []ssa.Value) {
	var stores []*ssa.Store
	variable, ok := Variable(cell)
	if _, isLocal := variable.(*ssa.Alloc); !ok || !isLocal || !collectStores(variable, &stores) {
		return nil
	}
	for _, store := range stores {
		values = append(values, store.Val)
	}
	return values
}

func collectStores(cell ssa.Value, out *[]*ssa.Store) bool {
	return collectStoresLimit(cell, out, 0, false)
}

func collectStoresLimit(cell ssa.Value, out *[]*ssa.Store, limit int, skipNil bool) bool {
	refs := cell.Referrers()
	if refs == nil {
		return false
	}
	for _, ref := range *refs {
		switch r := ref.(type) {
		case *ssa.Store:
			if r.Addr != cell {
				return false // the address itself is stored somewhere
			}
			if !IsSelfStore(r) && (!skipNil || !IsNilConst(r.Val)) {
				*out = append(*out, r)
				if limit > 0 && len(*out) > limit {
					return false
				}
			}
		case *ssa.UnOp, *ssa.DebugRef:
		case *ssa.MakeClosure:
			closure, ok := r.Fn.(*ssa.Function)
			if !ok {
				return false
			}
			for i, b := range r.Bindings {
				if b != cell {
					continue
				}
				if i >= len(closure.FreeVars) || !collectStoresLimit(closure.FreeVars[i], out, limit, skipNil) {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// FieldVar returns the *types.Var selected by fa, or (nil, false) if fa.X
// does not point to a concrete struct type (e.g. a struct-constrained type
// parameter) or fa.Field is out of range.
func FieldVar(fa *ssa.FieldAddr) (*types.Var, bool) {
	st, ok := structOf(fa.X.Type())
	if !ok || fa.Field < 0 || fa.Field >= st.NumFields() {
		return nil, false
	}
	return st.Field(fa.Field), true
}

// fieldAddrName returns the name of the field that fa selects.
func fieldAddrName(fa *ssa.FieldAddr) (string, bool) {
	v, ok := FieldVar(fa)
	if !ok {
		return "", false
	}
	return v.Name(), true
}

// structOf returns the struct type that the pointer type t points to.
func structOf(t types.Type) (*types.Struct, bool) {
	ptr, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return nil, false
	}
	st, ok := ptr.Elem().Underlying().(*types.Struct)
	return st, ok
}

// ResolveFieldKey returns the canonical key of the field that fa selects.
// The struct must be a named type declared at package level. A type
// declared inside a function does not resolve: its name is not unique in
// the package. A field of an unnamed struct resolves only if that struct
// is itself a field of a named struct; the key then has a dotted field
// name such as "inner.x".
func ResolveFieldKey(fa *ssa.FieldAddr) (FieldKey, bool) {
	name, ok := fieldAddrName(fa)
	if !ok {
		return FieldKey{}, false
	}
	ptr := fa.X.Type().Underlying().(*types.Pointer)
	if named, ok := types.Unalias(ptr.Elem()).(*types.Named); ok {
		obj := named.Origin().Obj()
		if obj.Pkg() == nil || obj.Parent() != obj.Pkg().Scope() {
			return FieldKey{}, false
		}
		return FieldKey{PkgPath: obj.Pkg().Path(), TypeName: obj.Name(), FieldName: name}, true
	}
	// Unnamed struct: accept it only as a struct-valued field of a named struct.
	outer, ok := fa.X.(*ssa.FieldAddr)
	if !ok {
		return FieldKey{}, false
	}
	key, ok := ResolveFieldKey(outer)
	if !ok {
		return FieldKey{}, false
	}
	key.FieldName += "." + name
	return key, true
}

// InlineFieldKey names a field relative to an enclosing struct up levels
// above its immediate owner. For s.live.n, one level gives Store.live.n.
// A pointer load breaks containment since the pointee may have other owners.
func InlineFieldKey(fa *ssa.FieldAddr, up int) (FieldKey, bool) {
	var suffix string
	for range up {
		name, ok := fieldAddrName(fa)
		parent, inline := fa.X.(*ssa.FieldAddr)
		if !ok || !inline {
			return FieldKey{}, false
		}
		suffix = "." + name + suffix
		fa = parent
	}
	key, ok := ResolveFieldKey(fa)
	if !ok {
		return FieldKey{}, false
	}
	key.FieldName += suffix
	return key, true
}

// CanonicalLockID maps a lock key in fn to a package-qualified canonical ID and
// a short display name. It returns ok=false for local/unknown locks or locks
// directly on sync package types.
func CanonicalLockID(fn *ssa.Function, k LockKey) (id, display string, ok bool) {
	switch k.Origin {
	case LockOriginGlobal:
		return k.PkgPath + "." + k.Symbol, k.Symbol, true
	case LockOriginGlobalField:
		return k.PkgPath + "." + k.Symbol + "." + k.FieldPath, k.Symbol + "." + k.FieldPath, true
	case LockOriginParamField:
		if k.FieldPath == "" || fn == nil {
			return "", "", false
		}
		frame := Frame(fn)
		if k.ParamIdx < 0 || k.ParamIdx >= len(frame.Params) {
			return "", "", false
		}
		t := frame.Params[k.ParamIdx].Type()
		if ptr, isPtr := t.Underlying().(*types.Pointer); isPtr {
			t = ptr.Elem()
		}
		named, isNamed := types.Unalias(t).(*types.Named)
		if !isNamed || named.Origin().Obj().Pkg() == nil || named.Origin().Obj().Pkg().Path() == "sync" {
			return "", "", false
		}
		obj := named.Origin().Obj()
		return obj.Pkg().Path() + "." + obj.Name() + "." + k.FieldPath, obj.Name() + "." + k.FieldPath, true
	}
	return "", "", false
}

// OwnerLockID names the lock with key k in the frame of fn by its innermost
// owning struct type. A type that only embeds a mutex is not treated as an
// owner unless it is the outermost parameter type itself.
func OwnerLockID(fn *ssa.Function, k LockKey) (id, display string, ok bool) {
	id, display, ok = CanonicalLockID(fn, k)
	if !ok || k.Origin != LockOriginParamField {
		return id, display, ok
	}
	t := Frame(fn).Params[k.ParamIdx].Type()
	path := k.FieldPath
	for path != "" {
		if ptr, isPtr := t.Underlying().(*types.Pointer); isPtr {
			t = ptr.Elem()
		}
		st, isStruct := t.Underlying().(*types.Struct)
		if !isStruct {
			break
		}
		if named, isNamed := types.Unalias(t).(*types.Named); isNamed && named.Obj().Pkg() != nil && (st.NumFields() != 1 || !st.Field(0).Embedded() || path == k.FieldPath) {
			obj := named.Origin().Obj()
			id = obj.Pkg().Path() + "." + obj.Name() + "." + path
			display = obj.Name() + "." + path
		}
		var step string
		step, path, _ = strings.Cut(path, ".")
		if f := FieldNamed(st, step); f != nil {
			t = f.Type()
		}
	}
	return id, display, true
}

// StoredLockID names the mutex with key k in the frame of fn by the struct that has it as a field, or by its package variable. Two
// mutexes with different names are different. It returns false for a mutex behind a pointer or an interface, and for one that has no
// owner in this frame: such a mutex can have more names.
//
// The name of a struct has only its fields. A conversion between two types with the same fields gives one object both types:
//
//	type view store
//	(*view)(s).read()
func StoredLockID(fn *ssa.Function, k LockKey) (string, bool) {
	var t types.Type
	id := ""
	switch k.Origin {
	case LockOriginGlobal, LockOriginGlobalField:
		v := packageVar(fn, k)
		if v == nil {
			return "", false
		}
		t, id = v.Type(), k.PkgPath+"."+k.Symbol
	case LockOriginParamField:
		params := Frame(fn).Params
		if k.ParamIdx < 0 || k.ParamIdx >= len(params) {
			return "", false
		}
		t = params[k.ParamIdx].Type()
	default:
		return "", false
	}
	for path := k.FieldPath; path != ""; {
		if ptr, ok := t.Underlying().(*types.Pointer); ok {
			t = ptr.Elem()
		}
		var step string
		step, path, _ = strings.Cut(path, ".")
		owner, ok := t.Underlying().(*types.Struct)
		if !ok {
			return "", false
		}
		field := FieldNamed(owner, step)
		if field == nil {
			return "", false
		}
		t, id = field.Type(), fieldsID(meterOf(fn), owner)+"."+step
	}
	_, pointer := t.Underlying().(*types.Pointer)
	return id, id != "" && !pointer && IsMutex(t)
}

// fieldsID returns a short text for the names of the fields of a struct. Two structs with the same fields have the same text.
func fieldsID(m *meter, t *types.Struct) string {
	if m != nil {
		if v, ok := m.fieldsIDs.Load(t); ok {
			return v.(string)
		}
	}
	const offset64, prime64 = 14695981039346656037, 1099511628211
	h := uint64(offset64)
	add := func(s string) {
		for i := range len(s) {
			h ^= uint64(s[i])
			h *= prime64
		}
	}
	for f := range t.Fields() {
		if !f.Exported() {
			add(f.Pkg().Path())
			add(".")
		}
		add(f.Name())
		add(" ")
	}
	id := strconv.FormatUint(h, 36)
	if m != nil {
		m.fieldsIDs.Store(t, id)
	}
	return id
}

// packageVar returns the package variable of k, if the package of fn or one of its imports declares it.
func packageVar(fn *ssa.Function, k LockKey) *types.Var {
	if fn.Pkg == nil {
		return nil
	}
	for _, pkg := range append([]*types.Package{fn.Pkg.Pkg}, fn.Pkg.Pkg.Imports()...) {
		if pkg.Path() == k.PkgPath {
			v, _ := pkg.Scope().Lookup(k.Symbol).(*types.Var)
			return v
		}
	}
	return nil
}
