package races

import (
	"cmp"
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// callback is a function value whose body is certain.
type callback struct {
	fn *ssa.Function
	// closure creates the value. It is nil for a plain function. If fn is
	// a method, closure binds the receiver: the first parameter of fn.
	closure *ssa.MakeClosure
	method  bool
}

// ctxKey identifies a callback slot in a context: either a function
// parameter directly (field == "") or a stable struct field of a pointer
// parameter.
type ctxKey struct {
	param *ssa.Parameter
	field string
}

// context gives the functions that the parameters (or their stable struct
// fields) of a function hold in one call. A function that runs its argument
// does different work in each context, so it has one summary for each context:
//
//	func (p *pool) Go(f func()) { go f() }
//
// The context of a closure also holds the parameters of the functions
// around it.
type context map[ctxKey]callback

// key returns a text that is equal for equal contexts.
func (x context) key() string {
	parts := make([]string, 0, len(x))
	for k, cb := range x {
		parts = append(parts, fmt.Sprintf("%p %s %p %p %t", k.param, k.field, cb.fn, cb.closure, cb.fn == nil))
	}
	slices.SortFunc(parts, cmp.Compare)
	return strings.Join(parts, ";")
}

// madeBy reports whether fn creates a closure of the context.
func (x context) madeBy(fn *ssa.Function) bool {
	for _, cb := range x {
		if cb.closure != nil && cb.closure.Parent() == fn {
			return true
		}
	}
	return false
}

// resolveState tracks active recursion nodes and total steps across mutually
// recursive callback resolution helpers so cycles and exponential blowup
// cannot occur.
type resolveState struct {
	seen  map[ssa.Value]bool
	steps int
}

func (s *resolveState) enter(v ssa.Value) bool {
	if s.steps >= engine.MaxSteps {
		return false
	}
	if s.seen == nil {
		s.seen = make(map[ssa.Value]bool)
	}
	if s.seen[v] {
		return false
	}
	s.steps++
	s.seen[v] = true
	return true
}

func (s *resolveState) leave(v ssa.Value) {
	delete(s.seen, v)
}

// resolve returns the function that the value v holds in a context.
func (c *checker) resolve(v ssa.Value, ctx context) (callback, bool) {
	return c.resolveSeen(v, ctx, &resolveState{})
}

func (c *checker) resolveSeen(v ssa.Value, ctx context, state *resolveState) (callback, bool) {
	// The limit ends a cycle of variables, as after "a = b; b = a".
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.Function:
			return callback{fn: x}, c.isLocal(x)
		case *ssa.MakeClosure:
			if m := c.boundMethod(x); m != nil {
				return callback{fn: m, closure: x, method: true}, c.isLocal(m)
			}
			fn := x.Fn.(*ssa.Function)
			return callback{fn: fn, closure: x}, c.isLocal(fn)
		case *ssa.Parameter:
			cb, ok := ctx[ctxKey{param: x}]
			return cb, ok && cb.fn != nil
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.UnOp:
			if isLoad(x) {
				if value, ok := engine.SoleValue(x.X); ok {
					v = value
					continue
				}
				if fa, ok := x.X.(*ssa.FieldAddr); ok && c.stable(fa) {
					if cb, ok := c.resolveFieldSeen(fa, ctx, state); ok {
						return cb, true
					}
				}
				if cbs, ok := c.resolveSliceLiteralCallbacksSeen(x, ctx, state); ok && len(cbs) == 1 {
					return cbs[0], true
				}
			}
		case *ssa.Field:
			if cbs, ok := c.resolveSliceLiteralCallbacksSeen(x, ctx, state); ok && len(cbs) == 1 {
				return cbs[0], true
			}
		}
		break
	}
	return callback{}, false
}

// resolveSliceLiteralCallbacks resolves all callbacks loaded from a local
// slice literal (such as "phases := []struct{ f func() }{{f: c.a}, {f: c.b}}")
// when every element stored into that slot resolves to a known callback.
func (c *checker) resolveSliceLiteralCallbacks(v ssa.Value, ctx context) ([]callback, bool) {
	return c.resolveSliceLiteralCallbacksSeen(v, ctx, &resolveState{})
}

func (c *checker) resolveSliceLiteralCallbacksSeen(v ssa.Value, ctx context, state *resolveState) ([]callback, bool) {
	var idx *ssa.IndexAddr
	fieldIdx := -1
	switch x := v.(type) {
	case *ssa.UnOp:
		switch addr := x.X.(type) {
		case *ssa.IndexAddr:
			idx = addr
		case *ssa.FieldAddr:
			if ia, ok := addr.X.(*ssa.IndexAddr); ok {
				idx, fieldIdx = ia, addr.Field
			} else if val, ok := soleStructStore(addr.X); ok {
				// Loop variable copy: p := phases[i]; p.f()
				if load, ok := val.(*ssa.UnOp); ok && isLoad(load) {
					if ia, ok := load.X.(*ssa.IndexAddr); ok {
						idx, fieldIdx = ia, addr.Field
					}
				}
			}
		}
	case *ssa.Field:
		if load, ok := x.X.(*ssa.UnOp); ok && isLoad(load) {
			if ia, ok := load.X.(*ssa.IndexAddr); ok {
				idx, fieldIdx = ia, x.Field
			}
		}
	}
	if idx == nil {
		return nil, false
	}
	// Walk from idx.X back to the backing array *ssa.Alloc of a slice literal.
	base := idx.X
	hasLow := false
	for range engine.MaxSteps {
		switch x := base.(type) {
		case *ssa.Slice:
			if x.Low != nil {
				k, ok := x.Low.(*ssa.Const)
				if !ok || k.Value == nil || k.Value.Kind() != constant.Int {
					hasLow = true
				} else if low, exact := constant.Int64Val(k.Value); !exact || low != 0 {
					hasLow = true
				}
			}
			base = x.X
			continue
		case *ssa.UnOp:
			if isLoad(x) {
				if val, ok := engine.SoleValue(x.X); ok {
					base = val
					continue
				}
			}
		}
		break
	}
	arr, ok := base.(*ssa.Alloc)
	if !ok || arr.Referrers() == nil || arr.Parent() != v.Parent() {
		return nil, false
	}
	var wantIdx int64
	hasWantIdx := false
	if !hasLow {
		if k, ok := idx.Index.(*ssa.Const); ok && k.Value != nil && k.Value.Kind() == constant.Int {
			wantIdx, hasWantIdx = constant.Int64Val(k.Value)
		}
	}
	if !state.enter(arr) {
		return nil, false
	}
	defer state.leave(arr)
	var out []callback
	record := func(val ssa.Value) bool {
		cb, ok := c.resolveSeen(val, ctx, state)
		if !ok {
			return false
		}
		if !slices.Contains(out, cb) {
			if len(out) >= 16 {
				return false
			}
			out = append(out, cb)
		}
		return true
	}
	checkStructField := func(elemAddr ssa.Value) bool {
		if elemAddr.Referrers() == nil {
			return false
		}
		for _, iref := range *elemAddr.Referrers() {
			if st, ok := iref.(*ssa.Store); ok && st.Addr == elemAddr {
				// Whole-struct copy from a complit alloc: *(&arr[0]) = *complit
				if load, ok := st.Val.(*ssa.UnOp); ok && isLoad(load) {
					if complit, ok := load.X.(*ssa.Alloc); ok && complit.Referrers() != nil {
						for _, cref := range *complit.Referrers() {
							fa, ok := cref.(*ssa.FieldAddr)
							if !ok || fa.Field != fieldIdx || fa.Referrers() == nil {
								continue
							}
							for _, fref := range *fa.Referrers() {
								if fst, ok := fref.(*ssa.Store); ok && fst.Addr == fa {
									if !record(fst.Val) {
										return false
									}
								}
							}
						}
					}
				}
				continue
			}
			fa, ok := iref.(*ssa.FieldAddr)
			if !ok || fa.Field != fieldIdx || fa.Referrers() == nil {
				continue
			}
			for _, fref := range *fa.Referrers() {
				if st, ok := fref.(*ssa.Store); ok && st.Addr == fa {
					if !record(st.Val) {
						return false
					}
				}
			}
		}
		return true
	}
	for _, ref := range *arr.Referrers() {
		switch r := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.Slice:
			if !c.sliceReadOnly(r, arr.Parent()) {
				return nil, false
			}
		case *ssa.IndexAddr:
			if r.Referrers() == nil {
				continue
			}
			if hasWantIdx {
				if k, ok := r.Index.(*ssa.Const); ok && k.Value != nil && k.Value.Kind() == constant.Int {
					if ri, ok := constant.Int64Val(k.Value); ok && ri != wantIdx {
						continue
					}
				}
			}
			if fieldIdx < 0 {
				for _, iref := range *r.Referrers() {
					if st, ok := iref.(*ssa.Store); ok && st.Addr == r {
						if !record(st.Val) {
							return nil, false
						}
					}
				}
				continue
			}
			if !checkStructField(r) {
				return nil, false
			}
		default:
			return nil, false
		}
	}
	return out, len(out) > 0
}

// sliceReadOnly reports whether every use of the slice value v (and any
// re-slices, local copies, or closure captures of it) only reads elements,
// inspects len/cap, or returns the slice from owner without modifying
// elements or escaping beforehand.
func (c *checker) sliceReadOnly(v ssa.Value, owner *ssa.Function) bool {
	seen := make(map[ssa.Value]bool)
	var addrReadOnly func(addr ssa.Value) bool
	addrReadOnly = func(addr ssa.Value) bool {
		if seen[addr] {
			return true
		}
		seen[addr] = true
		if addr.Referrers() == nil {
			return false
		}
		for _, ref := range *addr.Referrers() {
			switch r := ref.(type) {
			case *ssa.DebugRef:
			case *ssa.UnOp:
				if !isLoad(r) {
					return false
				}
			case *ssa.FieldAddr:
				if !addrReadOnly(r) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	var visit func(cur ssa.Value) bool
	visit = func(cur ssa.Value) bool {
		if seen[cur] {
			return true
		}
		seen[cur] = true
		if cur.Referrers() == nil {
			return false
		}
		for _, ref := range *cur.Referrers() {
			switch r := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
			case *ssa.Slice:
				if r.X != cur || !visit(r) {
					return false
				}
			case *ssa.ChangeType:
				if !visit(r) {
					return false
				}
			case *ssa.UnOp:
				if !isLoad(r) || !visit(r) {
					return false
				}
			case *ssa.IndexAddr:
				if r.X != cur || !addrReadOnly(r) {
					return false
				}
			case *ssa.Store:
				if r.Addr == cur {
					continue
				}
				if val, sole := soleValueOf(r.Addr); sole && val == cur {
					if !visit(r.Addr) {
						return false
					}
					continue
				}
				return false
			case *ssa.MakeClosure:
				fn, ok := r.Fn.(*ssa.Function)
				if !ok || !c.isLocal(fn) {
					return false
				}
				for i, b := range r.Bindings {
					if b == cur && (i >= len(fn.FreeVars) || !visit(fn.FreeVars[i])) {
						return false
					}
				}
			case ssa.CallInstruction:
				if b, ok := r.Common().Value.(*ssa.Builtin); ok && (b.Name() == "len" || b.Name() == "cap") {
					continue
				}
				return false
			case *ssa.Return:
				if r.Parent() != owner {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	return visit(v)
}

// soleStructStore returns the unique whole-struct store value to a local
// struct allocation v, ignoring read-only FieldAddr referrers.
func soleStructStore(v ssa.Value) (ssa.Value, bool) {
	alloc, ok := v.(*ssa.Alloc)
	if !ok || alloc.Referrers() == nil {
		return nil, false
	}
	var val ssa.Value
	for _, ref := range *alloc.Referrers() {
		switch r := ref.(type) {
		case *ssa.Store:
			if r.Addr != alloc || val != nil {
				return nil, false
			}
			val = r.Val
		case *ssa.FieldAddr:
			if r.Referrers() == nil {
				continue
			}
			for _, fref := range *r.Referrers() {
				switch fr := fref.(type) {
				case *ssa.UnOp, *ssa.DebugRef:
				default:
					_ = fr
					return nil, false
				}
			}
		case *ssa.UnOp, *ssa.DebugRef:
		default:
			return nil, false
		}
	}
	return val, val != nil
}

// resolveFieldSeen resolves a callback loaded from a stable struct field fa.
func (c *checker) resolveFieldSeen(fa *ssa.FieldAddr, ctx context, state *resolveState) (callback, bool) {
	if !state.enter(fa) {
		return callback{}, false
	}
	defer state.leave(fa)
	ptr, ok := fa.X.Type().Underlying().(*types.Pointer)
	if !ok {
		return callback{}, false
	}
	st, ok := ptr.Elem().Underlying().(*types.Struct)
	if !ok || fa.Field >= st.NumFields() {
		return callback{}, false
	}
	name := st.Field(fa.Field).Name()
	base := fa.X
	for range engine.MaxSteps {
		switch x := base.(type) {
		case *ssa.Parameter:
			cb, ok := ctx[ctxKey{param: x, field: name}]
			return cb, ok && cb.fn != nil
		case *ssa.Alloc:
			if _, val, ok := engine.SoleFieldStoreValue(x, name); ok {
				return c.resolveSeen(val, ctx, state)
			}
			return callback{}, false
		case *ssa.FreeVar:
			val, ok := engine.CapturedValue(x)
			if !ok {
				return callback{}, false
			}
			base = val
		case *ssa.ChangeType:
			base = x.X
		case *ssa.UnOp:
			if isLoad(x) {
				if val, ok := engine.SoleValue(x.X); ok {
					base = val
					continue
				}
			}
			return callback{}, false
		default:
			return callback{}, false
		}
	}
	return callback{}, false
}

func (c *checker) isLocal(fn *ssa.Function) bool { return c.orders.isLocal(fn) }

// boundMethod returns the method of a method value such as s.run, or nil.
func (c *checker) boundMethod(mc *ssa.MakeClosure) *ssa.Function {
	fn, ok := mc.Fn.(*ssa.Function)
	if !ok || len(mc.Bindings) != 1 || !strings.HasPrefix(fn.Synthetic, "bound method") {
		return nil
	}
	m, ok := fn.Object().(*types.Func)
	if !ok {
		return nil
	}
	return c.prog.SSA.Pkg.Prog.FuncValue(m.Origin())
}

// target is the function that a call or a go statement runs.
type target struct {
	callback
	// args holds the value of each parameter. The receiver of a bound
	// method is a value of the function that made the closure.
	args []ssa.Value
	ctx  context
	// pinned maps (paramIdx, fieldName) to the dominating stored value
	// in the caller at this call site.
	pinned map[pinnedField]ssa.Value
	// recvPrefix is the embedded-value field path (e.g. ".inner") when the
	// call reaches fn through a promoted-method wrapper.
	recvPrefix string
}

type pinnedField struct {
	paramIdx int
	field    string
}

// target finds the function that a call runs in a context. value is the
// called value, and args are the arguments without the receiver of an
// interface.
func (c *checker) target(call ssa.CallInstruction, value ssa.Value, args []ssa.Value, ctx context) (target, bool) {
	var t target
	if common := call.Common(); common.IsInvoke() && value == common.Value {
		t.fn = c.callee(call)
		if t.fn == nil {
			t.fn, t.recvPrefix = c.promotedTarget(call)
		}
		args = append([]ssa.Value{value}, args...)
	} else if cb, ok := c.resolve(value, ctx); ok {
		t.callback = cb
		if cb.method {
			args = append([]ssa.Value{cb.closure.Bindings[0]}, args...)
		}
	} else if value == common.Value {
		t.fn = c.callee(call)
	}
	if t.fn == nil {
		return t, false
	}
	t.args, t.ctx = args, make(context)
	for k, cb := range ctx {
		for outer := t.fn.Parent(); outer != nil; outer = outer.Parent() {
			if k.param.Parent() == outer {
				t.ctx[k] = cb
			}
		}
	}
	if len(args) == len(t.fn.Params) {
		for i, p := range t.fn.Params {
			if _, ok := p.Type().Underlying().(*types.Signature); ok {
				if cb, ok := c.resolve(args[i], ctx); ok {
					t.ctx[ctxKey{param: p}] = cb
				}
				continue
			}
			c.bindStructCallbacks(p, args[i], ctx, t.ctx)
			c.bindPinnedFields(call, i, p, args[i], &t)
		}
	}
	return t, true
}

// promotedTarget resolves an interface call whose sole VTA target is a
// synthetic promoted-method wrapper for an embedded value struct (e.g.,
// "wrapper for (*inner).inc"). It returns the wrapped local method and the
// embedded field path prefix (e.g. ".inner") so receiver locations line up.
func (c *checker) promotedTarget(call ssa.CallInstruction) (*ssa.Function, string) {
	if !call.Common().IsInvoke() || !c.prog.CanResolveDynamic(call) {
		return nil, ""
	}
	cg := c.prog.CallGraph()
	if cg == nil {
		return nil, ""
	}
	node := cg.Nodes[call.Parent()]
	if node == nil {
		return nil, ""
	}
	var wrapper *ssa.Function
	for _, edge := range node.Out {
		if edge.Site != call || edge.Callee == nil || edge.Callee.Func == nil {
			continue
		}
		if wrapper != nil {
			return nil, "" // multiple targets
		}
		wrapper = edge.Callee.Func
	}
	if wrapper == nil || !strings.HasPrefix(wrapper.Synthetic, "wrapper for ") || len(wrapper.Blocks) != 1 || len(wrapper.Params) == 0 {
		return nil, ""
	}
	var innerCall *ssa.Call
	for _, instr := range wrapper.Blocks[0].Instrs {
		if cc, ok := instr.(*ssa.Call); ok {
			if innerCall != nil {
				return nil, ""
			}
			innerCall = cc
		}
	}
	if innerCall == nil || innerCall.Call.IsInvoke() {
		return nil, ""
	}
	target := innerCall.Call.StaticCallee()
	if target == nil || !c.isLocal(target) || len(innerCall.Call.Args) != len(wrapper.Params) || len(target.Params) != len(wrapper.Params) {
		return nil, ""
	}
	for i := 1; i < len(wrapper.Params); i++ {
		if innerCall.Call.Args[i] != wrapper.Params[i] {
			return nil, ""
		}
	}
	// Walk FieldAddr chain from innerCall.Call.Args[0] back to wrapper.Params[0].
	// Only value-embedded fields (no pointer dereference) are accepted.
	var parts []string
	cur := innerCall.Call.Args[0]
	for cur != wrapper.Params[0] {
		fa, ok := cur.(*ssa.FieldAddr)
		if !ok {
			return nil, ""
		}
		ptr, ok := fa.X.Type().Underlying().(*types.Pointer)
		if !ok {
			return nil, ""
		}
		st, ok := ptr.Elem().Underlying().(*types.Struct)
		if !ok || fa.Field >= st.NumFields() {
			return nil, ""
		}
		parts = append(parts, "."+st.Field(fa.Field).Name())
		cur = fa.X
	}
	if len(parts) == 0 {
		return nil, ""
	}
	slices.Reverse(parts)
	return target, strings.Join(parts, "")
}

// bindPinnedFields records fields of args[paramIdx] that have a dominating
// store right before call in call.Parent() (with no intervening store or go
// statement), so the callee can treat p.field as stable and the caller can
// forward p.field* back to the stored value.
func (c *checker) bindPinnedFields(call ssa.CallInstruction, paramIdx int, p *ssa.Parameter, arg ssa.Value, t *target) {
	if _, isGo := call.(*ssa.Go); isGo {
		return
	}
	ptr, ok := p.Type().Underlying().(*types.Pointer)
	if !ok {
		return
	}
	st, ok := ptr.Elem().Underlying().(*types.Struct)
	if !ok {
		return
	}
	caller := call.Parent()
	if caller == nil || arg.Referrers() == nil {
		return
	}
	// Collect stores to fields of arg that dominate call.
	type candidate struct {
		field string
		store *ssa.Store
	}
	var cands []candidate
	storesByField := make(map[string][]*ssa.Store)
	for _, ref := range *arg.Referrers() {
		fa, ok := ref.(*ssa.FieldAddr)
		if !ok || fa.X != arg || fa.Field >= st.NumFields() || fa.Referrers() == nil {
			continue
		}
		name := st.Field(fa.Field).Name()
		for _, fref := range *fa.Referrers() {
			if s, ok := fref.(*ssa.Store); ok && s.Addr == fa && s.Parent() == caller {
				storesByField[name] = append(storesByField[name], s)
			}
		}
	}
	for name, stores := range storesByField {
		if len(stores) != 1 {
			continue
		}
		s := stores[0]
		if !engine.Dominates(s, call) || !isSharedStoredValue(s.Val, s) {
			continue
		}
		// Ensure no go statement or mutating call can run between s and call.
		intervening := false
		for _, b := range caller.Blocks {
			for _, instr := range b.Instrs {
				if instr == call {
					continue
				}
				switch x := instr.(type) {
				case *ssa.Go:
					if engine.MayPrecede(s, x, nil) && engine.MayPrecede(x, call, nil) {
						intervening = true
					}
				case *ssa.Call:
					if engine.MayPrecede(s, x, nil) && engine.MayPrecede(x, call, nil) &&
						c.interveningCallMayMutateField(x, arg, name) {
						intervening = true
					}
				}
				if intervening {
					break
				}
			}
			if intervening {
				break
			}
		}
		if intervening {
			continue
		}
		cands = append(cands, candidate{name, s})
	}
	for _, cand := range cands {
		if c.calleeWritesField(t.fn, p, cand.field) {
			continue
		}
		key := ctxKey{param: p, field: cand.field}
		if _, exists := t.ctx[key]; !exists {
			// Marker entry with fn == nil tells locatorFor(ctx) that p.field is pinned.
			t.ctx[key] = callback{}
		}
		if t.pinned == nil {
			t.pinned = make(map[pinnedField]ssa.Value)
		}
		t.pinned[pinnedField{paramIdx, cand.field}] = cand.store.Val
	}
}

func isSharedStoredValue(v ssa.Value, st *ssa.Store) bool {
	switch v.(type) {
	case *ssa.Parameter, *ssa.Global, *ssa.FreeVar:
		return true
	}
	if v.Referrers() == nil {
		return false
	}
	for _, ref := range *v.Referrers() {
		if ref == st {
			continue
		}
		if _, ok := ref.(*ssa.DebugRef); ok {
			continue
		}
		return true
	}
	return false
}

func (c *checker) calleeWritesField(_ *ssa.Function, p *ssa.Parameter, field string) bool {
	return c.valueWritesField(p, field, make(map[ssa.Value]bool))
}

func (c *checker) valueWritesField(v ssa.Value, field string, seen map[ssa.Value]bool) bool {
	if v == nil || seen[v] {
		return false
	}
	seen[v] = true
	if v.Referrers() == nil {
		return false
	}
	ptr, ok := v.Type().Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	st, ok := ptr.Elem().Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for _, ref := range *v.Referrers() {
		switch r := ref.(type) {
		case *ssa.DebugRef, *ssa.BinOp:
		case *ssa.FieldAddr:
			if r.X != v || r.Field >= st.NumFields() || st.Field(r.Field).Name() != field {
				continue
			}
			if r.Referrers() == nil {
				continue
			}
			for _, fref := range *r.Referrers() {
				switch fr := fref.(type) {
				case *ssa.DebugRef, *ssa.BinOp:
				case *ssa.UnOp:
					if fr.Op != token.MUL {
						return true
					}
				default:
					return true
				}
			}
		case *ssa.UnOp:
			if r.Op != token.MUL {
				return true
			}
		case *ssa.Store:
			if r.Addr == v {
				return true
			}
			// Handle local capture cells (t = new *Struct; *t = p) without
			// spuriously treating closure capture as a field write.
			if alloc, ok := r.Addr.(*ssa.Alloc); ok && alloc.Parent() == r.Parent() {
				if c.cellValueWritesField(alloc, r, field, seen) {
					return true
				}
				continue
			}
			return true
		case *ssa.ChangeType:
			if c.valueWritesField(r, field, seen) {
				return true
			}
		case *ssa.Phi:
			if c.valueWritesField(r, field, seen) {
				return true
			}
		case *ssa.MakeClosure:
			fn, ok := r.Fn.(*ssa.Function)
			if !ok {
				return true
			}
			for i, b := range r.Bindings {
				if b != v {
					continue
				}
				if strings.HasPrefix(fn.Synthetic, "bound method") {
					if obj, ok := fn.Object().(*types.Func); ok && c.prog.SSA != nil && c.prog.SSA.Pkg != nil {
						if target := c.prog.SSA.Pkg.Prog.FuncValue(obj); target != nil && c.isLocal(target) && len(target.Params) > 0 {
							if c.valueWritesField(target.Params[0], field, seen) {
								return true
							}
							continue
						}
					}
					return true
				}
				if !c.isLocal(fn) || i >= len(fn.FreeVars) {
					return true
				}
				if c.valueWritesField(fn.FreeVars[i], field, seen) {
					return true
				}
			}
		case ssa.CallInstruction:
			common := r.Common()
			callee := common.StaticCallee()
			if callee == nil || common.IsInvoke() {
				return true
			}
			if strings.HasPrefix(callee.Synthetic, "bound method") {
				if obj, ok := callee.Object().(*types.Func); ok && c.prog.SSA != nil && c.prog.SSA.Pkg != nil {
					if target := c.prog.SSA.Pkg.Prog.FuncValue(obj); target != nil && c.isLocal(target) {
						for i, arg := range common.Args {
							if arg == v {
								if i+1 >= len(target.Params) {
									return true
								}
								if c.valueWritesField(target.Params[i+1], field, seen) {
									return true
								}
							}
						}
						continue
					}
				}
				return true
			}
			if !c.isLocal(callee) {
				if callee.Pkg != nil && isPurePackage(callee.Pkg.Pkg.Path()) {
					continue
				}
				return true
			}
			for i, arg := range common.Args {
				if arg == v {
					if i >= len(callee.Params) {
						return true
					}
					if c.valueWritesField(callee.Params[i], field, seen) {
						return true
					}
				}
			}
		default:
			return true
		}
	}
	return false
}

// cellValueWritesField checks a local pointer cell (e.g. a closure capture cell
// holding *Struct) initialized by initStore to see if any loaded value writes field.
func (c *checker) cellValueWritesField(cell ssa.Value, initStore *ssa.Store, field string, seen map[ssa.Value]bool) bool {
	if cell == nil || seen[cell] {
		return false
	}
	seen[cell] = true
	if cell.Referrers() == nil {
		return false
	}
	for _, ref := range *cell.Referrers() {
		if ref == initStore {
			continue
		}
		switch r := ref.(type) {
		case *ssa.DebugRef, *ssa.BinOp:
		case *ssa.UnOp:
			if r.Op != token.MUL {
				return true
			}
			if c.valueWritesField(r, field, seen) {
				return true
			}
		case *ssa.MakeClosure:
			fn, ok := r.Fn.(*ssa.Function)
			if !ok || !c.isLocal(fn) {
				return true
			}
			for i, b := range r.Bindings {
				if b != cell {
					continue
				}
				if i >= len(fn.FreeVars) {
					return true
				}
				if c.cellValueWritesField(fn.FreeVars[i], nil, field, seen) {
					return true
				}
			}
		default:
			return true
		}
	}
	return false
}

// interveningCallMayMutateField reports whether a call running between a store
// to arg.field and a subsequent call could overwrite arg.field.
func (c *checker) interveningCallMayMutateField(ic *ssa.Call, arg ssa.Value, field string) bool {
	common := &ic.Call
	if _, ok := common.Value.(*ssa.Builtin); ok {
		return false
	}
	// Check if &arg.field is passed directly.
	var argStruct *types.Struct
	if ptr, ok := arg.Type().Underlying().(*types.Pointer); ok {
		argStruct, _ = ptr.Elem().Underlying().(*types.Struct)
	}
	passesArg := false
	for _, a := range common.Args {
		if a == arg {
			passesArg = true
		}
		if fa, ok := a.(*ssa.FieldAddr); ok && fa.X == arg && argStruct != nil && fa.Field < argStruct.NumFields() && argStruct.Field(fa.Field).Name() == field {
			return true
		}
	}
	if mc, ok := common.Value.(*ssa.MakeClosure); ok {
		for _, b := range mc.Bindings {
			if b == arg {
				passesArg = true
			}
			if fa, ok := b.(*ssa.FieldAddr); ok && fa.X == arg && argStruct != nil && fa.Field < argStruct.NumFields() && argStruct.Field(fa.Field).Name() == field {
				return true
			}
		}
	}
	if common.IsInvoke() {
		if common.Value == arg {
			return true
		}
		return passesArg || !isUnescapedLocalBefore(arg, ic)
	}
	callee := common.StaticCallee()
	if callee == nil {
		return passesArg || !isUnescapedLocalBefore(arg, ic)
	}
	if obj, ok := callee.Object().(*types.Func); ok && obj.Pkg() != nil {
		path := obj.Pkg().Path()
		if path == "sync" {
			for _, a := range common.Args {
				if isCallable(a.Type()) {
					return true
				}
			}
			return false
		}
		if isPurePackage(path) {
			if passesArg {
				return true
			}
			for _, a := range common.Args {
				if isCallable(a.Type()) {
					return true
				}
			}
			return false
		}
	}
	if passesArg {
		if strings.HasPrefix(callee.Synthetic, "bound method") {
			if obj, ok := callee.Object().(*types.Func); ok && c.prog.SSA != nil && c.prog.SSA.Pkg != nil {
				if target := c.prog.SSA.Pkg.Prog.FuncValue(obj); target != nil && c.isLocal(target) {
					if mc, ok := common.Value.(*ssa.MakeClosure); ok && len(mc.Bindings) == 1 && mc.Bindings[0] == arg {
						if len(target.Params) == 0 || c.valueWritesField(target.Params[0], field, make(map[ssa.Value]bool)) {
							return true
						}
					}
					for i, a := range common.Args {
						if a == arg {
							if i+1 >= len(target.Params) {
								return true
							}
							if c.valueWritesField(target.Params[i+1], field, make(map[ssa.Value]bool)) {
								return true
							}
						}
					}
					return !isUnescapedLocalBefore(arg, ic)
				}
			}
			return true
		}
		if !c.isLocal(callee) {
			return true
		}
		for i, a := range common.Args {
			if a == arg {
				if i >= len(callee.Params) {
					return true
				}
				if c.valueWritesField(callee.Params[i], field, make(map[ssa.Value]bool)) {
					return true
				}
			}
		}
		return !isUnescapedLocalBefore(arg, ic)
	}
	return !isUnescapedLocalBefore(arg, ic)
}

func isUnescapedLocalBefore(arg ssa.Value, ic *ssa.Call) bool {
	alloc, ok := arg.(*ssa.Alloc)
	if !ok || alloc.Parent() != ic.Parent() || alloc.Referrers() == nil {
		return false
	}
	for _, ref := range *alloc.Referrers() {
		if ref == ic {
			continue
		}
		switch r := ref.(type) {
		case *ssa.DebugRef, *ssa.BinOp:
		case *ssa.FieldAddr:
			if r.Referrers() == nil {
				continue
			}
			for _, fref := range *r.Referrers() {
				switch fr := fref.(type) {
				case *ssa.DebugRef, *ssa.BinOp:
				case *ssa.UnOp:
					if fr.Op != token.MUL && engine.MayPrecede(fr, ic, nil) {
						return false
					}
				case *ssa.Store:
					if fr.Addr != r && engine.MayPrecede(fr, ic, nil) {
						return false
					}
				default:
					if engine.MayPrecede(fref, ic, nil) {
						return false
					}
				}
			}
		case *ssa.UnOp:
			if r.Op != token.MUL && engine.MayPrecede(r, ic, nil) {
				return false
			}
		default:
			if engine.MayPrecede(ref, ic, nil) {
				return false
			}
		}
	}
	return true
}

// bindStructCallbacks propagates callbacks stored in stable fields of arg
// into dst for parameter p.
func (c *checker) bindStructCallbacks(p *ssa.Parameter, arg ssa.Value, ctx, dst context) {
	ptr, ok := p.Type().Underlying().(*types.Pointer)
	if !ok {
		return
	}
	st, ok := ptr.Elem().Underlying().(*types.Struct)
	if !ok {
		return
	}
	base := arg
	for range engine.MaxSteps {
		switch x := base.(type) {
		case *ssa.Parameter:
			for k, cb := range ctx {
				if k.param == x && k.field != "" {
					dst[ctxKey{param: p, field: k.field}] = cb
				}
			}
			return
		case *ssa.Alloc:
			for i := range st.NumFields() {
				f := st.Field(i)
				if _, isSig := f.Type().Underlying().(*types.Signature); !isSig {
					continue
				}
				if fa, val, ok := engine.SoleFieldStoreValue(x, f.Name()); ok && c.stable(fa) {
					if cb, ok := c.resolve(val, ctx); ok {
						dst[ctxKey{param: p, field: f.Name()}] = cb
					}
				}
			}
			return
		case *ssa.ChangeType:
			base = x.X
		case *ssa.UnOp:
			if isLoad(x) {
				if val, ok := engine.SoleValue(x.X); ok {
					base = val
					continue
				}
			}
			return
		default:
			return
		}
	}
}
