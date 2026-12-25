package races

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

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
		info := c.infos[fn]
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
				// Passing nil to PrivateAt checks only Once/runsInInit/beforeGoroutines without loosening
				// fresh.Private + isPrivateInitStructWrite below.
				if len(matched) == 0 || fresh.Private(addr, instr) || (info != nil && info.PrivateAt(nil, instr)) || c.hasPrecedingSignal(fn, instr) {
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
