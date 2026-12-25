package races

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/lockset"
)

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
