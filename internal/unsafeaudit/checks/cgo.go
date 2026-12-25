package checks

import (
	"fmt"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/unsafeaudit/provenance"
)

// checkCgo implements cgo-nested-ptr, the two cgo pointer rules that a
// static check can see:
//
//   - Go memory that is passed to C must not contain Go pointers.
//   - A Go pointer must not be stored in C memory.
//
// Both rules have one exception: a pointer that runtime.Pinner pins.
// The check does not follow which pointer is pinned; see pinned.
func (c *checker) checkCgo(fn *ssa.Function, instr ssa.Instruction) {
	switch x := instr.(type) {
	case *ssa.Store:
		if c.prov.Of(x.Addr).Kind == provenance.ProvForeign && c.isGoPointer(x.Val) && !pinned(fn, instr) {
			c.emit(fn, report.RuleCgoNestedPtr, x.Pos(),
				"Go pointer is stored in memory that Go does not manage; the garbage collector does not see it there")
		}
	case ssa.CallInstruction:
		callee := x.Common().StaticCallee()
		if callee == nil {
			return
		}
		name, ok := provenance.CFuncName(callee)
		if !ok {
			return
		}
		for _, arg := range x.Common().Args {
			c.checkCArg(fn, instr, name, arg)
		}
	}
}

// isGoPointer reports whether v is known to refer to Go memory. A
// pointer of unknown origin, such as a parameter, can refer to C
// memory and does not count.
func (c *checker) isGoPointer(v ssa.Value) bool {
	switch c.prov.Of(v).Kind {
	case provenance.ProvGoPtr, provenance.ProvUnsafePtr:
	default:
		return false
	}
	switch u := v.Type().Underlying().(type) {
	case *types.Pointer, *types.Slice, *types.Map, *types.Chan, *types.Signature:
		return true
	case *types.Basic:
		return u.Kind() == types.UnsafePointer
	}
	return false
}

// checkCArg checks one argument of a call to the C function name.
func (c *checker) checkCArg(fn *ssa.Function, call ssa.Instruction, name string, arg ssa.Value) {
	prov := c.prov.Of(arg)
	if prov.Kind == provenance.ProvForeign {
		return // C memory can hold any C pointer
	}
	// elem is the type of the Go memory that C receives.
	var elem types.Type
	switch t := arg.Type().Underlying().(type) {
	case *types.Pointer:
		elem = t.Elem()
	case *types.Slice:
		elem = t.Elem()
	}
	// A cast hides the type of the object, as in unsafe.Pointer(&x) or
	// (*C.req)(unsafe.Pointer(r)). The provenance knows the type.
	if (elem == nil || isCType(elem)) && prov.OriginType != nil &&
		(prov.Kind == provenance.ProvGoPtr || prov.Kind == provenance.ProvUnsafePtr) {
		elem = prov.OriginType
	}
	if elem == nil || isCType(elem) {
		return
	}
	path, kind, found := goPointer(elem)
	if !found || pinned(fn, call) || c.holdsNoGoPointer(arg, call) {
		return
	}
	what := types.TypeString(elem, types.RelativeTo(c.pass.Pkg))
	if path != "" {
		what = join(what, path)
	}
	c.emit(fn, report.RuleCgoNestedPtr, call.Pos(), fmt.Sprintf(
		"Go memory passed to C.%s contains a Go pointer: %s (%s)", name, what, kind))
}

// holdsNoGoPointer reports whether arg points to a variable of the code at
// hand that gets no Go pointer before site. The type of such a variable
// shows room for a Go pointer, but the memory holds none: it is an output
// parameter of the C function, or it holds only nil and string constants,
// which are not in the Go heap.
func (c *checker) holdsNoGoPointer(arg ssa.Value, site ssa.Instruction) bool {
	for {
		switch x := arg.(type) {
		case *ssa.Convert:
			arg = x.X
		case *ssa.ChangeType:
			arg = x.X
		case *ssa.FieldAddr:
			arg = x.X
		case *ssa.IndexAddr:
			arg = x.X
		case *ssa.Slice:
			arg = x.X
		case *ssa.FreeVar:
			// Check writes inside the closure before site as well as in
			// the enclosing function before the closure is created.
			if c.getsGoPointer(nil, x, site, nil) {
				return false
			}
			// cgo puts the call into a function literal.
			closure := closureOf(x.Parent())
			if closure == nil {
				return false
			}
			arg, site = closure.Bindings[slices.Index(x.Parent().FreeVars, x)], closure
		case *ssa.Alloc:
			return !c.getsGoPointer(x, x, site, nil)
		default:
			return false
		}
	}
}

// getsGoPointer reports whether the code can store a Go pointer in the
// memory at addr, which is a part of the variable v, before site.
// If site is nil, any store or escaping use in addr's function counts.
func (c *checker) getsGoPointer(v *ssa.Alloc, addr ssa.Value, site ssa.Instruction, seen map[ssa.Value]bool) bool {
	if seen[addr] {
		return false
	}
	refs := addr.Referrers()
	if refs == nil {
		return false
	}
	if seen == nil {
		seen = make(map[ssa.Value]bool)
	}
	seen[addr] = true
	mayPrecede := func(instr ssa.Instruction) bool {
		return site == nil || engine.MayPrecede(instr, site, v)
	}
	for _, ref := range *refs {
		switch x := ref.(type) {
		case *ssa.Store:
			if !mayPrecede(x) {
				continue
			}
			if x.Addr != addr {
				// The address itself is stored into memory before site, so
				// a Go pointer can be written through the stored alias.
				return true
			}
			if _, isConst := x.Val.(*ssa.Const); isConst || c.prov.Of(x.Val).Kind == provenance.ProvForeign {
				continue
			}
			if _, _, found := goPointer(x.Val.Type()); found || c.isGoPointer(x.Val) {
				return true
			}
		case *ssa.UnOp, *ssa.BinOp, *ssa.DebugRef:
			// Loads, pointer comparisons, and debug metadata do not write to addr.
		case *ssa.FieldAddr, *ssa.IndexAddr, *ssa.Slice, *ssa.Convert, *ssa.ChangeType,
			*ssa.Phi, *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.TypeAssert, *ssa.Extract:
			if c.getsGoPointer(v, x.(ssa.Value), site, seen) {
				return true
			}
		case *ssa.Call:
			if b, ok := x.Common().Value.(*ssa.Builtin); ok {
				switch b.Name() {
				case "len", "cap", "clear", "print", "println":
					continue
				case "Add", "Slice", "SliceData", "StringData":
					if c.getsGoPointer(v, x, site, seen) {
						return true
					}
					continue
				case "copy":
					if len(x.Common().Args) > 0 && x.Common().Args[0] == addr && mayPrecede(x) {
						return true
					}
					continue
				}
			}
			if !mayPrecede(x) {
				continue
			}
			if isNonWritingCgoCall(x.Common().StaticCallee()) {
				continue
			}
			return true
		case *ssa.Go:
			if !mayPrecede(x) {
				continue
			}
			if isNonWritingCgoCall(x.Common().StaticCallee()) {
				continue
			}
			return true
		case *ssa.Defer:
			// A deferred call executes when the function returns, not before
			// site in the same function. Inside an inspected closure (site == nil),
			// it still runs before the closure returns.
			if site == nil && !isNonWritingCgoCall(x.Common().StaticCallee()) {
				return true
			}
		case *ssa.MakeClosure:
			// Check whether a use of the closure can precede site, not its
			// creation. A deferred closure runs after site when site != nil.
			refs := x.Referrers()
			if refs == nil || !slices.ContainsFunc(*refs, func(use ssa.Instruction) bool {
				if d, ok := use.(*ssa.Defer); ok && d.Call.Value == x && site != nil {
					return false
				}
				return mayPrecede(use)
			}) {
				continue
			}
			fn, ok := x.Fn.(*ssa.Function)
			if !ok {
				return true
			}
			for i, b := range x.Bindings {
				if b == addr && i < len(fn.FreeVars) {
					if c.getsGoPointer(v, fn.FreeVars[i], nil, seen) {
						return true
					}
				}
			}
		case *ssa.Return, *ssa.Panic:
			// Control leaves the function; cannot precede site.
		default:
			if mayPrecede(ref) {
				return true
			}
		}
	}
	return false
}

// isNonWritingCgoCall reports whether fn is a C function or cgo/runtime
// helper that cannot store a Go pointer into its pointer arguments.
func isNonWritingCgoCall(fn *ssa.Function) bool {
	if fn == nil {
		return false
	}
	if _, ok := provenance.CFuncName(fn); ok {
		return true
	}
	if fn.Name() == "_cgoCheckPointer" || fn.Name() == "_cgoCheckResult" {
		return true
	}
	if obj, ok := fn.Object().(*types.Func); ok && obj.Pkg() != nil && obj.Pkg().Path() == "runtime" && obj.Name() == "KeepAlive" {
		return true
	}
	return false
}

// closureOf returns the instruction that makes the function literal fn, or
// nil if there is not exactly one.
func closureOf(fn *ssa.Function) *ssa.MakeClosure {
	var out *ssa.MakeClosure
	for _, ref := range *fn.Referrers() {
		if x, ok := ref.(*ssa.MakeClosure); ok {
			if out != nil {
				return nil
			}
			out = x
		}
	}
	return out
}

// pinned reports whether the code pins a pointer with runtime.Pinner
// before instr. The cgo rules permit a pinned Go pointer in memory that
// C sees. The check does not find out which pointer the code pins: one
// call of Pin shows that the author knows the rules, and the check
// stays silent.
//
// cgo puts each call of a C function into a function literal. A call of
// Pin in an enclosing function therefore counts too.
func pinned(fn *ssa.Function, instr ssa.Instruction) bool {
	for f := fn; f != nil; f = f.Parent() {
		for _, b := range f.Blocks {
			for _, in := range b.Instrs {
				call, ok := in.(ssa.CallInstruction)
				if !ok || !isPin(call.Common().StaticCallee()) {
					continue
				}
				if f != fn || engine.Dominates(in, instr) {
					return true
				}
			}
		}
	}
	return false
}

// isPin reports whether fn is the method Pin of runtime.Pinner.
func isPin(fn *ssa.Function) bool {
	if fn == nil {
		return false
	}
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj.Name() != "Pin" || obj.Pkg() == nil || obj.Pkg().Path() != "runtime" {
		return false
	}
	recv := obj.Signature().Recv()
	return recv != nil && strings.HasSuffix(recv.Type().String(), "runtime.Pinner")
}

// goPointer finds the first Go pointer inside a value of type t: a
// pointer, slice, map, channel, string, interface, or function, direct
// or inside a struct or an array. It returns the path of the field
// that holds it ("" if t itself is the pointer) and its kind, such as
// "string".
//
// A value does not count if its type does not show that it holds a Go
// pointer: an unsafe.Pointer is the Go type of void*, a pointer to a C
// type is a C pointer by declaration, and a type parameter can be a
// plain number.
//
// The specification names this function ContainsGoPointer and gives it
// a set of visited types. The set is not necessary: a Go type can only
// contain itself through one of the kinds at which the search stops.
func goPointer(t types.Type) (path, kind string, found bool) {
	if _, isParam := types.Unalias(t).(*types.TypeParam); isParam {
		return "", "", false
	}
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		// Look through all pointer levels: **C.char is a C pointer.
		base := u.Elem()
		for range engine.MaxSteps {
			inner := pointee(base)
			if inner == nil {
				break
			}
			base = inner
		}
		// cgo gives a pointer to an incomplete C type or to a C
		// function the type *[0]byte.
		if arr, isArray := base.Underlying().(*types.Array); isCType(base) || isUnsafePointer(base) || (isArray && arr.Len() == 0) {
			return "", "", false
		}
		return "", "pointer", true
	case *types.Slice:
		return "", "slice", true
	case *types.Map:
		return "", "map", true
	case *types.Chan:
		return "", "channel", true
	case *types.Interface:
		return "", "interface", true
	case *types.Signature:
		return "", "function", true
	case *types.Basic:
		if u.Info()&types.IsString != 0 {
			return "", "string", true
		}
	case *types.Array:
		if u.Len() == 0 {
			return "", "", false // holds nothing
		}
		if path, kind, found := goPointer(u.Elem()); found {
			return join("[i]", path), kind, true
		}
	case *types.Struct:
		for i := range u.NumFields() {
			f := u.Field(i)
			if path, kind, found := goPointer(f.Type()); found {
				return join(f.Name(), path), kind, true
			}
		}
	}
	return "", "", false
}

// join appends a field path to a name: "a" and "b" give "a.b", "a" and
// "[i].b" give "a[i].b".
func join(head, rest string) string {
	if rest == "" || strings.HasPrefix(rest, "[") {
		return head + rest
	}
	return head + "." + rest
}
