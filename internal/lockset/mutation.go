package lockset

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

func isMutatingBuiltin(call *ssa.CallCommon) bool {
	b, ok := call.Value.(*ssa.Builtin)
	if !ok {
		return false
	}
	switch b.Name() {
	case "delete", "clear", "copy":
		return true
	}
	return false
}

// mutatingStdlibArg returns the argument (receiver, map, or slice) that a
// known standard library function certainly mutates in place. A write to spare
// elements does not count: slices.Insert, for example, can make a new slice.
// A write to a delegate does not count either: it can have its own lock.
func mutatingStdlibArg(call *ssa.CallCommon) (ssa.Value, bool) {
	for use := range engine.StdlibUses(call) {
		if use.Write && use.Memory != engine.SpareElements && use.Memory != engine.Delegate {
			return use.Value, true
		}
	}
	return nil, false
}

// canMutateRecv reports whether fn is a method whose receiver can carry
// mutable state visible to the caller (pointer, map, slice, or struct with
// reference fields).
func canMutateRecv(fn *ssa.Function) bool {
	if fn == nil || fn.Parent() != nil || fn.Signature.Recv() == nil || len(fn.Params) == 0 {
		return false
	}
	switch fn.Params[0].Type().Underlying().(type) {
	case *types.Pointer, *types.Map, *types.Slice, *types.Struct:
		return true
	}
	return false
}

// fnUsesChanSync reports whether fn contains any channel send, receive, or
// select in reachable blocks. Methods that synchronize via channels (such as
// capacity-1 semaphores) are conservatively excluded from MutatesRecv.
func fnUsesChanSync(fn *ssa.Function) bool {
	if fn == nil || len(fn.Blocks) == 0 {
		return false
	}
	blocks := fn.Blocks
	var reachBuf [32]bool
	var reachable []bool
	if len(blocks) <= len(reachBuf) {
		reachable = reachBuf[:len(blocks)]
	} else {
		reachable = make([]bool, len(blocks))
	}
	markReachable(blocks, reachable)
	for _, b := range blocks {
		if !reachable[b.Index] {
			continue
		}
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Send, *ssa.Select:
				return true
			case *ssa.UnOp:
				if x.Op == token.ARROW {
					return true
				}
			}
		}
	}
	return false
}

// detectMutatesRecv scans reachable blocks of a lock-free function to
// determine whether it mutates state reachable from its receiver.
func (fa *funcAnalysis) detectMutatesRecv() bool {
	if !canMutateRecv(fa.fn) || len(fa.fn.Blocks) == 0 || fnUsesChanSync(fa.fn) {
		return false
	}
	blocks := fa.fn.Blocks
	var reachBuf [32]bool
	var reachable []bool
	if len(blocks) <= len(reachBuf) {
		reachable = reachBuf[:len(blocks)]
	} else {
		reachable = make([]bool, len(blocks))
	}
	markReachable(blocks, reachable)
	hasRunDefers := hasReachableRunDefers(blocks, reachable)
	for _, b := range blocks {
		if !reachable[b.Index] {
			continue
		}
		for _, instr := range b.Instrs {
			d, isDefer := instr.(*ssa.Defer)
			if fa.instrMutatesRecv(instr) || hasRunDefers && isDefer && fa.callMutatesRecv(&d.Call) {
				fa.noteMutation(instr)
			}
			if !fa.seeksMutation() {
				return true
			}
		}
	}
	return fa.mutatesRecv
}

// seeksMutation reports whether another write to the state of the receiver can change
// the summary.
func (fa *funcAnalysis) seeksMutation() bool {
	return canMutateRecv(fa.fn) && (!fa.mutatesRecv || fa.mutatesIf != 0)
}

// noteMutation records that instr writes to the state of the receiver.
func (fa *funcAnalysis) noteMutation(instr ssa.Instruction) {
	needs := fa.trueParams(instr)
	if fa.mutatesRecv {
		needs &= fa.mutatesIf
	}
	fa.mutatesRecv, fa.mutatesIf = true, needs
}

// trueParams returns the boolean parameters of fa.fn that are true if instr writes, as
// the bits of LockSummary.MutatesIf.
func (fa *funcAnalysis) trueParams(instr ssa.Instruction) uint64 {
	var params uint64
	add := func(v ssa.Value) {
		if i := slices.IndexFunc(fa.fn.Params, func(p *ssa.Parameter) bool { return p == v }); i >= 0 && i < 64 {
			params |= 1 << i
		}
	}
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		if holds {
			add(branch.Cond)
		}
	})
	if call, ok := instr.(ssa.CallInstruction); ok {
		if callee := call.Common().StaticCallee(); callee != nil {
			if sum := fa.pkg.summary(callee); sum != nil {
				for i, arg := range call.Common().Args {
					if i < 64 && sum.MutatesIf&(1<<i) != 0 {
						add(arg)
					}
				}
			}
		}
	}
	return params
}

// passesFalse reports whether a call gives the constant false for one of the parameters
// that a write of the callee needs, as in names.encode(name, false).
func passesFalse(call *ssa.CallCommon, needs uint64) bool {
	for i, arg := range call.Args {
		if c, ok := arg.(*ssa.Const); ok && i < 64 && needs&(1<<i) != 0 && c.Value != nil && !constant.BoolVal(c.Value) {
			return true
		}
	}
	return false
}

// detectMutatesChanOrWhole reports whether fa.fn is a method that overwrites
// the entire receiver (*r = ...) or stores to a channel-typed field reachable
// from its receiver.
func (fa *funcAnalysis) detectMutatesChanOrWhole() bool {
	if !canMutateRecv(fa.fn) || len(fa.fn.Blocks) == 0 {
		return false
	}
	recv := fa.fn.Params[0]
	blocks := fa.fn.Blocks
	var reachBuf [32]bool
	var reachable []bool
	if len(blocks) <= len(reachBuf) {
		reachable = reachBuf[:len(blocks)]
	} else {
		reachable = make([]bool, len(blocks))
	}
	markReachable(blocks, reachable)
	hasRunDefers := hasReachableRunDefers(blocks, reachable)
	for _, b := range blocks {
		if !reachable[b.Index] {
			continue
		}
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				if storeMutatesChanOrWhole(x, recv) {
					return true
				}
			case *ssa.Call:
				if fa.callMutatesChanOrWhole(&x.Call, recv) {
					return true
				}
			case *ssa.Defer:
				if hasRunDefers && fa.callMutatesChanOrWhole(&x.Call, recv) {
					return true
				}
			}
		}
	}
	return false
}

func storeMutatesChanOrWhole(st *ssa.Store, target ssa.Value) bool {
	if st.Addr == target {
		return true
	}
	if unop, ok := st.Addr.(*ssa.UnOp); ok && unop.Op == token.MUL && unop.X == target {
		return true
	}
	if fa, ok := st.Addr.(*ssa.FieldAddr); ok && rootsAtValue(fa.X, target, 0, false) {
		if ptr, ok := fa.X.Type().Underlying().(*types.Pointer); ok {
			if stType, ok := ptr.Elem().Underlying().(*types.Struct); ok && fa.Field >= 0 && fa.Field < stType.NumFields() {
				if _, isChan := stType.Field(fa.Field).Type().Underlying().(*types.Chan); isChan {
					return true
				}
			}
		}
	}
	return false
}

func (fa *funcAnalysis) callMutatesChanOrWhole(call *ssa.CallCommon, target ssa.Value) bool {
	if call.IsInvoke() {
		return false
	}
	if mc, ok := call.Value.(*ssa.MakeClosure); ok {
		closureFn, ok := mc.Fn.(*ssa.Function)
		if !ok || closureFn == nil || len(closureFn.Blocks) == 0 || len(mc.Bindings) != len(closureFn.FreeVars) {
			return false
		}
		var recvVars []ssa.Value
		for i, b := range mc.Bindings {
			if rootsAtValue(b, target, 0, true) {
				recvVars = append(recvVars, closureFn.FreeVars[i])
			}
		}
		if len(recvVars) == 0 {
			return false
		}
		return engine.AnyInstr(closureFn, func(instr ssa.Instruction) bool {
			st, ok := instr.(*ssa.Store)
			return ok && slices.ContainsFunc(recvVars, func(fv ssa.Value) bool {
				return storeMutatesChanOrWhole(st, fv)
			})
		})
	}
	callee := call.StaticCallee()
	if callee == nil || callee == fa.fn || callee.Signature.Recv() == nil || len(call.Args) == 0 {
		return false
	}
	if !rootsAtValue(call.Args[0], target, 0, true) {
		return false
	}
	callee = engine.Declared(callee)
	if sum := fa.pkg.summary(callee); sum != nil && (sum.Opaque || sum.MutatesChanOrWhole) {
		return true
	}
	return false
}

// instrMutatesRecv reports whether instr performs an immediate non-atomic
// write to memory reachable from the receiver of fa.fn. Deferred calls are
// evaluated at RunDefers (or when RunDefers is reachable in lock-free code)
// so they observe execution-time rather than registration-time lock state.
func (fa *funcAnalysis) instrMutatesRecv(instr ssa.Instruction) bool {
	recv := fa.fn.Params[0]
	switch x := instr.(type) {
	case *ssa.Store:
		return rootsAtValue(x.Addr, recv, 0, false)
	case *ssa.MapUpdate:
		return rootsAtValue(x.Map, recv, 0, true)
	case *ssa.Call:
		return fa.callMutatesRecv(&x.Call)
	}
	return false
}

// callMutatesRecv reports whether call performs a non-atomic write to memory
// reachable from the receiver of fa.fn.
func (fa *funcAnalysis) callMutatesRecv(call *ssa.CallCommon) bool {
	return fa.callMutatesTarget(call, fa.fn.Params[0])
}

func (fa *funcAnalysis) callMutatesTarget(call *ssa.CallCommon, target ssa.Value) bool {
	if _, isLockOp := classifyLockOp(call); isLockOp {
		return false
	}
	if callee := call.StaticCallee(); callee != nil {
		if obj := callee.Object(); obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "sync/atomic" {
			return false
		}
	}
	if isMutatingBuiltin(call) && len(call.Args) > 0 && rootsAtValue(call.Args[0], target, 0, true) {
		return true
	}
	if mutArg, ok := fa.mutatingCallArg(call); ok && rootsAtValue(mutArg, target, 0, true) &&
		!(isLocalCopy(mutArg) && fa.changesOwnFieldsOnly(call.StaticCallee(), 0)) {
		return true
	}
	if mc, ok := call.Value.(*ssa.MakeClosure); ok {
		if closureFn, ok := mc.Fn.(*ssa.Function); ok {
			return fa.closureMutatesTarget(closureFn, mc.Bindings, target)
		}
	}
	return false
}

// isLocalCopy reports whether addr is the address of a local variable that holds
// a struct or an array, or of a part of one.
func isLocalCopy(addr ssa.Value) bool {
	_, ok := objectOf(addr).(*ssa.Alloc)
	return ok
}

// objectOf goes from the address of a field or of an array element to the address
// of the object that contains it. It does not go through a pointer.
func objectOf(addr ssa.Value) ssa.Value {
	for {
		switch x := addr.(type) {
		case *ssa.FieldAddr:
			addr = x.X
		case *ssa.IndexAddr:
			if _, isSlice := x.X.Type().Underlying().(*types.Slice); isSlice {
				return addr
			}
			addr = x.X
		default:
			return addr
		}
	}
}

// changesOwnFieldsOnly reports whether all that the method fn changes is in the
// fields of its receiver, and not in memory that a field refers to. Such a method
// changes only the copy if its receiver is a copy:
//
//	func (s *Style) unset()     { s.width = 0 }
//	func (s Style) Unset() Style { s.unset(); return s }
func (fa *funcAnalysis) changesOwnFieldsOnly(fn *ssa.Function, depth int) bool {
	if fn == nil || len(fn.Blocks) == 0 || len(fn.Params) == 0 || len(fn.AnonFuncs) > 0 || depth > 3 {
		return false
	}
	recv := fn.Params[0]
	if _, ok := recv.Type().Underlying().(*types.Pointer); !ok {
		return false
	}
	own := func(addr ssa.Value) bool { return objectOf(addr) == recv }
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				if !own(x.Addr) && !isLocalCopy(x.Addr) {
					return false
				}
			case *ssa.MapUpdate:
				return false
			case ssa.CallInstruction:
				call := x.Common()
				if b, ok := call.Value.(*ssa.Builtin); ok {
					if isMutatingBuiltin(call) || b.Name() == "append" {
						return false
					}
					continue
				}
				if call.StaticCallee() == nil {
					return false
				}
				if arg, ok := fa.mutatingCallArg(call); ok && rootsAtValue(arg, recv, 0, true) &&
					!(own(arg) && fa.changesOwnFieldsOnly(call.StaticCallee(), depth+1)) {
					return false
				}
			}
		}
	}
	return true
}

// closureMutatesTarget reports whether a directly-invoked or deferred closure
// mutates state reachable from target via a captured binding, without
// performing its own lock or channel synchronization.
func (fa *funcAnalysis) closureMutatesTarget(closureFn *ssa.Function, bindings []ssa.Value, target ssa.Value) bool {
	if closureFn == nil || len(closureFn.Blocks) == 0 || len(bindings) != len(closureFn.FreeVars) {
		return false
	}
	var recvVars []ssa.Value
	for i, b := range bindings {
		if rootsAtValue(b, target, 0, true) {
			recvVars = append(recvVars, closureFn.FreeVars[i])
		}
	}
	if len(recvVars) == 0 || fnUsesChanSync(closureFn) {
		return false
	}
	blocks := closureFn.Blocks
	var reachBuf [32]bool
	var reachable []bool
	if len(blocks) <= len(reachBuf) {
		reachable = reachBuf[:len(blocks)]
	} else {
		reachable = make([]bool, len(blocks))
	}
	markReachable(blocks, reachable)
	// Skip closures that perform lock operations internally; their writes may
	// be protected by those locks.
	for _, b := range blocks {
		if !reachable[b.Index] {
			continue
		}
		for _, instr := range b.Instrs {
			if ci, ok := instr.(ssa.CallInstruction); ok {
				if _, isLockOp := classifyLockOp(ci.Common()); isLockOp {
					return false
				}
			}
		}
	}
	for _, b := range blocks {
		if !reachable[b.Index] {
			continue
		}
		for _, instr := range b.Instrs {
			for _, fv := range recvVars {
				switch x := instr.(type) {
				case *ssa.Store:
					if rootsAtValue(x.Addr, fv, 0, false) {
						return true
					}
				case *ssa.MapUpdate:
					if rootsAtValue(x.Map, fv, 0, true) {
						return true
					}
				case *ssa.Call:
					if fa.callMutatesTarget(&x.Call, fv) {
						return true
					}
				}
			}
		}
	}
	return false
}

// rootsAtValue reports whether v is a memory address or container value
// derived from target through field selections, indexing, slicing, and loads.
// deref is true once an indirection (pointer load, slice/map container op)
// has been crossed, allowing sole-store local copies of target to be unwrapped
// without misclassifying stores into a local copy itself as receiver writes.
func rootsAtValue(v, target ssa.Value, depth int, deref bool) bool {
	if depth > 8 || v == nil {
		return false
	}
	if v == target {
		return true
	}
	switch x := v.(type) {
	case *ssa.FieldAddr:
		return rootsAtValue(x.X, target, depth+1, deref)
	case *ssa.Field:
		return rootsAtValue(x.X, target, depth+1, deref)
	case *ssa.IndexAddr:
		_, isSlice := x.X.Type().Underlying().(*types.Slice)
		return rootsAtValue(x.X, target, depth+1, deref || isSlice)
	case *ssa.Slice:
		return rootsAtValue(x.X, target, depth+1, true)
	case *ssa.ChangeType:
		return rootsAtValue(x.X, target, depth+1, deref)
	case *ssa.UnOp:
		if x.Op == token.MUL {
			return rootsAtValue(x.X, target, depth+1, true)
		}
	case *ssa.Alloc:
		if deref {
			if sv, ok := soleAllocInit(x); ok {
				return rootsAtValue(sv, target, depth+1, true)
			}
		}
	}
	return false
}

// soleAllocInit returns the sole value stored directly into alloc a when no
// other store writes to a or any of its fields. Unlike engine.SoleValue, this
// permits read-only FieldAddr referrers such as &t0.m on a spilled struct
// value receiver.
func soleAllocInit(a *ssa.Alloc) (ssa.Value, bool) {
	refs := a.Referrers()
	if refs == nil {
		return nil, false
	}
	var val ssa.Value
	for _, ref := range *refs {
		switch r := ref.(type) {
		case *ssa.Store:
			if r.Addr == a {
				if val != nil {
					return nil, false
				}
				val = r.Val
			}
		case *ssa.FieldAddr:
			if faRefs := r.Referrers(); faRefs != nil {
				for _, fr := range *faRefs {
					if st, ok := fr.(*ssa.Store); ok && st.Addr == r {
						return nil, false
					}
				}
			}
		}
	}
	return val, val != nil
}

// mutatingCallArg returns the argument that call mutates in place, checking
// both known stdlib mutators and summarized methods with MutatesRecv.
func (fa *funcAnalysis) mutatingCallArg(call *ssa.CallCommon) (ssa.Value, bool) {
	if arg, ok := mutatingStdlibArg(call); ok {
		return arg, true
	}
	if call.IsInvoke() || len(call.Args) == 0 {
		return nil, false
	}
	callee := call.StaticCallee()
	if callee == nil || callee == fa.fn || strings.HasPrefix(callee.Synthetic, "bound method") {
		return nil, false
	}
	if obj, ok := callee.Object().(*types.Func); ok && obj.Pkg() != nil && obj.Pkg().Path() == "container/heap" {
		var methods []string
		switch obj.Name() {
		case "Init", "Fix":
			methods = []string{"Swap"}
		case "Push":
			methods = []string{"Push", "Swap"}
		case "Pop", "Remove":
			methods = []string{"Pop", "Swap"}
		}
		if len(methods) > 0 {
			if mi, ok := call.Args[0].(*ssa.MakeInterface); ok && fa.heapInterfaceMutates(mi.X.Type(), methods) {
				return mi.X, true
			}
		}
		return nil, false
	}
	if callee.Signature.Recv() == nil {
		return nil, false
	}
	if target := engine.UnwrapMethodWrapper(callee); target != nil {
		callee = target
	}
	callee = engine.Declared(callee)
	if obj, ok := callee.Object().(*types.Func); ok && obj.Pkg() != nil && obj.Pkg() != fa.pkg.pass.Pkg && isStdlibPkg(obj.Pkg().Path()) {
		return nil, false
	}
	if sum := fa.pkg.summary(callee); sum != nil && !sum.Opaque && sum.MutatesRecv && !passesFalse(call, sum.MutatesIf) && !ReadsConnection(callee, fa.pkg.pass.Pkg) {
		return call.Args[0], true
	}
	return nil, false
}

// ReadsConnection reports whether fn is a method of a package other than pkg that reads
// from a connection, such as (*websocket.Conn).NextReader. One goroutine can read
// from a connection while another one writes to it, so a lock for the writes does
// not guard the reads. That two goroutines do not read at the same time is an
// assumption: their lock, if they need one, is another one.
func ReadsConnection(fn *ssa.Function, pkg *types.Package) bool {
	obj := fn.Object()
	if obj == nil || obj.Pkg() == nil || obj.Pkg() == pkg || fn.Signature.Recv() == nil {
		return false
	}
	if name := obj.Name(); !strings.HasPrefix(name, "Read") && !strings.HasPrefix(name, "NextReader") && !strings.HasPrefix(name, "SetRead") {
		return false
	}
	recv := fn.Signature.Recv().Type()
	for _, name := range []string{"SetReadDeadline", "SetWriteDeadline"} {
		if m, _, _ := types.LookupFieldOrMethod(recv, true, obj.Pkg(), name); m == nil {
			return false
		}
	}
	return true
}

// isStdlibPkg reports whether pkgPath is a Go standard library package.
func isStdlibPkg(pkgPath string) bool {
	if pkgPath == "" {
		return false
	}
	first := pkgPath
	if i := strings.IndexByte(first, '/'); i >= 0 {
		first = first[:i]
	}
	switch first {
	case "archive", "bufio", "bytes", "cmp", "compress", "container",
		"context", "crypto", "database", "debug", "embed", "encoding",
		"errors", "expvar", "flag", "fmt", "go", "hash", "html", "image",
		"index", "internal", "io", "iter", "log", "maps", "math", "mime",
		"net", "os", "path", "plugin", "reflect", "regexp", "runtime",
		"slices", "sort", "strconv", "strings", "structs", "sync",
		"syscall", "testing", "text", "time", "unicode", "unique",
		"unsafe", "weak":
		return true
	}
	return false
}

// heapInterfaceMutates reports whether concrete type t implements
// container/heap.Interface with any mutating method among methods.
func (fa *funcAnalysis) heapInterfaceMutates(t types.Type, methods []string) bool {
	ms := types.NewMethodSet(t)
	for _, name := range methods {
		sel := ms.Lookup(nil, name)
		if sel == nil {
			continue
		}
		obj, ok := sel.Obj().(*types.Func)
		if !ok {
			continue
		}
		var sum *facts.LockSummary
		if obj.Pkg() == fa.pkg.pass.Pkg {
			if mFn := fa.pkg.prog.SSA.Pkg.Prog.FuncValue(obj.Origin()); mFn != nil && mFn != fa.fn {
				sum = fa.pkg.summary(mFn)
			}
		} else {
			sum = fa.pkg.foreignLockSummary(obj)
		}
		if sum != nil && !sum.Opaque && sum.MutatesRecv {
			return true
		}
	}
	return false
}
