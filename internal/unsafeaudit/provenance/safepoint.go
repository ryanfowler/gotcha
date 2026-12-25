package provenance

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"path/filepath"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// hit is a GC safepoint that a derived uintptr crossed.
type hit struct {
	pos   token.Pos
	label string // e.g. "call to fmt.Println"
}

// source says how an address became a number.
type source uint8

const (
	// fromPointer: a conversion from unsafe.Pointer in this function.
	fromPointer source = iota
	// fromReflect: a call of reflect.Value.Pointer or UnsafeAddr.
	fromReflect
	// fromCall: the result of a function that returns a derived uintptr.
	fromCall
	// fromField and fromGlobal: a load from a struct field or a package
	// variable that holds a derived uintptr.
	fromField
	fromGlobal
)

// taint is the state of one derived uintptr at a program point.
//
// A number that reaches the function from a call, a field, or a
// variable crossed a safepoint by definition: the garbage collector was
// free to run while only the number existed. Such a taint has a hit
// from the start.
type taint struct {
	source source
	// origin is the position of the instruction that made the number,
	// or that brought it into the function.
	origin token.Pos
	// name is the function, field, or variable of the source.
	name string
	// stored is the position of a store to the field or variable.
	stored token.Pos
	// hit is the first safepoint that the number crossed. The zero hit
	// means that it crossed none.
	hit hit
}

func (t taint) crossed() bool { return t.hit.pos.IsValid() }

// worse reports whether t must replace o when two paths meet. A number
// that crossed a safepoint on one path counts as crossed. The other
// comparisons only make the result independent of the visit order.
func (t taint) worse(o taint) bool {
	switch {
	case t.crossed() != o.crossed():
		return t.crossed()
	case t.hit.pos != o.hit.pos:
		return t.hit.pos < o.hit.pos
	}
	return t.origin < o.origin
}

// state is the path-dependent state of the safepoint check: the derived
// uintptr values that exist at a program point.
//
// A key is an SSA value of an integer type, or the *ssa.Alloc of a
// local integer variable that lives in memory. A value that is not a
// key is not an address. Each SSA value has its own entry, so that two
// numbers made by one conversion at different times, as in a loop,
// stay apart.
type state map[ssa.Value]taint

// cross records that every number of the state crossed the safepoint h.
func (s state) cross(h hit) {
	for v, t := range s {
		if !t.crossed() {
			t.hit = h
			s[v] = t
		}
	}
}

// set gives v the taint of src, or removes v from the state if src is
// not an address.
func (s *state) set(v ssa.Value, t taint, ok bool) {
	if ok {
		if *s == nil {
			*s = make(state)
		}
		(*s)[v] = t
	} else if *s != nil {
		delete(*s, v)
	}
}

// joinStates merges the states of two paths.
func joinStates(a, b state) state {
	if len(b) == 0 {
		return a
	}
	if len(a) == 0 {
		return maps.Clone(b)
	}
	out := maps.Clone(a)
	for v, t := range b {
		if old, ok := out[v]; !ok || t.worse(old) {
			out[v] = t
		}
	}
	return out
}

// finding is a conversion from uintptr to unsafe.Pointer whose operand
// crossed a safepoint.
type finding struct {
	fn   *ssa.Function
	conv *ssa.Convert
	t    taint
}

// maxVisits bounds the number of times that the check visits one block.
const maxVisits = 64

// fnMayHaveDerived reports whether fn contains any instruction that could
// introduce a derived uintptr taint in the current round.
func (a *pkgAnalysis) fnMayHaveDerived(fn *ssa.Function) bool {
	hasFieldOrGlobal := len(a.fields) > 0 || len(a.globals) > 0
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Convert:
				if isInteger(x.Type()) && isUnsafePointer(x.X.Type()) {
					return true
				}
			case *ssa.Call:
				if isInteger(x.Type()) {
					if _, ok := a.callTaint(x, 0); ok {
						return true
					}
				}
			case *ssa.Extract:
				if call, isCall := x.Tuple.(*ssa.Call); isCall && isInteger(x.Type()) {
					if _, ok := a.callTaint(call, x.Index); ok {
						return true
					}
				}
			case *ssa.UnOp:
				if hasFieldOrGlobal && x.Op == token.MUL && isInteger(x.Type()) {
					return true
				}
			}
		}
	}
	return false
}

// checkSafepoints finds the conversions from uintptr to unsafe.Pointer
// in fn whose operand is a derived uintptr that crossed a GC safepoint.
// It also records the facts that other functions need: the results of
// fn that are derived uintptrs, and the fields and package variables
// into which fn stores one.
//
// The check is a forward dataflow over the control-flow graph. A
// uintptr that is passed to a system call is never converted back and
// is not reported (unsafe.Pointer rule 4). A conversion in one
// expression is not reported either; see sameExpr.
func (a *pkgAnalysis) checkSafepoints(fn *ssa.Function) []finding {
	if len(fn.Blocks) == 0 || !a.fnMayHaveDerived(fn) {
		return nil
	}
	// in[b] is the state at the start of block b (nil when empty).
	// reached[b] tracks whether any path has reached block b.
	in := make([]state, len(fn.Blocks))
	reached := make([]bool, len(fn.Blocks))
	queued := make([]bool, len(fn.Blocks))
	visits := make([]int, len(fn.Blocks))
	reached[0] = true
	queued[0] = true
	work := []*ssa.BasicBlock{fn.Blocks[0]}
	for len(work) > 0 {
		b := work[0]
		work = work[1:]
		queued[b.Index] = false
		if visits[b.Index]++; visits[b.Index] > maxVisits {
			return nil // no fixpoint: stay silent
		}
		var st state
		if len(in[b.Index]) > 0 {
			st = maps.Clone(in[b.Index])
		}
		out := a.flow(b, st, nil)
		for _, succ := range b.Succs {
			next := enter(b, succ, out)
			if reached[succ.Index] {
				joined := joinStates(in[succ.Index], next)
				if maps.Equal(joined, in[succ.Index]) {
					continue
				}
				in[succ.Index] = joined
			} else {
				reached[succ.Index] = true
				in[succ.Index] = next
			}
			if !queued[succ.Index] {
				queued[succ.Index] = true
				work = append(work, succ)
			}
		}
	}

	// The states are final. Walk each block once more to collect the
	// results.
	var found []finding
	for _, b := range fn.Blocks {
		if !reached[b.Index] {
			continue
		}
		var st state
		if len(in[b.Index]) > 0 {
			st = maps.Clone(in[b.Index])
		}
		a.flow(b, st, func(instr ssa.Instruction, st state) {
			a.observe(fn, instr, st, &found)
		})
	}
	return found
}

// enter returns the state at the start of succ for a path that comes
// from block b with the state out.
func enter(b, succ *ssa.BasicBlock, out state) state {
	if len(out) == 0 {
		return nil
	}
	next := maps.Clone(out)
	if succ.Dominates(b) {
		// A loop back-edge: the goroutine can be preempted here, and
		// the stack can move.
		next.cross(hit{pos: loopPos(succ), label: "next loop iteration"})
	}
	// The phi nodes of succ take the values of this edge. They are
	// parallel assignments: read all of them before writing.
	idx := slices.Index(succ.Preds, b)
	type assign struct {
		phi *ssa.Phi
		t   taint
		ok  bool
	}
	var assigns []assign
	for _, instr := range succ.Instrs {
		phi, isPhi := instr.(*ssa.Phi)
		if !isPhi {
			break
		}
		t, ok := next[phi.Edges[idx]]
		assigns = append(assigns, assign{phi, t, ok})
	}
	for _, as := range assigns {
		next.set(as.phi, as.t, as.ok)
	}
	return next
}

// loopPos returns a position for the back-edge of the loop with the
// given header.
func loopPos(header *ssa.BasicBlock) token.Pos {
	for _, instr := range header.Instrs {
		if instr.Pos().IsValid() {
			return instr.Pos()
		}
	}
	return header.Parent().Pos()
}

// flow applies the instructions of one block to st and returns the
// state at the end of the block. If visit is not nil, it receives each
// instruction with the state after the instruction.
func (a *pkgAnalysis) flow(b *ssa.BasicBlock, st state, visit func(ssa.Instruction, state)) state {
	for _, instr := range b.Instrs {
		if len(st) > 0 {
			if label, ok := safepoint(instr); ok {
				pos := instr.Pos()
				if mc, isClosure := instr.(*ssa.MakeClosure); isClosure {
					pos = mc.Fn.Pos()
				}
				if !pos.IsValid() {
					pos = b.Parent().Pos()
				}
				st.cross(hit{pos: pos, label: label})
			}
		}
		a.step(instr, &st)
		if visit != nil {
			visit(instr, st)
		}
	}
	return st
}

// step applies one instruction to the state.
func (a *pkgAnalysis) step(instr ssa.Instruction, st *state) {
	switch x := instr.(type) {
	case *ssa.Alloc:
		if *st != nil {
			delete(*st, x) // a new variable
		}
	case *ssa.Convert:
		switch {
		case isInteger(x.Type()) && isUnsafePointer(x.X.Type()):
			// Only a pointer that is known to come from a typed Go
			// pointer makes a derived uintptr. An unsafe.Pointer of
			// unknown origin can point to memory that Go does not
			// manage. A package variable never moves.
			src := a.kind(x.X)
			ok := src.kind == ProvUnsafePtr && !src.static && a.wide(x.Type())
			st.set(x, taint{source: fromPointer, origin: x.Pos()}, ok)
		case isInteger(x.Type()) && isInteger(x.X.Type()):
			// A conversion to a narrow integer cuts the address.
			t, ok := (*st)[x.X]
			st.set(x, t, ok && a.wide(x.Type()))
		}
	case *ssa.ChangeType:
		if isInteger(x.Type()) {
			t, ok := (*st)[x.X]
			st.set(x, t, ok)
		}
	case *ssa.BinOp:
		if isInteger(x.Type()) {
			t, ok := binOp(x, *st, a.pass.TypesSizes)
			st.set(x, t, ok)
		}
	case *ssa.UnOp:
		if x.Op == token.MUL && isInteger(x.Type()) {
			t, ok := a.loadTaint(x, *st)
			st.set(x, t, ok)
		}
	case *ssa.Store:
		a.storeTaint(x, st)
	case *ssa.Call:
		if isInteger(x.Type()) {
			t, ok := a.callTaint(x, 0)
			st.set(x, t, ok)
		}
	case *ssa.Extract:
		if call, isCall := x.Tuple.(*ssa.Call); isCall && isInteger(x.Type()) {
			t, ok := a.callTaint(call, x.Index)
			st.set(x, t, ok)
		}
	}
}

// wide reports whether an integer type can hold an address.
func (a *pkgAnalysis) wide(t types.Type) bool {
	sizes := a.pass.TypesSizes
	return sizes.Sizeof(t.Underlying()) >= sizes.Sizeof(types.Typ[types.Uintptr])
}

// binOp returns the taint of the result of integer arithmetic.
//
// The result is an address only for the operations that programs use to
// move or align a pointer:
//
//	addr + n      addr - offset      addr &^ mask      addr & alignMask
//
// The difference of two addresses is an offset, and addr & 7 is the
// low bits of an address: neither is an address. The rules look only at
// the form of the operands, never at other analysis results. See
// maxRounds for the reason.
func binOp(b *ssa.BinOp, st state, sizes types.Sizes) (taint, bool) {
	left, leftOK := st[b.X]
	right, rightOK := st[b.Y]
	switch b.Op {
	case token.ADD:
		switch {
		case leftOK && rightOK:
			if right.worse(left) {
				return right, true
			}
			return left, true
		case leftOK:
			return left, true
		case rightOK:
			return right, true
		}
	case token.SUB:
		return left, leftOK && !rightOK && isOffset(b.Y, 0)
	case token.AND_NOT:
		return left, leftOK
	case token.AND:
		switch {
		case leftOK && isAlignMask(b.Y, sizes):
			return left, true
		case rightOK && isAlignMask(b.X, sizes):
			return right, true
		}
	}
	return taint{}, false
}

// isOffset reports whether v has the form of a size or an offset: a
// constant, a length, a number converted from another integer type, or
// arithmetic of those.
func isOffset(v ssa.Value, depth int) bool {
	if depth > 4 {
		return false
	}
	switch x := v.(type) {
	case *ssa.Const:
		return true
	case *ssa.Call:
		b, ok := x.Common().Value.(*ssa.Builtin)
		return ok && (b.Name() == "len" || b.Name() == "cap")
	case *ssa.Convert:
		return isInteger(x.X.Type()) && !isUintptr(x.X.Type())
	case *ssa.BinOp:
		switch x.Op {
		case token.ADD, token.SUB, token.MUL, token.SHL, token.SHR, token.QUO, token.REM:
			return isOffset(x.X, depth+1) && isOffset(x.Y, depth+1)
		}
	}
	return false
}

// isAlignMask reports whether v has the form of a mask that clears the
// low bits of an address: a constant with the top bit set, ^x, or -x.
func isAlignMask(v ssa.Value, sizes types.Sizes) bool {
	switch x := v.(type) {
	case *ssa.Const:
		if x.Value == nil || x.Value.Kind() != constant.Int {
			return false
		}
		if n, ok := constant.Int64Val(x.Value); ok && n < 0 {
			return true // e.g. -8 for a signed type
		}
		n, ok := constant.Uint64Val(x.Value)
		if !ok {
			return false
		}
		bits := uint(64)
		if sizes != nil {
			size := sizes.Sizeof(x.Type().Underlying())
			if size <= 0 || size > 8 {
				return false
			}
			bits = uint(size) * 8
		}
		return n>>(bits-1) == 1 // e.g. ^uintptr(7)
	case *ssa.UnOp:
		return x.Op == token.XOR || x.Op == token.SUB
	}
	return false
}

// loadTaint returns the taint of a number that is loaded from memory.
func (a *pkgAnalysis) loadTaint(load *ssa.UnOp, st state) (taint, bool) {
	switch addr := load.X.(type) {
	case *ssa.Alloc:
		t, ok := st[addr]
		return t, ok
	case *ssa.FieldAddr:
		key, ok := engine.ResolveFieldKey(addr)
		if !ok {
			break
		}
		if stored, ok := a.fields[key]; ok {
			name := key.TypeName + "." + key.FieldName
			return taint{
				source: fromField, origin: load.Pos(), name: name, stored: stored,
				hit: hit{pos: stored, label: "stored in field " + name},
			}, true
		}
	case *ssa.Global:
		if stored, ok := a.globals[addr]; ok {
			return taint{
				source: fromGlobal, origin: load.Pos(), name: addr.Name(), stored: stored,
				hit: hit{pos: stored, label: "stored in variable " + addr.Name()},
			}, true
		}
	}
	return taint{}, false
}

// storeTaint applies a store of a number to memory.
//
// The analysis follows stores to local variables, to fields of named
// struct types, and to package variables. It does not follow stores to
// the elements of slices, arrays, and maps, or to memory behind other
// pointers: a derived uintptr that is kept there is not reported.
func (a *pkgAnalysis) storeTaint(store *ssa.Store, st *state) {
	if !isInteger(store.Val.Type()) {
		return
	}
	t, tainted := (*st)[store.Val]
	switch addr := store.Addr.(type) {
	case *ssa.Alloc:
		// A local variable that only this function assigns. A variable
		// that a closure can change has no known value.
		_, private := cellStores(addr)
		st.set(addr, t, tainted && private)
	case *ssa.FieldAddr:
		if key, ok := engine.ResolveFieldKey(addr); ok && tainted && !a.isHeaderView(addr) {
			if _, known := a.fields[key]; !known {
				a.fields[key] = store.Pos()
				a.changed = true
			}
		}
	case *ssa.Global:
		if _, known := a.globals[addr]; tainted && !known {
			a.globals[addr] = store.Pos()
			a.changed = true
		}
	}
}

// isHeaderView reports whether the struct of the field address is a
// header: reflect.SliceHeader, reflect.StringHeader, or a struct that
// the function lays over a slice or a string with an unsafe cast. The
// data word of a header is a real pointer to the garbage collector when
// the header is a view of a real slice or string.
func (a *pkgAnalysis) isHeaderView(field *ssa.FieldAddr) bool {
	st := elemType(field.X.Type())
	if isHeader(st, "SliceHeader") || isHeader(st, "StringHeader") {
		return true
	}
	base := a.kind(field.X)
	return base.origin != nil && st != nil && !types.Identical(base.origin, st)
}

// callTaint returns the taint of result idx of a call.
func (a *pkgAnalysis) callTaint(call *ssa.Call, idx int) (taint, bool) {
	if sc := call.Common().StaticCallee(); sc != nil {
		if isReflectAddr(sc) {
			return taint{source: fromReflect, origin: call.Pos(), name: sc.Name()}, true
		}
		callee := a.prog.SoleCallee(call)
		if callee == nil || !slices.Contains(a.summary(callee).DerivedResults, idx) {
			return taint{}, false
		}
		name := calleeName(call)
		return taint{
			source: fromCall, origin: call.Pos(), name: name,
			hit: hit{pos: call.Pos(), label: "returned by " + name},
		}, true
	}
	if !a.anyDerivedResult {
		return taint{}, false
	}
	callees := a.prog.Callees(call)
	if len(callees) == 0 {
		return taint{}, false
	}
	for _, callee := range callees {
		if !slices.Contains(a.summary(callee).DerivedResults, idx) {
			return taint{}, false
		}
	}
	name := calleeName(call)
	return taint{
		source: fromCall, origin: call.Pos(), name: name,
		hit: hit{pos: call.Pos(), label: "returned by " + name},
	}, true
}

// observe collects the results of the final walk at one instruction.
func (a *pkgAnalysis) observe(fn *ssa.Function, instr ssa.Instruction, st state, found *[]finding) {
	if len(st) == 0 {
		return
	}
	// Result.Of gives the worst state that a value has at any use.
	record := func(v ssa.Value) {
		if _, isCell := v.(*ssa.Alloc); isCell {
			return
		}
		if t, ok := st[v]; ok {
			if old, seen := a.derived[v]; !seen || t.worse(old) {
				a.derived[v] = t
			}
		}
	}
	if v, ok := instr.(ssa.Value); ok {
		record(v)
	}
	for _, op := range instr.Operands(nil) {
		if *op != nil {
			record(*op)
		}
	}

	switch x := instr.(type) {
	case *ssa.Return:
		sum := a.summaries[fn]
		for i, res := range x.Results {
			if _, ok := st[res]; ok {
				a.addIndex(&sum.DerivedResults, i)
				a.anyDerivedResult = true
				sum.ReturnsDerivedUintptr = true
			}
		}
	case *ssa.Convert:
		if a.factsOnly || !isUnsafePointer(x.Type()) || !isInteger(x.X.Type()) {
			return
		}
		if t, ok := st[x.X]; ok && t.crossed() && !a.sameExpr(x, t) {
			*found = append(*found, finding{fn: fn, conv: x, t: t})
		}
	}
}

// sameExpr reports whether the address became a number inside the
// expression of the conversion back to a pointer, as in
//
//	unsafe.Pointer(uintptr(p) + offset())
//
// The gc compiler keeps the pointer alive until such an expression is
// complete, and unsafe.Pointer rule 3 permits it, even if the
// expression contains a call. This is a deviation from the letter of
// the rule "any call is a safepoint", and it removes a false positive
// that is common in package syscall.
func (a *pkgAnalysis) sameExpr(back *ssa.Convert, t taint) bool {
	if t.source != fromPointer && t.source != fromReflect {
		return false
	}
	expr, ok := a.exprs[back.Pos()]
	return ok && expr.contains(t.origin)
}

// safepoint reports whether the garbage collector can run, or the stack
// can move, when instr executes. It returns a description of the
// instruction for the diagnostic.
//
// Safepoints are calls, go and defer statements, heap allocations,
// channel operations, and loop back-edges (see enter). Calls of pure
// builtins and of compiler intrinsics are not safepoints. A store is
// not a safepoint: a write barrier does not preempt the goroutine.
func safepoint(instr ssa.Instruction) (label string, ok bool) {
	switch x := instr.(type) {
	case *ssa.Call:
		common := x.Common()
		if b, isBuiltin := common.Value.(*ssa.Builtin); isBuiltin {
			if pureBuiltins[b.Name()] {
				return "", false
			}
			return "call to " + b.Name(), true
		}
		if callee := common.StaticCallee(); callee != nil && isIntrinsic(callee) {
			return "", false
		}
		return "call to " + calleeName(x), true
	case *ssa.Go:
		return "go statement", true
	case *ssa.Defer:
		return "defer statement", true
	case *ssa.RunDefers:
		return "deferred calls", true
	case *ssa.Alloc:
		if x.Heap {
			return "heap allocation", true
		}
	case *ssa.MakeSlice, *ssa.MakeMap, *ssa.MakeChan, *ssa.MakeClosure:
		return "allocation", true
	case *ssa.Send:
		return "channel send", true
	case *ssa.Select:
		return "select statement", true
	case *ssa.UnOp:
		if x.Op == token.ARROW {
			return "channel receive", true
		}
	}
	return "", false
}

// pureBuiltins are the builtin functions that compile to inline code
// without a call into the runtime that can grow the stack or start the
// garbage collector.
var pureBuiltins = map[string]bool{
	"len": true, "cap": true, "min": true, "max": true,
	"real": true, "imag": true, "complex": true,
	// Package unsafe.
	"Add": true, "Slice": true, "String": true, "StringData": true, "SliceData": true,
	"Sizeof": true, "Offsetof": true, "Alignof": true,
	// Inserted by the SSA builder.
	"ssa:wrapnilchk": true,
}

// isIntrinsic reports whether the compiler replaces calls of fn with
// inline machine instructions on the common platforms.
func isIntrinsic(fn *ssa.Function) bool {
	obj := fn.Object()
	if obj == nil || obj.Pkg() == nil {
		return false
	}
	switch obj.Pkg().Path() {
	case "math/bits", "sync/atomic", "internal/runtime/atomic", "unsafe":
		return true
	}
	return false
}

// calleeName returns a short name for the target of a call.
func calleeName(call ssa.CallInstruction) string {
	common := call.Common()
	if common.IsInvoke() {
		return common.Method.Name()
	}
	if callee := common.StaticCallee(); callee != nil {
		if obj, ok := callee.Object().(*types.Func); ok {
			if recv := obj.Signature().Recv(); recv != nil || obj.Pkg() == nil {
				return obj.Name()
			}
			return obj.Pkg().Name() + "." + obj.Name()
		}
		return callee.Name()
	}
	return "a function value"
}

// risk is the common end of every message of the rule.
const risk = "the object can be freed or moved while only the uintptr refers to it"

// safepoint builds one uintptr-safepoint violation record.
func (a *pkgAnalysis) safepoint(f finding) Safepoint {
	t, back := f.t, f.conv.Pos()
	at := func(pos token.Pos) string {
		p := a.pass.Fset.Position(pos)
		return fmt.Sprintf("%s:%d", filepath.Base(p.Filename), p.Line)
	}
	var title, msg string
	var evidence []report.Evidence
	switch t.source {
	case fromPointer:
		title = "uintptr is converted back to unsafe.Pointer after a GC safepoint"
		msg = fmt.Sprintf("uintptr is converted back to unsafe.Pointer after a GC safepoint (%s at %s); %s", t.hit.label, at(t.hit.pos), risk)
		evidence = []report.Evidence{
			{Pos: t.origin, Label: "pointer converted to uintptr"},
			{Pos: t.hit.pos, Label: "GC safepoint: " + t.hit.label},
			{Pos: back, Label: "uintptr converted back to unsafe.Pointer"},
		}
	case fromReflect:
		title = fmt.Sprintf("result of reflect.Value.%s is converted to unsafe.Pointer after a GC safepoint", t.name)
		msg = fmt.Sprintf("result of reflect.Value.%s is converted to unsafe.Pointer after a GC safepoint (%s at %s); convert it in the same expression", t.name, t.hit.label, at(t.hit.pos))
		evidence = []report.Evidence{
			{Pos: t.origin, Label: "address taken as a uintptr"},
			{Pos: t.hit.pos, Label: "GC safepoint: " + t.hit.label},
			{Pos: back, Label: "uintptr converted to unsafe.Pointer"},
		}
	case fromCall:
		title = fmt.Sprintf("uintptr returned by %s is converted to unsafe.Pointer", t.name)
		msg = fmt.Sprintf("uintptr returned by %s is converted to unsafe.Pointer; %s", t.name, risk)
		evidence = []report.Evidence{
			{Pos: t.origin, Label: "uintptr returned by " + t.name},
			{Pos: back, Label: "uintptr converted to unsafe.Pointer"},
		}
	default:
		place := "field"
		if t.source == fromGlobal {
			place = "variable"
		}
		title = fmt.Sprintf("uintptr loaded from %s %s is converted to unsafe.Pointer", place, t.name)
		msg = fmt.Sprintf("uintptr loaded from %s %s (stored at %s) is converted to unsafe.Pointer; %s", place, t.name, at(t.stored), risk)
		evidence = []report.Evidence{
			{Pos: t.stored, Label: fmt.Sprintf("pointer stored as a uintptr in %s %s", place, t.name)},
			{Pos: t.origin, Label: "uintptr loaded"},
			{Pos: back, Label: "uintptr converted to unsafe.Pointer"},
		}
	}
	return Safepoint{Fn: f.fn, Pos: back, Title: title, Message: msg, Evidence: evidence}
}
