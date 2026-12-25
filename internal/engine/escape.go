package engine

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"
)

// FindFreshAllocations returns the allocations of fn that stay private to
// the calling goroutine while fn runs. A fresh allocation is either
// returned to the caller (the constructor pattern) or never leaves fn.
// The map value is true if fn returns the allocation.
//
// An allocation that fn publishes to another goroutine, a channel, a
// global, or caller-visible memory is not fresh. See ConcurrencyEscapes
// for the exact rules.
func FindFreshAllocations(fn *ssa.Function) map[*ssa.Alloc]bool {
	fresh := make(map[*ssa.Alloc]bool)
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			alloc, ok := instr.(*ssa.Alloc)
			if !ok {
				continue
			}
			flow := traceFlow(alloc, nil)
			if len(flow.escapes) == 0 {
				fresh[alloc] = flow.returned
			}
		}
	}
	return fresh
}

// EscapesToConcurrency reports whether v, or an address derived from v,
// becomes visible to another goroutine inside fn. fn must be the function
// that defines v.
func EscapesToConcurrency(v ssa.Value, fn *ssa.Function) bool {
	return len(ConcurrencyEscapes(v, fn)) > 0
}

// ConcurrencyEscapes returns the instructions of fn at which the object
// behind v becomes visible to another goroutine. fn must be the function
// that defines v. An escape is one of:
//
//   - a go statement that receives the object as an argument, as its
//     receiver, or through a closure that captures it;
//   - a channel send of the object, including a send in a select;
//   - a store of the object into memory that is not proven local to fn:
//     a global, memory reachable from a parameter, or any other address
//     whose origin the analysis cannot see.
//
// The analysis follows the object through copies, interior addresses,
// local variables, local containers (structs, arrays, slices, maps), and
// closures. An escape that happens inside a closure is reported at the
// instruction of fn that creates the closure.
//
// The analysis is intraprocedural: a plain call that receives the object
// is not an escape.
func ConcurrencyEscapes(v ssa.Value, _ *ssa.Function) []ssa.Instruction {
	return traceFlow(v, nil).escapes
}

// CallEscapes is like ConcurrencyEscapes, but also treats a plain call as an
// escape when argEscapes(call, argIdx) reports that argument argIdx escapes
// inside the callee. For the receiver of a call through an interface, argIdx is
// ReceiverArg. CallEscapes ignores deferred calls; see CallSiteEscapes.
func CallEscapes(v ssa.Value, argEscapes func(call *ssa.Call, argIdx int) bool) []ssa.Instruction {
	if argEscapes == nil {
		return traceFlow(v, nil).escapes
	}
	return CallSiteEscapes(v, func(site ssa.CallInstruction, argIdx int) bool {
		call, ok := site.(*ssa.Call)
		return ok && argEscapes(call, argIdx)
	})
}

// CallSiteEscapes is like CallEscapes, but argEscapes also examines deferred
// calls. A deferred call runs at the end of the function. Its escapes are thus
// the *ssa.RunDefers instructions that can follow the defer statement, or the
// *ssa.Defer itself if the function has no normal end.
func CallSiteEscapes(v ssa.Value, argEscapes func(site ssa.CallInstruction, argIdx int) bool) []ssa.Instruction {
	return traceFlow(v, argEscapes).escapes
}

// ReceiverArg is the argument index of the receiver of a call through an
// interface. Such a call does not have its receiver in Args.
const ReceiverArg = -1

// flow is the result of following one value through a function.
type flow struct {
	escapes  []ssa.Instruction
	returned bool
}

// taint tells how a value relates to the traced object.
type taint uint8

const (
	// taintObject marks a pointer to the object or an address inside it.
	// A load through such a value gives the contents of the object, which
	// is a different object, so loads are not followed.
	taintObject taint = iota + 1
	// taintHolder marks a local container that holds the pointer. A load
	// from a holder may give the pointer back, so loads are followed.
	taintHolder
)

type kindEntry struct {
	v ssa.Value
	k taint
}

type tracer struct {
	kindBuf [8]kindEntry
	nKinds  int
	kinds   map[ssa.Value]taint
	// via maps a value inside a closure to the instruction of the traced
	// function that created the outermost closure.
	via        map[ssa.Value]ssa.Instruction
	workBuf    [8]ssa.Value
	nWork      int
	work       []ssa.Value
	escaped    map[ssa.Instruction]bool
	argEscapes func(site ssa.CallInstruction, argIdx int) bool
	out        flow
}

func traceFlow(v ssa.Value, argEscapes func(site ssa.CallInstruction, argIdx int) bool) flow {
	t := tracer{
		argEscapes: argEscapes,
	}
	t.add(v, taintObject, nil)
	for {
		var x ssa.Value
		if len(t.work) > 0 {
			x = t.work[len(t.work)-1]
			t.work = t.work[:len(t.work)-1]
		} else if t.nWork > 0 {
			t.nWork--
			x = t.workBuf[t.nWork]
		} else {
			break
		}
		t.visit(x)
	}
	return t.out
}

func (t *tracer) kindOf(x ssa.Value) taint {
	if t.kinds != nil {
		return t.kinds[x]
	}
	for i := range t.nKinds {
		if t.kindBuf[i].v == x {
			return t.kindBuf[i].k
		}
	}
	return 0
}

// setKind records a stronger taint for x, returning true if x was updated.
func (t *tracer) setKind(x ssa.Value, kind taint) bool {
	if t.kinds != nil {
		if t.kinds[x] >= kind || !canCarryPointer(x.Type()) {
			return false
		}
		t.kinds[x] = kind
		return true
	}
	for i := range t.nKinds {
		if t.kindBuf[i].v == x {
			if t.kindBuf[i].k >= kind || !canCarryPointer(x.Type()) {
				return false
			}
			t.kindBuf[i].k = kind
			return true
		}
	}
	if !canCarryPointer(x.Type()) {
		return false
	}
	if t.nKinds < len(t.kindBuf) {
		t.kindBuf[t.nKinds] = kindEntry{v: x, k: kind}
		t.nKinds++
		return true
	}
	t.kinds = make(map[ssa.Value]taint, len(t.kindBuf)*2)
	for i := range t.nKinds {
		t.kinds[t.kindBuf[i].v] = t.kindBuf[i].k
	}
	t.kinds[x] = kind
	return true
}

// add marks x and schedules a visit. A value is visited again only if its
// taint becomes stronger.
func (t *tracer) add(x ssa.Value, kind taint, via ssa.Instruction) {
	if !t.setKind(x, kind) {
		return
	}
	if via != nil {
		if t.via == nil {
			t.via = make(map[ssa.Value]ssa.Instruction)
		}
		t.via[x] = via
	}
	if t.nWork < len(t.workBuf) && len(t.work) == 0 {
		t.workBuf[t.nWork] = x
		t.nWork++
	} else {
		t.work = append(t.work, x)
	}
}

func (t *tracer) escape(at ssa.Instruction) {
	if t.escaped != nil {
		if t.escaped[at] {
			return
		}
		t.escaped[at] = true
		t.out.escapes = append(t.out.escapes, at)
		return
	}
	if slices.Contains(t.out.escapes, at) {
		return
	}
	t.out.escapes = append(t.out.escapes, at)
	if len(t.out.escapes) >= 8 {
		t.escaped = make(map[ssa.Instruction]bool, len(t.out.escapes))
		for _, e := range t.out.escapes {
			t.escaped[e] = true
		}
	}
}

func (t *tracer) visit(x ssa.Value) {
	refs := x.Referrers()
	if refs == nil {
		return
	}
	kind, via := t.kindOf(x), t.via[x]
	holder := kind == taintHolder
	for _, ref := range *refs {
		// at is the instruction of the traced function that stands for ref.
		at := via
		if at == nil {
			at = ref
		}
		switch r := ref.(type) {
		// Interior addresses and copies keep the taint.
		case *ssa.FieldAddr:
			t.add(r, kind, via)
		case *ssa.IndexAddr:
			if r.X == x {
				t.add(r, kind, via)
			}
		case *ssa.Slice:
			if r.X == x {
				t.add(r, kind, via)
			}
		case *ssa.Phi, *ssa.ChangeType, *ssa.Convert, *ssa.MakeInterface,
			*ssa.ChangeInterface, *ssa.TypeAssert, *ssa.Extract:
			t.add(r.(ssa.Value), kind, via)

		// Reads of the contents are followed only for a holder.
		case *ssa.Field, *ssa.Range, *ssa.Next:
			if holder {
				t.add(r.(ssa.Value), taintHolder, via)
			}
		case *ssa.Index:
			if holder && r.X == x {
				t.add(r, taintHolder, via)
			}
		case *ssa.Lookup:
			if holder && r.X == x {
				t.add(r, taintHolder, via)
			}
		case *ssa.UnOp:
			if holder && isLoad(r) {
				// A pointer variable gives back exactly the pointer.
				// Any other holder may give back a nested container.
				if isPointerCell(x) {
					t.add(r, taintObject, via)
				} else {
					t.add(r, taintHolder, via)
				}
			}

		case *ssa.MakeClosure:
			t.add(r, taintHolder, via)
			if closure, ok := r.Fn.(*ssa.Function); ok {
				for i, b := range r.Bindings {
					if b == x && i < len(closure.FreeVars) {
						t.add(closure.FreeVars[i], kind, at)
					}
				}
			}

		case *ssa.Store:
			if r.Val == x {
				t.store(r.Addr, at, via)
			}
		case *ssa.MapUpdate:
			if r.Value == x || r.Key == x {
				t.store(r.Map, at, via)
			}
		case *ssa.Call:
			if b, ok := r.Call.Value.(*ssa.Builtin); ok {
				switch b.Name() {
				case "append":
					// append(slice, x...) gives a slice that holds x.
					t.add(r, taintHolder, via)
					continue
				case "copy":
					// copy(dst, src) stores elements of src into dst.
					if holder && len(r.Call.Args) == 2 && r.Call.Args[1] == x {
						t.store(r.Call.Args[0], at, via)
					}
					continue
				}
			}
			if t.escapesInCallee(r, x) {
				t.escape(at)
			}
		case *ssa.Defer:
			switch {
			case !t.escapesInCallee(r, x):
			case via != nil:
				t.escape(via)
			default:
				t.escapeAtEnd(r)
			}

		case *ssa.Send:
			if r.X == x {
				t.escape(at)
			}
		case *ssa.Select:
			for _, state := range r.States {
				if state.Send == x {
					t.escape(at)
				}
			}
		case *ssa.Go:
			t.escape(at)
		case *ssa.Return:
			if via == nil {
				t.out.returned = true
			}
		}
	}
}

// escapesInCallee reports whether x is the receiver or an argument of the call
// at site, and escapes inside the callee.
func (t *tracer) escapesInCallee(site ssa.CallInstruction, x ssa.Value) bool {
	if t.argEscapes == nil {
		return false
	}
	common := site.Common()
	if common.IsInvoke() && common.Value == x && t.argEscapes(site, ReceiverArg) {
		return true
	}
	for i, arg := range common.Args {
		if arg == x && t.argEscapes(site, i) {
			return true
		}
	}
	return false
}

// escapeAtEnd records an escape in the call that d defers; see CallSiteEscapes.
func (t *tracer) escapeAtEnd(d *ssa.Defer) {
	never := func(ssa.Instruction) bool { return false }
	found := false
	for _, b := range d.Parent().Blocks {
		for _, instr := range b.Instrs {
			if end, ok := instr.(*ssa.RunDefers); ok && Reaches(d, end, never, nil) {
				t.escape(end)
				found = true
			}
		}
	}
	if !found {
		t.escape(d)
	}
}

// store handles a write of a tainted value to dst, which is an address or
// a map. The write stays private only if dst is proven to be local memory.
func (t *tracer) store(dst ssa.Value, at, via ssa.Instruction) {
	root, local := localRoot(dst)
	switch {
	case local:
		t.add(root, taintHolder, via)
	case t.kindOf(root) != 0:
		// The destination is already known to hold or be the object.
	default:
		t.escape(at)
	}
}

// localRoot walks from an address, slice, or map back to the value that
// owns the memory. local is true if the owner is memory that the current
// function created: an allocation, a made slice, or a made map.
func localRoot(v ssa.Value) (root ssa.Value, local bool) {
	for range MaxSteps {
		switch x := v.(type) {
		case *ssa.Alloc, *ssa.MakeSlice, *ssa.MakeMap:
			return x, true
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.IndexAddr:
			v = x.X
		case *ssa.Slice:
			v = x.X
		case *ssa.UnOp:
			if !isLoad(x) {
				return x, false
			}
			switch cell := x.X.(type) {
			case *ssa.Alloc, *ssa.FreeVar:
				// A pointer variable: continue at the value it holds.
				val, ok := cellValue(cell)
				if !ok {
					return x, false
				}
				v = val
			case *ssa.FieldAddr, *ssa.IndexAddr:
				// A pointer stored inside another object. Memory that a
				// local object points to is assumed to be local as well.
				v = cell
			default:
				return x, false
			}
		default:
			return v, false
		}
	}
	return v, false
}

// isPointerCell reports whether v is the address of a variable of pointer
// type.
func isPointerCell(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.Alloc, *ssa.FreeVar:
	default:
		return false
	}
	ptr, ok := v.Type().Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	_, ok = ptr.Elem().Underlying().(*types.Pointer)
	return ok
}

// canCarryPointer reports whether a value of type t can give access to
// another object. A number, string, or boolean that was loaded from a
// holder cannot, so the tracer does not follow it.
func canCarryPointer(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return !ok || basic.Kind() == types.UnsafePointer
}

// Freshness answers whether an access reaches an object that no other
// goroutine can see yet. It caches the escape analysis of each object, so
// one Freshness should serve all queries about one function and its
// closures.
type Freshness struct {
	// IsFreshCall reports whether a call returns, as its first result, a
	// new object that no other goroutine can see. A nil func means that
	// no call does.
	IsFreshCall func(*ssa.Call) bool
	// IsPrivateParam reports whether a parameter points to an object
	// that no other goroutine can see when the function starts. A nil
	// func means that no parameter does.
	IsPrivateParam func(*ssa.Parameter) bool

	escapes map[ssa.Value][]ssa.Instruction
}

// Private reports whether the object that addr points into is still
// private to the running goroutine when the instruction at executes.
//
// The object is private if it is new (an allocation, the result of a
// fresh call, or a private parameter) and no escape of the object can
// execute before at. Memory that is reachable only through a private
// object is assumed to be private as well.
//
// An object that is one of several objects is private if each of them is. An
// object from a map is private if the map is, and if it holds only such objects:
//
//	byName := map[string]*metric{}
//	m := byName[name]
//	if m == nil {
//		m = &metric{}
//		byName[name] = m
//	}
//
// If at is in a closure of the function that owns the object, the object
// must never escape, because the order of the closure body relative to an
// escape is not known. The caller must also make sure that the closure
// itself runs on the same goroutine; see ObjectRoot.
func (f *Freshness) Private(addr ssa.Value, at ssa.Instruction) bool {
	root := ObjectRoot(addr)
	if _, ok := root.(*ssa.Alloc); ok {
		return f.beforeEscape(root, at) // the usual case, without the map
	}
	return f.privateObject(root, at, make(map[ssa.Value]bool))
}

// privateObject is Private for the owner of the memory. seen holds the values
// that a caller examines.
func (f *Freshness) privateObject(root ssa.Value, at ssa.Instruction, seen map[ssa.Value]bool) bool {
	if m, ok := mapOfElement(root); ok {
		if seen[m] {
			return true
		}
		seen[m] = true
		return f.holdsPrivate(m, at, seen)
	}
	if phi, ok := root.(*ssa.Phi); ok {
		if seen[phi] {
			return true
		}
		seen[phi] = true
		for _, v := range phi.Edges {
			if k, ok := v.(*ssa.Const); ok && k.IsNil() {
				continue
			}
			if !f.privateObject(ObjectRoot(v), at, seen) {
				return false
			}
		}
		return true
	}
	if !f.isNewObject(root) {
		return false
	}
	return f.beforeEscape(root, at)
}

// mapOfElement returns the map that v is an element of.
func mapOfElement(v ssa.Value) (*ssa.MakeMap, bool) {
	if x, ok := v.(*ssa.Extract); ok && x.Index == 0 {
		v = x.Tuple
	}
	lookup, ok := v.(*ssa.Lookup)
	if !ok {
		return nil, false
	}
	m, ok := ObjectRoot(lookup.X).(*ssa.MakeMap)
	return m, ok
}

// holdsPrivate reports whether the map m is private when at executes, and holds
// only private objects. Only the function that makes m can change it.
func (f *Freshness) holdsPrivate(m *ssa.MakeMap, at ssa.Instruction, seen map[ssa.Value]bool) bool {
	for _, ref := range *m.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.Lookup, *ssa.Range:
		case *ssa.MakeInterface:
			// An argument such as that of json.Marshal. A type assertion could
			// give the map back.
			for _, use := range *x.Referrers() {
				if _, ok := use.(*ssa.Call); !ok {
					return false
				}
			}
		case *ssa.MapUpdate:
			if x.Map != m || !f.privateObject(ObjectRoot(x.Value), at, seen) {
				return false
			}
		case *ssa.Call:
			if _, ok := x.Call.Value.(*ssa.Builtin); !ok {
				return false
			}
		default:
			return false
		}
	}
	return f.beforeEscape(m, at)
}

// beforeEscape reports whether no escape of the new object root can execute
// before at.
func (f *Freshness) beforeEscape(root ssa.Value, at ssa.Instruction) bool {
	origin := f.escapeRoot(root)
	escapes := f.escapesOf(origin)
	if len(escapes) == 0 {
		return true
	}
	if origin.Parent() != at.Parent() {
		return false
	}
	birth, _ := origin.(ssa.Instruction)
	for _, e := range escapes {
		if MayPrecede(e, at, birth) {
			return false
		}
	}
	return true
}

// NeverEscapes reports whether v is a new object that stays private for
// the whole run of the function that creates it.
func (f *Freshness) NeverEscapes(v ssa.Value) bool {
	return f.isNewObject(v) && len(f.escapesOf(f.escapeRoot(v))) == 0
}

// escapeRoot returns the value whose escapes determine whether root has escaped.
// For a TypeAssert on a fresh interface value (such as pool.Get().(*T)), an
// escape of the underlying interface value also exposes the asserted object.
func (f *Freshness) escapeRoot(root ssa.Value) ssa.Value {
	if ta, ok := root.(*ssa.TypeAssert); ok {
		return ta.X
	}
	return root
}

func (f *Freshness) isNewObject(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Alloc:
		return true
	case *ssa.Call:
		return f.IsFreshCall != nil && f.IsFreshCall(x)
	case *ssa.Extract:
		// The first result of a constructor that also returns an error.
		call, ok := x.Tuple.(*ssa.Call)
		return ok && x.Index == 0 && f.IsFreshCall != nil && f.IsFreshCall(call)
	case *ssa.TypeAssert:
		// A fresh object that arrives as an interface value, as from
		// (*sync.Pool).Get.
		call, ok := x.X.(*ssa.Call)
		return ok && !x.CommaOk && f.IsFreshCall != nil && f.IsFreshCall(call)
	case *ssa.Parameter:
		return f.IsPrivateParam != nil && f.IsPrivateParam(x)
	}
	return false
}

func (f *Freshness) escapesOf(root ssa.Value) []ssa.Instruction {
	escapes, ok := f.escapes[root]
	if !ok {
		escapes = traceFlow(root, nil).escapes
		if f.escapes == nil {
			f.escapes = make(map[ssa.Value][]ssa.Instruction)
		}
		f.escapes[root] = escapes
	}
	return escapes
}

// ObjectRoot walks from an address back to the value that owns the
// memory. It looks through field and element addressing, through pointer
// variables, and through pointers that are stored inside another object.
// The root can belong to an enclosing function if v is in a closure.
func ObjectRoot(v ssa.Value) ssa.Value {
	for range MaxSteps {
		switch x := v.(type) {
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.IndexAddr:
			v = x.X
		case *ssa.Slice:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		case *ssa.UnOp:
			if !isLoad(x) {
				return x
			}
			switch cell := x.X.(type) {
			case *ssa.Alloc, *ssa.FreeVar:
				val, ok := cellValue(cell)
				if !ok {
					return x
				}
				v = val
			case *ssa.FieldAddr, *ssa.IndexAddr:
				v = cell
			default:
				return x
			}
		default:
			return v
		}
	}
	return v
}

// MayPrecede reports whether instruction a can execute before instruction
// b in one run of their function, on a path that does not execute the
// instruction birth again. birth can be nil.
//
// birth is the instruction that creates an object. In a loop, each
// execution of birth creates a new object, so an event in an earlier
// iteration is an event on another object.
func MayPrecede(a, b, birth ssa.Instruction) bool {
	return a != b && Reaches(a, b, func(instr ssa.Instruction) bool { return instr == birth }, nil)
}

// Reaches reports whether a path leads from just after instruction a to
// instruction b of the same function. The path ends at an instruction
// for which stop returns true, unless that instruction is b. If a and b
// are the same instruction, the path must go around a loop. The path does
// not take an edge for which blocked returns true; blocked can be nil.
func Reaches(a, b ssa.Instruction, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) bool {
	// scan walks the instructions of a block from index start. It
	// reports whether it found b, and whether the walk reached the end
	// of the block.
	scan := func(blk *ssa.BasicBlock, start int) (found, through bool) {
		for _, instr := range blk.Instrs[start:] {
			if instr == b {
				return true, false
			}
			if stop(instr) {
				return false, false
			}
		}
		return false, true
	}
	ab := a.Block()
	found, through := scan(ab, slices.Index(ab.Instrs, a)+1)
	if found || !through {
		return found
	}
	nBlocks := len(ab.Parent().Blocks)
	var seenInline [4]uint64
	var seen []uint64
	if words := (nBlocks + 63) / 64; words <= len(seenInline) {
		seen = seenInline[:words]
	} else {
		seen = make([]uint64, words)
	}
	var workBuf [16]*ssa.BasicBlock
	work := workBuf[:0]
	follow := func(blk *ssa.BasicBlock) {
		for _, succ := range blk.Succs {
			if blocked == nil || !blocked(blk, succ) {
				work = append(work, succ)
			}
		}
	}
	follow(ab)
	for len(work) > 0 {
		blk := work[len(work)-1]
		work = work[:len(work)-1]
		idx := blk.Index
		bit := uint64(1) << (uint(idx) & 63)
		if seen[idx>>6]&bit != 0 {
			continue
		}
		seen[idx>>6] |= bit
		found, through := scan(blk, 0)
		if found {
			return true
		}
		if through {
			follow(blk)
		}
	}
	return false
}
