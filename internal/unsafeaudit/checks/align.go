package checks

import (
	"bytes"
	"cmp"
	"fmt"
	"go/build"
	"go/build/constraint"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"maps"
	"math"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/types/typeutil"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkAlign implements unsafe-align: a cast (*T) -> unsafe.Pointer ->
// (*U) that the memory at the address does not support. The sizes are
// those of the target platform of the analysis.
//
// The check reports only what it can prove. It needs to see the
// allocation behind the pointer; see memoryAt. It then reports:
//
//   - an access through the new pointer that ends after the allocation.
//     The cast alone is no defect: the code can slice the result to the
//     real length, or give the pointer to a system call with its size;
//   - a new type that contains pointers and needs a stricter alignment.
//     For other types, the platforms of Go permit such an access or
//     emulate it, and the checkptr mode of the compiler permits it too.
//
// A pointer or a slice that the function gets from elsewhere proves
// nothing: its static type does not tell the size of the object, and a
// missing length check can be the contract of the function.
func (c *checker) checkAlign(fn *ssa.Function, instr ssa.Instruction) {
	if call, ok := instr.(*ssa.Call); ok {
		c.checkUnsafeSliceString(fn, call)
		return
	}
	back, ok := instr.(*ssa.Convert)
	if !ok || !isUnsafePointer(back.X.Type()) {
		return
	}
	to := pointee(back.Type())
	src := castSource(back.X)
	if src == nil || to == nil || !engine.Sized(to) {
		return
	}
	mem, ok := c.memoryAt(back.X)
	if !ok {
		return
	}
	qual := types.RelativeTo(c.pass.Pkg)
	from, target := types.TypeString(src, qual), types.TypeString(to, qual)
	toAlign := c.pass.TypesSizes.Alignof(to)
	if end, access := c.accessEnd(back); end > 0 && end > mem.size {
		c.emitTogether(back, access, nil, report.RuleUnsafeAlign, back.Pos(), fmt.Sprintf(
			"cast from *%s to *%s: the code uses %d bytes at this address, but the object has only %d",
			from, target, end, max(mem.size, 0)))
	} else if toAlign > mem.align() && hasPointers(to) && !hasAlignCheck(fn, back) {
		c.emitTogether(nil, back, mem.doubts(), report.RuleUnsafeAlign, back.Pos(), fmt.Sprintf(
			"cast from *%s (alignment %d) to *%s (alignment %d): the address may not be aligned for the new type",
			from, mem.align(), target, toAlign))
	}
}

// checkUnsafeSliceString checks unsafe.Slice(ptr, n) and unsafe.String(ptr, n)
// when n is a positive constant and ptr points into a local allocation whose
// remaining size is known.
func (c *checker) checkUnsafeSliceString(fn *ssa.Function, call *ssa.Call) {
	b, ok := call.Call.Value.(*ssa.Builtin)
	if !ok || len(call.Call.Args) != 2 || (b.Name() != "Slice" && b.Name() != "String") {
		return
	}
	ptr, lenVal := call.Call.Args[0], call.Call.Args[1]
	k, ok := lenVal.(*ssa.Const)
	if !ok || k.Value == nil {
		return
	}
	n, exact := constant.Int64Val(k.Value)
	if !exact || n <= 0 {
		return
	}
	mem, ok := c.memoryAt(ptr)
	if !ok {
		return
	}
	var elemSize int64 = 1
	var elem types.Type
	if b.Name() == "Slice" {
		elem = pointee(ptr.Type())
		if elem == nil || !engine.Sized(elem) {
			return
		}
		elemSize = c.pass.TypesSizes.Sizeof(elem)
	}
	avail := max(mem.size, 0)
	if elemSize > 0 {
		overflow := n > math.MaxInt64/elemSize
		need := n * elemSize
		if overflow || need > mem.size {
			if overflow {
				c.emit(fn, report.RuleUnsafeAlign, call.Pos(), fmt.Sprintf(
					"unsafe.%s with length %d overflows the object size (%d bytes)",
					b.Name(), n, avail))
			} else {
				c.emit(fn, report.RuleUnsafeAlign, call.Pos(), fmt.Sprintf(
					"unsafe.%s with length %d requires %d bytes, but the object has only %d",
					b.Name(), n, need, avail))
			}
			return
		}
	}
	if elem != nil && hasPointers(elem) && !isCheckedCast(ptr) {
		toAlign := c.pass.TypesSizes.Alignof(elem)
		if toAlign > mem.align() && !hasAlignCheck(fn, call) {
			qual := types.RelativeTo(c.pass.Pkg)
			c.emitTogether(nil, call, mem.doubts(), report.RuleUnsafeAlign, call.Pos(), fmt.Sprintf(
				"unsafe.Slice of *%s (alignment %d) from address with alignment %d: the address may not be aligned for the element type",
				types.TypeString(elem, qual), toAlign, mem.align()))
		}
	}
}

// castSource returns the pointee type underlying an unsafe.Pointer expression
// made from a pointer conversion or unsafe.Add chain.
func castSource(v ssa.Value) types.Type {
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.Convert:
			if p := pointee(x.X.Type()); p != nil {
				return p
			}
			if isUnsafePointer(x.X.Type()) {
				v = x.X
				continue
			}
			return nil
		case *ssa.Call:
			if b, ok := x.Common().Value.(*ssa.Builtin); ok && b.Name() == "Add" && len(x.Common().Args) == 2 {
				v = x.Common().Args[0]
				continue
			}
			return nil
		default:
			return nil
		}
	}
	return nil
}

// isCheckedCast reports whether ptr is a (*T)(unsafe.Pointer(q)) or
// (*T)(unsafe.Add(...)) conversion whose alignment is already checked by checkAlign.
func isCheckedCast(ptr ssa.Value) bool {
	back, ok := ptr.(*ssa.Convert)
	if !ok || !isUnsafePointer(back.X.Type()) {
		return false
	}
	return castSource(back.X) != nil
}

// accessEnd returns the number of bytes from the address ptr to the end
// of the last byte that the function loads or stores through ptr. It is
// 0 if the function only computes addresses or passes ptr on. access is the load or the store.
func (c *checker) accessEnd(ptr ssa.Value) (end int64, access ssa.Instruction) {
	sizes := c.pass.TypesSizes
	elem := pointee(ptr.Type())
	if elem == nil || !engine.Sized(elem) {
		return 0, nil
	}
	add := func(to int64, instr ssa.Instruction) {
		if to > end {
			end, access = to, instr
		}
	}
	for _, ref := range *ptr.Referrers() {
		if engine.Excluded(ref.Block()) {
			continue
		}
		offset := int64(0)
		var part ssa.Value
		switch x := ref.(type) {
		case *ssa.UnOp: // the only unary operation on a pointer is a load
			add(sizes.Sizeof(elem), x)
		case *ssa.Store:
			if x.Addr == ptr {
				add(sizes.Sizeof(elem), x)
			}
		case *ssa.FieldAddr:
			st, ok := elem.Underlying().(*types.Struct)
			if !ok || x.Field < 0 || x.Field >= st.NumFields() {
				continue
			}
			offset = fieldOffsets(sizes, st)[x.Field]
			part = x
		case *ssa.IndexAddr:
			// An index that is not constant counts as 0.
			if idx, ok := x.Index.(*ssa.Const); ok {
				offset = idx.Int64() * sizes.Sizeof(pointee(x.Type()))
			}
			part = x
		}
		if part != nil {
			if n, at := c.accessEnd(part); n > 0 {
				add(offset+n, at)
			}
		}
	}
	return end, access
}

// memory describes the memory at an address.
type memory struct {
	// size is the number of bytes from the address to the end of the
	// allocation. If the address is not exact, it is an upper bound.
	size int64
	// baseAlign is the alignment at offset 0, and offset is the accumulated
	// exact constant byte offset from that base. Keeping both lets chained
	// offsets (such as +4 then +4) recover higher alignment.
	baseAlign int64
	offset    int64
	// byIndex tells that the alignment is smaller because of an index that is not constant. Each index possibly gives a larger one.
	byIndex bool
}

// unknownIndex is the assumption of a finding about such an index.
const unknownIndex = "The index can have a value for which the address is not aligned."

// doubts returns the assumptions of a finding that needs an address without a larger alignment.
func (m memory) doubts() []string {
	if m.byIndex {
		return []string{unknownIndex}
	}
	return nil
}

func (m memory) align() int64 {
	return alignAt(m.baseAlign, m.offset)
}

// at returns the memory that starts offset bytes after m.
func (m memory) at(offset int64) memory {
	m.size -= offset
	m.offset += offset
	return m
}

// memoryAt describes the memory that v refers to, where v is a pointer
// or a slice. It follows v back to the variable or the allocation of
// this function that v points into, through fields, elements, slice
// expressions, and casts.
//
// ok is false if the function does not make the memory, or if C
// declares its type. A package variable does not count either: it can
// stand for a symbol of the linker, with a type that is only a
// placeholder.
func (c *checker) memoryAt(v ssa.Value) (mem memory, ok bool) {
	sizes := c.pass.TypesSizes
	switch x := v.(type) {
	case *ssa.Alloc:
		t := pointee(x.Type())
		if !engine.Sized(t) || isCType(t) {
			return memory{}, false
		}
		mem := memory{size: sizes.Sizeof(t), baseAlign: sizes.Alignof(t)}
		if x.Comment == "makeslice" {
			// make([]T, n) with a constant n. The allocator aligns a
			// buffer for every type that fits into it.
			mem.baseAlign = sizes.Alignof(types.Typ[types.Complex128])
		}
		return mem, true
	case *ssa.FieldAddr:
		outer := pointee(x.X.Type())
		st, isStruct := outer.Underlying().(*types.Struct)
		base, ok := c.memoryAt(x.X)
		if !ok || !isStruct || !engine.Sized(outer) || isCType(outer) {
			return memory{}, false
		}
		return base.at(fieldOffsets(sizes, st)[x.Field]), true
	case *ssa.IndexAddr:
		elem := pointee(x.Type())
		base, ok := c.memoryAt(x.X)
		if !ok || !engine.Sized(elem) {
			return memory{}, false
		}
		return base.element(x.Index, sizes.Sizeof(elem)), true
	case *ssa.Slice:
		// The memory of a slice goes to the end of the allocation, not
		// to the length: the code can use the capacity.
		base, ok := c.memoryAt(x.X)
		if !ok || x.Low == nil {
			return base, ok
		}
		s, isSlice := x.Type().Underlying().(*types.Slice)
		if !isSlice || !engine.Sized(s.Elem()) {
			return memory{}, false
		}
		return base.element(x.Low, sizes.Sizeof(s.Elem())), true
	case *ssa.ChangeType:
		return c.memoryAt(x.X)
	case *ssa.Convert:
		// (*T)(unsafe.Pointer(q)): the memory is that of q.
		if isUnsafePointer(x.Type()) || isUnsafePointer(x.X.Type()) {
			return c.memoryAt(x.X)
		}
	case *ssa.Call:
		if b, ok := x.Common().Value.(*ssa.Builtin); ok {
			switch b.Name() {
			case "SliceData":
				return c.memoryAt(x.Common().Args[0])
			case "StringData":
				if len(x.Common().Args) == 1 {
					if s, ok := x.Common().Args[0].(*ssa.Const); ok && s.Value != nil && s.Value.Kind() == constant.String {
						return memory{size: int64(len(constant.StringVal(s.Value))), baseAlign: 1}, true
					}
				}
			case "Add":
				if len(x.Common().Args) == 2 {
					base, ok := c.memoryAt(x.Common().Args[0])
					if !ok {
						return memory{}, false
					}
					if off, isConst := x.Common().Args[1].(*ssa.Const); isConst && off.Value != nil {
						if d, exact := constant.Int64Val(off.Value); exact && d >= 0 {
							return base.at(d), true
						}
					}
					return memory{}, false
				}
			}
		}
	}
	return memory{}, false
}

// element returns the memory at an index of a sequence of elements that
// starts at m. An index that is not constant can be 0, so the size
// stays an upper bound.
func (m memory) element(index ssa.Value, elemSize int64) memory {
	if idx, ok := index.(*ssa.Const); ok {
		return m.at(idx.Int64() * elemSize)
	}
	align := m.align()
	for !alwaysMultiple(index, align/alignAt(align, elemSize), make(map[ssa.Value]bool)) {
		align /= 2
	}
	return memory{size: m.size, baseAlign: align, byIndex: m.byIndex || align < m.align()}
}

// alwaysMultiple reports whether the code shows that each value of v is a multiple of n, a power of 2. An overflow does not change this.
// seen has the values that the search examines: a variable of a loop depends on itself.
func alwaysMultiple(v ssa.Value, n int64, seen map[ssa.Value]bool) bool {
	if n == 1 || seen[v] {
		return true
	}
	if k, ok := engine.ConstantLen(v); ok {
		return k%n == 0
	}
	switch x := v.(type) {
	case *ssa.Phi:
		seen[v] = true
		return !slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return !alwaysMultiple(edge, n, seen) })
	case *ssa.Convert:
		from, ok := x.X.Type().Underlying().(*types.Basic)
		return ok && from.Info()&types.IsInteger != 0 && alwaysMultiple(x.X, n, seen)
	case *ssa.BinOp:
		k, isConst := engine.ConstantLen(x.Y)
		switch x.Op {
		case token.ADD, token.SUB:
			return alwaysMultiple(x.X, n, seen) && alwaysMultiple(x.Y, n, seen)
		case token.MUL:
			if factor, ok := engine.ConstantLen(x.X); ok {
				return factor%n == 0 || alwaysMultiple(x.Y, n, seen)
			}
			return isConst && k%n == 0 || alwaysMultiple(x.X, n, seen)
		case token.SHL:
			return isConst && k >= 0 && (k > 30 || (int64(1)<<k)%n == 0)
		case token.AND_NOT:
			return isConst && k&(n-1) == n-1
		}
	}
	return false
}

// alignAt returns the alignment of an address that is offset bytes
// after an address with the alignment align.
func alignAt(align, offset int64) int64 {
	for align > 1 && offset%align != 0 {
		align /= 2
	}
	return align
}

// fieldOffsets returns the offsets of the fields of a struct.
func fieldOffsets(sizes types.Sizes, st *types.Struct) []int64 {
	fields := make([]*types.Var, st.NumFields())
	for i := range fields {
		fields[i] = st.Field(i)
	}
	return sizes.Offsetsof(fields)
}

// arrayOf returns the array type that t is, or nil.
func arrayOf(t types.Type) *types.Array {
	if t == nil {
		return nil
	}
	arr, _ := t.Underlying().(*types.Array)
	return arr
}

// hasPointers reports whether a value of type t contains a Go pointer.
func hasPointers(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Kind() == types.UnsafePointer || u.Info()&types.IsString != 0
	case *types.Array:
		return u.Len() > 0 && hasPointers(u.Elem())
	case *types.Struct:
		for f := range u.Fields() {
			if hasPointers(f.Type()) {
				return true
			}
		}
		return false
	}
	return true
}

// hasAlignCheck reports whether a branch on an address modulo a number,
// as in uintptr(p)%unsafe.Alignof(x) == 0, runs before the cast.
func hasAlignCheck(fn *ssa.Function, cast ssa.Instruction) bool {
	isAddress := func(v ssa.Value) bool {
		conv, ok := v.(*ssa.Convert)
		return ok && isUnsafePointer(conv.X.Type())
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			branch, ok := instr.(*ssa.If)
			if !ok || !engine.Dominates(instr, cast) {
				continue
			}
			if mentions(branch.Cond, func(v ssa.Value) bool {
				op, ok := v.(*ssa.BinOp)
				return ok && (op.Op == token.REM || op.Op == token.AND) && mentions(op.X, isAddress)
			}) {
				return true
			}
		}
	}
	return false
}

// mentions reports whether the expression v contains a value that
// satisfies match. It looks through arithmetic, comparisons, and
// conversions.
func mentions(v ssa.Value, match func(ssa.Value) bool) bool {
	seen := make(map[ssa.Value]bool)
	var walk func(v ssa.Value) bool
	walk = func(v ssa.Value) bool {
		if seen[v] {
			return false
		}
		seen[v] = true
		if match(v) {
			return true
		}
		switch x := v.(type) {
		case *ssa.BinOp:
			return walk(x.X) || walk(x.Y)
		case *ssa.UnOp:
			return x.Op != token.MUL && walk(x.X)
		case *ssa.Convert:
			return walk(x.X)
		case *ssa.ChangeType:
			return walk(x.X)
		case *ssa.Phi:
			for _, edge := range x.Edges {
				if walk(edge) {
					return true
				}
			}
		}
		return false
	}
	return walk(v)
}

// atomic64 lists the functions of sync/atomic that need a 64-bit
// aligned address.
var atomic64 = map[string]bool{
	"AddInt64": true, "AddUint64": true,
	"CompareAndSwapInt64": true, "CompareAndSwapUint64": true,
	"LoadInt64": true, "LoadUint64": true,
	"StoreInt64": true, "StoreUint64": true,
	"SwapInt64": true, "SwapUint64": true,
	"AndInt64": true, "AndUint64": true,
	"OrInt64": true, "OrUint64": true,
}

// sizes32 gives the layout on a 32-bit platform. There, a 64-bit field
// is only 4-byte aligned.
var sizes32 = types.SizesFor("gc", "386")

// checkAtomicAlign implements atomic-align-32: a 64-bit function of
// sync/atomic called with the address of a struct field whose offset is
// not a multiple of 8 on 32-bit platforms. Such a call panics there.
//
// Go only makes the first word of an allocated struct, array, or slice
// 64-bit aligned. The offset is therefore measured from the start of the
// outermost struct that the code shows. If another struct contains that
// struct, its start can be at any multiple of 4, and the check is silent.
//
// The layout of the struct is the defect, so all the calls for the fields of one
// struct give one finding: see emitMisaligned.
func (c *checker) checkAtomicAlign(fn *ssa.Function, instr ssa.Instruction) {
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return
	}
	common := call.Common()
	callee := common.StaticCallee()
	if callee == nil || len(common.Args) == 0 {
		return
	}
	obj := callee.Object()
	if obj == nil || obj.Pkg() == nil || obj.Pkg().Path() != "sync/atomic" || !atomic64[obj.Name()] {
		return
	}
	offset, path, outer, fromSlice, ok := fieldOffset32(common.Args[0])
	if !ok || offset%8 == 0 || (!fromSlice && c.shifted32(outer)) || !c.buildsFor32(instr.Pos()) {
		return
	}
	if file := c.pass.Fset.Position(instr.Pos()).Filename; !c.cfg.IncludeTests && strings.HasSuffix(file, "_test.go") {
		return
	}
	// Two struct types without a name can look the same.
	key := fmt.Sprint(types.TypeString(outer, nil), " ", firstField(outer))
	c.misaligned[key] = append(c.misaligned[key], atomicUse{fn, instr.Pos(), obj.Name(), outer, path, offset, hasConstantCondition(instr)})
}

// otherConstant is the assumption about a call for which hasConstantCondition is true.
const otherConstant = "The constant condition around the call has the same result in a 32-bit build."

// hasConstantCondition reports whether instr runs only for one result of a condition that is constant in this build, such as
// bits.UintSize == 64, or of several ones with ||. In a 32-bit build, it possibly never runs.
func hasConstantCondition(instr ssa.Instruction) bool {
	isConst := func(v ssa.Value) bool { _, ok := v.(*ssa.Const); return ok }
	isOther := func(pred *ssa.BasicBlock) bool {
		branch, ok := pred.Instrs[len(pred.Instrs)-1].(*ssa.If)
		if !ok || pred.Succs[0] == pred.Succs[1] {
			return true
		}
		compare, ok := branch.Cond.(*ssa.BinOp) // a case of a switch statement
		return !isConst(branch.Cond) && !(ok && isConst(compare.X) && isConst(compare.Y))
	}
	for b := instr.Block(); b != nil; b = b.Idom() {
		if len(b.Preds) > 0 && !slices.ContainsFunc(b.Preds, isOther) {
			return true
		}
	}
	closure := engine.ClosureOf(instr.Parent())
	return closure != nil && hasConstantCondition(closure)
}

// firstField returns the position of the first field of a struct type.
func firstField(t types.Type) token.Pos {
	if st, ok := t.Underlying().(*types.Struct); ok && st.NumFields() > 0 {
		return st.Field(0).Pos()
	}
	return token.NoPos
}

// atomicUse is a call of a 64-bit atomic function for a field that is not
// aligned on a 32-bit platform.
type atomicUse struct {
	fn     *ssa.Function
	pos    token.Pos
	op     string // the name of the function of sync/atomic
	outer  types.Type
	path   string // of the field
	offset int64
	// guarded is the result of hasConstantCondition.
	guarded bool
}

// maxOtherUses is the largest number of other calls that a finding shows.
const maxOtherUses = 3

// emitMisaligned reports each struct that checkAtomicAlign found, at the first of
// its calls, or at the first one without a constant condition. The finding names the other fields with the same defect.
func (c *checker) emitMisaligned() {
	structs := slices.Collect(maps.Values(c.misaligned))
	for _, uses := range structs {
		slices.SortFunc(uses, func(a, b atomicUse) int {
			if a.guarded != b.guarded {
				if a.guarded {
					return 1
				}
				return -1
			}
			return cmp.Compare(a.pos, b.pos)
		})
	}
	slices.SortFunc(structs, func(a, b []atomicUse) int { return cmp.Compare(a[0].pos, b[0].pos) })
	for _, uses := range structs {
		first := uses[0]
		calls := make(map[string]int) // for each field
		var otherFields []string
		var firstOfField, repeated []report.Evidence
		for _, u := range uses {
			calls[u.path]++
			evidence := report.Evidence{Pos: u.pos, Label: "atomic." + u.op + " also uses the field"}
			switch {
			case u.path == first.path && calls[u.path] > 1:
				repeated = append(repeated, evidence)
			case u.path != first.path && calls[u.path] == 1:
				evidence.Label = fmt.Sprintf("atomic.%s uses the field %s, at offset %d", u.op, u.path, u.offset)
				firstOfField = append(firstOfField, evidence)
				otherFields = append(otherFields, u.path)
			}
		}
		more := ""
		if n := calls[first.path] - 1; n > 0 {
			more = fmt.Sprintf(" (%d more 64-bit atomic calls use the field)", n)
		}
		advice := "make it the first field or use atomic.Int64 or atomic.Uint64"
		if n := len(otherFields); n > 0 {
			names := strings.Join(otherFields[:min(n, maxOtherUses)], ", ")
			if n > maxOtherUses {
				names = fmt.Sprintf("%s, and %d more", names, n-maxOtherUses)
			}
			more += "; the same is true for " + names
			advice = "put these fields first or use atomic.Int64 or atomic.Uint64"
		}
		evidence := append(firstOfField, repeated...)
		f := c.emitTitled(first.fn, report.RuleAtomicAlign32, first.pos, "", fmt.Sprintf(
			"atomic.%s on field %s, which is at offset %d on 32-bit platforms: the address is not 64-bit aligned and the call panics there%s; %s",
			first.op, first.path, first.offset, more, advice), evidence[:min(len(evidence), maxOtherUses)]...)
		if f != nil {
			f.Field = first.field()
			if first.guarded {
				f.Assume(otherConstant)
			}
		}
	}
}

// field names the field, or returns nil if the path goes through an array, or if the struct type has no name in its package.
func (u atomicUse) field() *report.StructField {
	named, ok := types.Unalias(u.outer).(*types.Named)
	if !ok || named.TypeArgs().Len() > 0 || named.Obj().Parent() != named.Obj().Pkg().Scope() || strings.Contains(u.path, "[") {
		return nil
	}
	return &report.StructField{Package: named.Obj().Pkg().Path(), Type: named.Obj().Name(), Path: strings.Split(u.path, ".")[1:]}
}

// fieldOffset32 returns the offset of the memory that addr points to,
// measured on a 32-bit platform from the start of the outermost struct
// or array that the code shows, the path of the field, the type of that
// struct or array element, and whether the address comes from a slice element.
//
// It fails if addr is not inside a struct: Go aligns variables and
// allocations. It also fails if the offset modulo 8 depends on a value
// that is not constant.
func fieldOffset32(addr ssa.Value) (offset int64, path string, outer types.Type, fromSlice, ok bool) {
	inStruct := false
	for cur := addr; ; {
		switch x := cur.(type) {
		case *ssa.ChangeType:
			cur = x.X // (*int64)(&s.counter), with a named counter type
		case *ssa.FieldAddr:
			outer = pointee(x.X.Type())
			st, isStruct := outer.Underlying().(*types.Struct)
			if !isStruct || !engine.Sized(outer) {
				return 0, "", nil, false, false // a type parameter has no layout
			}
			offset += fieldOffsets(sizes32, st)[x.Field]
			path = join(st.Field(x.Field).Name(), path)
			if _, nested := x.X.(*ssa.FieldAddr); !nested {
				if named, isNamed := types.Unalias(outer).(*types.Named); isNamed {
					path = join(named.Obj().Name(), path)
				}
			}
			inStruct = true
			cur = x.X
		case *ssa.IndexAddr:
			elem := pointee(x.Type())
			if !engine.Sized(elem) {
				return 0, "", nil, false, false
			}
			// The element starts at a multiple of the element size. In
			// an array, a constant index gives the exact place. A
			// slice can start anywhere in its array.
			size := sizes32.Sizeof(elem)
			isArray := arrayOf(pointee(x.X.Type())) != nil
			idx, isConst := x.Index.(*ssa.Const)
			switch {
			case isArray && isConst:
				offset += idx.Int64() * size
				path = join(fmt.Sprintf("[%d]", idx.Int64()), path)
			case size%8 != 0:
				return 0, "", nil, false, false
			case isArray:
				path = join("[i]", path)
			}
			if !isArray {
				return offset, path, outer, true, inStruct // the allocation is aligned
			}
			cur = x.X // the array can be a field itself
		default:
			return offset, path, outer, false, inStruct
		}
	}
}

// shifted32 reports whether a struct of the package contains a value of
// type t at an offset that is not a multiple of 8 on 32-bit platforms.
func (c *checker) shifted32(t types.Type) bool {
	if c.shifted == nil {
		c.shifted = shiftedTypes(c.pass.Pkg.Scope())
	}
	return c.shifted.At(t) != nil
}

// shiftedTypes returns the types for which shifted32 is true. The values of
// the map have no meaning.
func shiftedTypes(scope *types.Scope) *typeutil.Map {
	shifted := new(typeutil.Map)
	var walk func(t types.Type, base int64)
	walk = func(t types.Type, base int64) {
		if !engine.Sized(t) {
			return
		}
		if base%8 != 0 {
			shifted.Set(t, true)
		}
		switch u := t.Underlying().(type) {
		case *types.Struct:
			for i, offset := range fieldOffsets(sizes32, u) {
				walk(u.Field(i).Type(), base+offset)
			}
		case *types.Array:
			if u.Len() == 0 {
				return
			}
			elem := u.Elem()
			walk(elem, base)
			if u.Len() > 1 && engine.Sized(elem) {
				walk(elem, base+sizes32.Sizeof(elem))
			}
		}
	}
	for _, name := range scope.Names() {
		obj, ok := scope.Lookup(name).(*types.TypeName)
		if !ok {
			continue
		}
		if _, ok := obj.Type().Underlying().(*types.Struct); !ok {
			continue
		}
		walk(obj.Type(), 0)
	}
	return shifted
}

// buildsFor32 reports whether the file at pos is part of the build for a
// 32-bit platform. It reads each file at most once.
func (c *checker) buildsFor32(pos token.Pos) bool {
	// A comment //line can name a file that is not in the build. Only the code that cgo makes, in a file without the
	// extension .go, has the build constraint in the file of the comment.
	file := c.pass.Fset.PositionFor(pos, false).Filename
	if !strings.HasSuffix(file, ".go") {
		file = c.pass.Fset.Position(pos).Filename
	}
	builds, known := c.for32[file]
	if !known {
		builds = fileBuildsFor32(file, c.pass.ReadFile)
		c.for32[file] = builds
	}
	return builds
}

func fileBuildsFor32(file string, readFile func(string) ([]byte, error)) bool {
	text, err := readFile(file)
	if err != nil {
		return true // not known
	}
	dir, name := filepath.Split(file)
	ctx := build.Default
	ctx.OpenFile = func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(text)), nil }
	matches := func(arch string) bool {
		ctx.GOARCH = arch
		ok, err := ctx.MatchFile(dir, name)
		return ok && err == nil
	}
	if !matches(build.Default.GOARCH) {
		// The user selects the file with a tag. Suppose that the build has all the tags in the file.
		ctx.BuildTags = buildTags(text)
		if !matches(build.Default.GOARCH) {
			return true // for example, a file for the builds without a tag
		}
	}
	return slices.ContainsFunc([]string{"386", "arm", "mips", "mipsle"}, matches)
}

// buildTags returns the tags in the build constraint of a Go file with this text, without the names of architectures.
func buildTags(text []byte) (tags []string) {
	f, err := parser.ParseFile(token.NewFileSet(), "", text, parser.PackageClauseOnly|parser.ParseComments)
	if err != nil {
		return nil
	}
	for _, group := range f.Comments {
		for _, comment := range group.List {
			if !constraint.IsGoBuild(comment.Text) {
				continue
			}
			if expr, err := constraint.Parse(comment.Text); err == nil {
				expr.Eval(func(tag string) bool {
					if types.SizesFor("gc", tag) == nil {
						tags = append(tags, tag)
					}
					return true
				})
			}
		}
	}
	return tags
}
