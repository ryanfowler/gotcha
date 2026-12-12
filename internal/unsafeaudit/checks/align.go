package checks

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/goguard/internal/report"
	"github.com/ryanfowler/goguard/internal/unsafeaudit/provenance"
)

// checkAlign implements unsafe-align: a cast (*T) -> unsafe.Pointer ->
// (*U) where U needs more bytes or a stricter alignment than the memory
// at the address gives. The sizes are those of the target platform of
// the analysis.
//
// The check only looks at the direct form (*U)(unsafe.Pointer(p)), and
// it reports only if it knows the memory behind p; see memoryAt.
func (c *checker) checkAlign(fn *ssa.Function, instr ssa.Instruction) {
	back, ok := instr.(*ssa.Convert)
	if !ok || !isUnsafePointer(back.X.Type()) {
		return
	}
	to := pointee(back.Type())
	fwd, ok := back.X.(*ssa.Convert)
	if !ok || to == nil || !sized(to) {
		return
	}
	from := pointee(fwd.X.Type())
	if from == nil || !sized(from) {
		return
	}
	sizes := c.pass.TypesSizes
	if isHeaderOf(from, to, sizes) || isSliceIdiom(back, to, from) {
		return
	}
	mem := c.memoryAt(fwd.X, 0)
	toSize, toAlign := sizes.Sizeof(to), sizes.Alignof(to)

	qual := types.RelativeTo(c.pass.Pkg)
	name := func(t types.Type) string { return types.TypeString(t, qual) }
	switch mem.kind {
	case memObject:
		switch {
		case toSize > mem.size:
			c.emit(fn, report.RuleUnsafeAlign, back.Pos(), fmt.Sprintf(
				"cast from *%s (%d bytes) to *%s (%d bytes): the new type is larger than the object",
				name(from), mem.size, name(to), toSize))
		case toAlign > mem.align && !hasAlignCheck(fn, back):
			c.emit(fn, report.RuleUnsafeAlign, back.Pos(), fmt.Sprintf(
				"cast from *%s (alignment %d) to *%s (alignment %d): the address may not be aligned for the new type",
				name(from), mem.align, name(to), toAlign))
		}
	case memBuffer:
		if toSize > mem.size {
			c.emit(fn, report.RuleUnsafeAlign, back.Pos(), fmt.Sprintf(
				"cast from *%s to *%s reads %d bytes, but the buffer has only %d bytes from this address",
				name(from), name(to), toSize, mem.size))
		}
	case memOpen:
		// A pointer into a slice of unknown length: the slice can be
		// long enough. The code must check the length first.
		need := int64(0)
		if mem.offset >= 0 {
			need = (mem.offset + toSize + mem.elemSize - 1) / mem.elemSize
		}
		if toSize > mem.elemSize && !lengthChecked(fn, back, mem.buffer, need) {
			c.emit(fn, report.RuleUnsafeAlign, back.Pos(), fmt.Sprintf(
				"cast from *%s to *%s reads %d bytes from a slice element of %d bytes without a length check",
				name(from), name(to), toSize, mem.elemSize))
		}
	}
}

// memKind says what the analysis knows about the memory at an address.
type memKind uint8

const (
	// memUnknown: nothing. The check stays silent.
	memUnknown memKind = iota
	// memObject: a variable, a field, or an array with a known size and
	// alignment.
	memObject
	// memBuffer: an element of a slice with a known length. The size is
	// known; the alignment is that of an allocation, which is enough
	// for every type.
	memBuffer
	// memOpen: an element of a slice or a string whose length the
	// analysis does not know.
	memOpen
)

// memory describes the memory at the address of a cast.
type memory struct {
	kind memKind
	// size is the number of bytes from the address to the end of the
	// object or the buffer. align is the alignment of the address.
	size, align int64
	// For memOpen: the slice or string, the size of its elements, and
	// the distance in bytes from its start to the address, or -1 if
	// the index is not constant.
	buffer   ssa.Value
	elemSize int64
	offset   int64
}

// maxCasts bounds the number of pointer casts that memoryAt follows.
const maxCasts = 4

// memoryAt describes the memory that the pointer p points to.
//
// The static type of a pointer says little: a *byte usually points into
// a buffer, and a *header can point to a larger struct. memoryAt looks
// at the instruction that made the pointer:
//
//   - the address of a variable, or a pointer of unknown origin, has
//     the size and alignment of its type;
//   - the address of a field also has the alignment that its offset in
//     the struct gives, and at offset 0 the size of the struct;
//   - the address of an array element has the rest of the array;
//   - the address of a slice element has the rest of the slice, if the
//     function made the slice with a constant length;
//   - a pointer that was cast from another pointer has the memory of
//     that pointer.
//
// For memory that Go does not manage, for C types, and for pointers
// that come from pointer arithmetic, the answer is memUnknown.
func (c *checker) memoryAt(p ssa.Value, casts int) memory {
	t := pointee(p.Type())
	if t == nil || !sized(t) || isCType(t) || c.prov.Of(p).Kind == provenance.ProvForeign {
		return memory{}
	}
	sizes := c.pass.TypesSizes
	switch x := p.(type) {
	case *ssa.FieldAddr:
		return c.fieldMemory(x)
	case *ssa.IndexAddr:
		return c.elementMemory(x)
	case *ssa.ChangeType:
		return c.memoryAt(x.X, casts)
	case *ssa.Convert:
		// (*T)(unsafe.Pointer(q)): the memory is that of q.
		inner, ok := x.X.(*ssa.Convert)
		if !ok || casts >= maxCasts || pointee(inner.X.Type()) == nil {
			return memory{} // pointer arithmetic, or an unknown unsafe.Pointer
		}
		return c.memoryAt(inner.X, casts+1)
	case *ssa.Call:
		if b, ok := x.Common().Value.(*ssa.Builtin); ok && (b.Name() == "SliceData" || b.Name() == "StringData") {
			return memory{kind: memOpen, buffer: x.Common().Args[0], elemSize: sizes.Sizeof(t), offset: 0}
		}
	case *ssa.Alloc:
		return memory{kind: memObject, size: sizes.Sizeof(t), align: sizes.Alignof(t)}
	}
	if sizes.Sizeof(t) == 1 {
		// A *byte of unknown origin points into a buffer that the
		// analysis does not see.
		return memory{}
	}
	return memory{kind: memObject, size: sizes.Sizeof(t), align: sizes.Alignof(t)}
}

// fieldMemory describes the memory at the address of a struct field.
func (c *checker) fieldMemory(fa *ssa.FieldAddr) memory {
	sizes := c.pass.TypesSizes
	field := pointee(fa.Type())
	mem := memory{kind: memObject, size: sizes.Sizeof(field), align: sizes.Alignof(field)}
	// Walk out to the outermost struct that the code shows.
	offset, outerAlign := int64(0), int64(1)
	for cur := fa; cur != nil; cur, _ = cur.X.(*ssa.FieldAddr) {
		outer := pointee(cur.X.Type())
		st, ok := outer.Underlying().(*types.Struct)
		if !ok || !sized(outer) || isCType(outer) {
			// cgo gives a C union the type of a byte array. Its real
			// alignment is not known.
			return memory{}
		}
		offset += fieldOffsets(sizes, st)[cur.Field]
		outerAlign = sizes.Alignof(outer)
		if offset == 0 {
			// The field has the address of the struct: the object at
			// this address is the struct.
			mem.size = max(mem.size, sizes.Sizeof(outer))
		}
	}
	mem.align = max(mem.align, alignAt(outerAlign, offset))
	return mem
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

// elementMemory describes the memory at the address of an element of
// an array or a slice.
func (c *checker) elementMemory(ia *ssa.IndexAddr) memory {
	sizes := c.pass.TypesSizes
	elemSize := sizes.Sizeof(pointee(ia.Type()))
	index := int64(-1) // not constant
	if idx, ok := ia.Index.(*ssa.Const); ok {
		index = idx.Int64()
	}
	if elemSize == 0 {
		return memory{}
	}

	if arr := arrayOf(pointee(ia.X.Type())); arr != nil {
		// An element of an array. An index that is not constant counts
		// as 0: the check then reports only a type that fits at no
		// index.
		// A huge array is not a real object: it is the type that code
		// gives to mapped memory, or the old form of unsafe.Slice.
		base := c.memoryAt(ia.X, maxCasts)
		if base.kind != memObject || arr.Len() >= hugeArray {
			return memory{}
		}
		mem := memory{kind: memObject, size: (arr.Len() - max(index, 0)) * elemSize, align: sizes.Alignof(arr.Elem())}
		if index >= 0 {
			mem.align = max(mem.align, alignAt(base.align, index*elemSize))
		}
		return mem
	}
	if sliceElem(ia.X.Type()) == nil {
		return memory{}
	}
	count, known, open := sliceLen(ia.X)
	switch {
	case known:
		return memory{kind: memBuffer, size: (count - max(index, 0)) * elemSize}
	case open:
		mem := memory{kind: memOpen, buffer: ia.X, elemSize: elemSize, offset: -1}
		if index >= 0 {
			mem.offset = index * elemSize
		}
		return mem
	}
	return memory{}
}

// arrayOf returns the array type that t is, or nil.
func arrayOf(t types.Type) *types.Array {
	if t == nil {
		return nil
	}
	arr, _ := t.Underlying().(*types.Array)
	return arr
}

// sliceLen returns the number of elements of a slice, if the function
// made the slice with a constant length:
//
//	make([]T, 16)    array[:]    array[2:10]    s[:8]
//
// open is true if the length is not known and nothing in the making of
// the slice checks it, as for a parameter. For a slice with a length
// that the program computes, such as make([]T, n) or s[i:j], both
// results are false: the bounds are checked when the program runs, and
// the analysis cannot repeat the arithmetic.
func sliceLen(s ssa.Value) (count int64, known, open bool) {
	constant := func(v ssa.Value, absent int64) (int64, bool) {
		if v == nil {
			return absent, absent >= 0
		}
		c, ok := v.(*ssa.Const)
		if !ok {
			return 0, false
		}
		return c.Int64(), true
	}
	switch x := s.(type) {
	case *ssa.MakeSlice:
		n, ok := constant(x.Len, -1)
		return n, ok, false
	case *ssa.Slice:
		total := int64(-1) // the length of the operand, if it is an array
		if arr := arrayOf(pointee(x.X.Type())); arr != nil {
			total = arr.Len()
		}
		if x.High == nil && total < 0 {
			return 0, false, true // s[i:]: as long as s
		}
		low, lowOK := constant(x.Low, 0)
		high, highOK := constant(x.High, total)
		return high - low, lowOK && highOK, false
	case *ssa.Call, *ssa.Phi, *ssa.Extract:
		// The result of a function, or one of several slices.
		return 0, false, false
	}
	return 0, false, true
}

// sliceElem returns the element type of a slice type, or of a type
// parameter whose types are all slices of one element type.
func sliceElem(t types.Type) types.Type {
	if s, ok := t.Underlying().(*types.Slice); ok {
		return s.Elem()
	}
	param, ok := types.Unalias(t).(*types.TypeParam)
	if !ok {
		return nil
	}
	iface, ok := param.Constraint().Underlying().(*types.Interface)
	if !ok {
		return nil
	}
	var elem types.Type
	for i := range iface.NumEmbeddeds() {
		terms := []*types.Term{types.NewTerm(false, iface.EmbeddedType(i))}
		if union, ok := iface.EmbeddedType(i).(*types.Union); ok {
			terms = terms[:0]
			for j := range union.Len() {
				terms = append(terms, union.Term(j))
			}
		}
		for _, term := range terms {
			s, ok := term.Type().Underlying().(*types.Slice)
			if !ok || (elem != nil && !types.Identical(elem, s.Elem())) {
				return nil
			}
			elem = s.Elem()
		}
	}
	return elem
}

// isHeaderOf reports whether a value of type to starts with a value of
// type from, as in
//
//	type header struct{ kind int }
//	type file struct{ header; name string }
//
// A cast from *header to *file is the usual way to get from the common
// part of a family of types to the full type, as package reflect does
// with its type descriptors. The object was made as the full type; the
// analysis cannot see that, and stays silent. The type from can also be
// a wrapper of the common part with the same size.
func isHeaderOf(from, to types.Type, sizes types.Sizes) bool {
	size := sizes.Sizeof(from)
	for _, prefix := range leading(to)[1:] {
		for _, head := range leading(from) {
			// Only a struct counts as a common part. Two types that
			// start with the same number have nothing in common.
			_, isStruct := head.Underlying().(*types.Struct)
			if isStruct && types.Identical(prefix, head) && sizes.Sizeof(head) == size {
				return true
			}
		}
	}
	return false
}

// leading returns t, the type of its first field, the type of the first
// field of that, and so on.
func leading(t types.Type) []types.Type {
	out := []types.Type{t}
	for {
		st, ok := t.Underlying().(*types.Struct)
		if !ok || st.NumFields() == 0 {
			return out
		}
		t = st.Field(0).Type()
		out = append(out, t)
	}
}

// hugeArray is the smallest array length that only makes sense as the
// old form of unsafe.Slice.
const hugeArray = 1 << 16

// isSliceIdiom reports whether the cast is the old form of
// unsafe.Slice:
//
//	(*[1 << 30]T)(unsafe.Pointer(p))[:n:n]
//
// The array type only gives the element type; the code slices the
// result to the real length. The cast counts if the array is huge, or
// if its only use is a slice expression.
func isSliceIdiom(cast *ssa.Convert, to, from types.Type) bool {
	arr, ok := to.Underlying().(*types.Array)
	if !ok {
		return false
	}
	elem := from
	if fromArr, ok := from.Underlying().(*types.Array); ok {
		elem = fromArr.Elem()
	}
	if !types.Identical(arr.Elem(), elem) {
		return false
	}
	if arr.Len() >= hugeArray {
		return true
	}
	uses := 0
	for _, ref := range *cast.Referrers() {
		switch ref.(type) {
		case *ssa.Slice:
			uses++
		case *ssa.DebugRef:
		default:
			return false
		}
	}
	return uses > 0
}

// lengthChecked reports whether the function checks, before the cast,
// that buffer has at least need elements. If need is 0, the number is
// not known, and every check of a lower bound counts. The checks are:
//
//   - a branch on len(buffer) or cap(buffer) that leads to the cast
//     only if the length is large enough;
//   - an index expression buffer[k] or a slice expression buffer[:k]
//     with a constant k, which panics if the buffer is shorter.
//
// A buffer that is a tail s[i:] of another slice also accepts a check
// of that slice.
func lengthChecked(fn *ssa.Function, cast ssa.Instruction, buffer ssa.Value, need int64) bool {
	// bases are the slices that buffer is a tail of. A check of one of
	// them says nothing exact about buffer.
	var bases []ssa.Value
	for s, ok := buffer.(*ssa.Slice); ok && s.High == nil; s, ok = s.X.(*ssa.Slice) {
		bases = append(bases, s.X)
	}
	// measures reports whether v is the buffer or one of its bases.
	// exact is true for the buffer itself.
	measures := func(v ssa.Value) (ok, exact bool) {
		if sameValue(v, buffer) {
			return true, true
		}
		return slices.ContainsFunc(bases, func(base ssa.Value) bool { return sameValue(v, base) }), false
	}
	enough := func(v ssa.Value, bound int64, exact bool) bool {
		ok, isBuffer := measures(v)
		return ok && (!exact || need == 0 || !isBuffer || bound >= need)
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.If:
				// The branch counts only if one of its sides always
				// leads to the cast.
				var taken bool
				switch {
				case b.Succs[0].Dominates(cast.Block()):
					taken = true
				case b.Succs[1].Dominates(cast.Block()):
					taken = false
				default:
					continue
				}
				isMeasured := func(v ssa.Value) bool {
					ok, _ := measures(v)
					return ok
				}
				if v, bound, exact := lowerBound(x.Cond, taken, isMeasured); v != nil && enough(v, bound, exact) {
					return true
				}
			case *ssa.IndexAddr:
				idx, isConst := x.Index.(*ssa.Const)
				if isConst && idx.Int64() > 0 && dominates(x, cast) && enough(x.X, idx.Int64()+1, true) {
					return true
				}
			case *ssa.Slice:
				high, isConst := x.High.(*ssa.Const)
				if isConst && dominates(x, cast) && enough(x.X, high.Int64(), true) {
					return true
				}
			}
		}
	}
	return false
}

// sameValue reports whether a and b are the same value by their form:
// one SSA value, or two reads of the same variable or field, as in
//
//	if len(m.Data) < 8 { return }
//	p := &m.Data[0]
//
// It does not look for a write between the two reads.
func sameValue(a, b ssa.Value) bool {
	if a == b {
		return true
	}
	switch x := a.(type) {
	case *ssa.UnOp:
		y, ok := b.(*ssa.UnOp)
		return ok && x.Op == token.MUL && y.Op == token.MUL && sameValue(x.X, y.X)
	case *ssa.FieldAddr:
		y, ok := b.(*ssa.FieldAddr)
		return ok && x.Field == y.Field && sameValue(x.X, y.X)
	case *ssa.Field:
		y, ok := b.(*ssa.Field)
		return ok && x.Field == y.Field && sameValue(x.X, y.X)
	}
	return false
}

// lowerBound reads a branch condition as a lower bound of the length of
// a slice for which isMeasured is true. taken says which side of the
// branch runs. It returns the slice that the condition measures, or
// nil if the condition gives no lower bound. exact is true if the
// bound is a known number of elements.
func lowerBound(cond ssa.Value, taken bool, isMeasured func(ssa.Value) bool) (measured ssa.Value, bound int64, exact bool) {
	cmp, ok := cond.(*ssa.BinOp)
	if !ok {
		return nil, 0, false
	}
	// lengthOf returns the slice whose length v is or contains.
	lengthOf := func(v ssa.Value) (s ssa.Value, direct bool) {
		for {
			conv, ok := v.(*ssa.Convert)
			if !ok {
				break
			}
			v = conv.X
		}
		isLen := func(v ssa.Value) ssa.Value {
			call, ok := v.(*ssa.Call)
			if !ok {
				return nil
			}
			b, ok := call.Common().Value.(*ssa.Builtin)
			if !ok || (b.Name() != "len" && b.Name() != "cap") {
				return nil
			}
			if arg := call.Common().Args[0]; isMeasured(arg) {
				return arg
			}
			return nil
		}
		if s := isLen(v); s != nil {
			return s, true
		}
		mentions(v, func(v ssa.Value) bool {
			s = isLen(v)
			return s != nil
		})
		return s, false
	}
	op, other := cmp.Op, cmp.Y
	measured, direct := lengthOf(cmp.X)
	if measured == nil {
		// The length is on the right: read the comparison from the
		// other side.
		if measured, direct = lengthOf(cmp.Y); measured == nil {
			return nil, 0, false
		}
		other = cmp.X
		op = map[token.Token]token.Token{
			token.LSS: token.GTR, token.GTR: token.LSS, token.LEQ: token.GEQ, token.GEQ: token.LEQ,
			token.EQL: token.EQL, token.NEQ: token.NEQ,
		}[op]
	}
	if !taken {
		op = map[token.Token]token.Token{
			token.LSS: token.GEQ, token.GEQ: token.LSS, token.GTR: token.LEQ, token.LEQ: token.GTR,
			token.EQL: token.NEQ, token.NEQ: token.EQL,
		}[op]
	}
	limit, isConst := other.(*ssa.Const)
	exact = direct && isConst
	if exact {
		bound = limit.Int64()
	}
	switch op {
	case token.GEQ, token.EQL:
		return measured, bound, exact
	case token.GTR:
		return measured, bound + 1, exact
	}
	return nil, 0, false // an upper bound, or "not equal"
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
			if !ok || !dominates(instr, cast) {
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
// outermost struct that the code shows.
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
	offset, path, ok := fieldOffset32(common.Args[0])
	if !ok || offset%8 == 0 {
		return
	}
	c.emit(fn, report.RuleAtomicAlign32, instr.Pos(), fmt.Sprintf(
		"atomic.%s on field %s, which is at offset %d on 32-bit platforms: the address is not 64-bit aligned and the call panics there; make it the first field or use atomic.Int64 or atomic.Uint64",
		obj.Name(), path, offset))
}

// fieldOffset32 returns the offset of the memory that addr points to,
// measured on a 32-bit platform from the start of the outermost struct
// or array that the code shows, and the path of the field.
//
// It fails if addr is not inside a struct: Go aligns variables and
// allocations. It also fails if the offset modulo 8 depends on a value
// that is not constant.
func fieldOffset32(addr ssa.Value) (offset int64, path string, ok bool) {
	inStruct := false
	for cur := addr; ; {
		switch x := cur.(type) {
		case *ssa.ChangeType:
			cur = x.X // (*int64)(&s.counter), with a named counter type
		case *ssa.FieldAddr:
			outer := pointee(x.X.Type())
			st, isStruct := outer.Underlying().(*types.Struct)
			if !isStruct || !sized(outer) {
				return 0, "", false // a type parameter has no layout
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
			if !sized(elem) {
				return 0, "", false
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
				return 0, "", false
			case isArray:
				path = join("[i]", path)
			}
			if !isArray {
				return offset, path, inStruct // the allocation is aligned
			}
			cur = x.X // the array can be a field itself
		default:
			return offset, path, inStruct
		}
	}
}
