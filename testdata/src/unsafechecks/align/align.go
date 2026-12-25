// Package align holds fixtures for the unsafe-align rule.
package align

import "unsafe"

type small struct{ a uint16 }

type big struct {
	a uint16
	b uint64
}

type header struct {
	kind uint32
	size uint32
}

type packet struct {
	hdr  header
	body [8]byte
}

// ---- True positives: the function makes the object, and accesses
// memory after its end.

func LocalLarger() big {
	var v small
	return *(*big)(unsafe.Pointer(&v)) // want `cast from \*small to \*big: the code uses 16 bytes at this address, but the object has only 2`
}

func LocalStore() [4]byte {
	var b [4]byte
	*(*uint64)(unsafe.Pointer(&b)) = 1 // want `uses 8 bytes at this address, but the object has only 4`
	return b
}

func LocalField() uint64 {
	var v header
	return (*packet)(unsafe.Pointer(&v)).sum() + (*big)(unsafe.Pointer(&v)).b // want `cast from \*header to \*big: the code uses 16 bytes at this address, but the object has only 8`
}

func (p *packet) sum() uint64 { return uint64(p.body[0]) }

func LocalElement() byte {
	var b [4]byte
	return (*[8]byte)(unsafe.Pointer(&b))[6] // want `uses 7 bytes at this address, but the object has only 4`
}

func LocalTail() uint32 {
	var b [8]byte
	return *(*uint32)(unsafe.Pointer(&b[6])) // want `uses 4 bytes at this address, but the object has only 2`
}

// The capacity of the result is a random number.
func StringAsSlice(s string) []byte {
	return *(*[]byte)(unsafe.Pointer(&s)) // want `cast from \*string to \*\[\]byte: the code uses 24 bytes at this address, but the object has only 16`
}

func LocalData() uint64 {
	b := make([]byte, 4)
	return *(*uint64)(unsafe.Pointer(unsafe.SliceData(b))) // want `uses 8 bytes at this address, but the object has only 4`
}

func LocalPointer() *int {
	var b [8]byte
	return *(**int)(unsafe.Pointer(&b)) // want `alignment 1\) to \*\*int \(alignment 8\): the address may not be aligned`
}

// ---- False-positive traps: the function makes the object.

// The memory after a field belongs to the object too.
func AcrossFields() uint64 {
	var h struct{ a, b, c uint32 }
	return *(*uint64)(unsafe.Pointer(&h.b))
}

// The code can use the capacity of a slice.
func Capacity() uint64 {
	b := make([]byte, 0, 16)
	b = b[:1]
	return *(*uint64)(unsafe.Pointer(&b[0]))
}

// The cast reads nothing. A system call gets the real size.
func PassedOn(call func(*packet, uintptr)) {
	var h header
	call((*packet)(unsafe.Pointer(&h)), unsafe.Sizeof(h))
}

// The old and the new way to make a slice of the real length.
func SlicedLocal() []byte {
	var b [4]byte
	return (*[1 << 10]byte)(unsafe.Pointer(&b))[:4:4]
}

func UnsafeSlice() []uint64 {
	var b [4]byte
	return unsafe.Slice((*uint64)(unsafe.Pointer(&b)), len(b)/8)
}

// Only the part that exists is used.
func CommonPart() uint32 {
	var h header
	return (*packet)(unsafe.Pointer(&h)).hdr.size
}

// Code for another word size.
func WordSize() uint64 {
	var v uintptr
	if unsafe.Sizeof(v) == 4 {
		return uint64((*[4]uint32)(unsafe.Pointer(&v))[3])
	}
	return *(*uint64)(unsafe.Pointer(&v))
}

// A type without pointers needs no alignment.
func LocalUnaligned() uint64 {
	var b [9]byte
	return *(*uint64)(unsafe.Pointer(&b[1]))
}

// ---- False-positive traps: the object comes from elsewhere. Its static
// type does not tell its size, and a caller can guarantee the length.

// A common part after a field without a size, as in package runtime.
type special struct{ next *special }

type finalizer struct {
	_ [0]func()
	special
	fn func()
}

func FullSpecial(s *special) *finalizer {
	return (*finalizer)(unsafe.Pointer(s))
}

// An opaque handle.
type handle struct{}

func Open(h *handle) uint64 {
	return *(*uint64)(unsafe.Pointer(h))
}

// A symbol of the linker: the type is a placeholder.
var symbol byte

func Symbol() uint64 {
	return *(*uint64)(unsafe.Pointer(&symbol))
}

func Larger(p *small) *big {
	return (*big)(unsafe.Pointer(p))
}

func Wider(p *uint32) *uint64 {
	return (*uint64)(unsafe.Pointer(p))
}

func Stricter(p *[8]byte) *uint64 {
	return (*uint64)(unsafe.Pointer(p))
}

func ShortArray(p *[4]byte) *uint64 {
	return (*uint64)(unsafe.Pointer(p))
}

func Bytes(b []byte) uint64 {
	return *(*uint64)(unsafe.Pointer(&b[0]))
}

func ArrayTail(p *[8]byte) *uint32 {
	return (*uint32)(unsafe.Pointer(&p[6]))
}

func StringHeaderAsSlice(s *string) *[]byte {
	return (*[]byte)(unsafe.Pointer(s))
}

// ---- More false-positive traps.

// Same size and alignment.
func Same(p *uint64) *int64 {
	return (*int64)(unsafe.Pointer(p))
}

func Float(p *float64) *uint64 {
	return (*uint64)(unsafe.Pointer(p))
}

// Smaller.
func Narrow(p *uint64) *uint32 {
	return (*uint32)(unsafe.Pointer(p))
}

func AsBytes(p *uint64) *[8]byte {
	return (*[8]byte)(unsafe.Pointer(p))
}

// A struct pointer to the type of its first field, and back.
func First(p *packet) *header {
	return (*header)(unsafe.Pointer(p))
}

func Container(p *packet) *packet {
	h := &p.hdr
	return (*packet)(unsafe.Pointer(h))
}

// A length check before the cast.
func Checked(b []byte) uint64 {
	if len(b) < 8 {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(&b[0]))
}

func BoundsHint(b []byte) uint64 {
	_ = b[7]
	return *(*uint64)(unsafe.Pointer(&b[0]))
}

func Resliced(b []byte, off int) uint32 {
	b = b[off : off+4]
	return *(*uint32)(unsafe.Pointer(&b[0]))
}

// An explicit alignment check.
func Aligned(p *[8]byte) uint64 {
	if uintptr(unsafe.Pointer(p))%unsafe.Alignof(uint64(0)) != 0 {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(p))
}

// The old form of unsafe.Slice: a large array that is sliced at once.
func OldSlice(p *uint32, n int) []uint32 {
	return (*[1 << 28]uint32)(unsafe.Pointer(p))[:n:n]
}

// After pointer arithmetic the rest of the object is not known.
func Offset(p *packet) *uint64 {
	return (*uint64)(unsafe.Add(unsafe.Pointer(p), 8))
}

// A type parameter has no known size.
func Generic[T any](p *uint64) *T {
	return (*T)(unsafe.Pointer(p))
}

// The slice header and the legacy header type have the same layout.
type sliceHeader struct {
	data unsafe.Pointer
	len  int
	cap  int
}

func Header(b *[]byte) *sliceHeader {
	return (*sliceHeader)(unsafe.Pointer(b))
}

// The common part of a family of types, and a full type that starts
// with it. The cast from the common part to the full type is silent:
// the object was made as the full type.
type common struct {
	kind int
	size int
}

type full struct {
	common
	name string
}

type commonBox struct{ h common }

func Down(h *common) *full {
	return (*full)(unsafe.Pointer(h))
}

func DownWrapped(w *commonBox) *full {
	return (*full)(unsafe.Pointer(w))
}

// The first field of the full type is not the source type.
type lookalike struct {
	kind int
	size int
}

func NotHeader(o *lookalike) *full {
	return (*full)(unsafe.Pointer(o))
}

// ---- Buffers: the first three are true positives. For the others, the
// function does not see the length of the memory.

// The function made the buffer, and it is too short.
func ShortMake() uint64 {
	b := make([]byte, 4)
	return *(*uint64)(unsafe.Pointer(&b[0])) // want `the code uses 8 bytes at this address, but the object has only 4`
}

func ShortTail() uint32 {
	b := make([]byte, 8)
	return *(*uint32)(unsafe.Pointer(&b[6])) // want `the code uses 4 bytes at this address, but the object has only 2`
}

func ShortArraySlice() uint64 {
	var a [4]byte
	b := a[:]
	return *(*uint64)(unsafe.Pointer(&b[0])) // want `the code uses 8 bytes at this address, but the object has only 4`
}

// The capacity can be larger than the length.
func Cut(b []byte) uint64 {
	b = b[:1]
	return *(*uint64)(unsafe.Pointer(&b[0]))
}

// A check of another slice says nothing, but the caller can know.
func OtherSlice(b, c []byte) uint64 {
	if len(c) < 8 {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(&b[0]))
}

// The length can be a multiple of 8 by contract.
func NotEmpty(b []byte) uint64 {
	if len(b) == 0 {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(&b[0]))
}

// A bound that is too small.
func SmallBound(b []byte) uint64 {
	if len(b) < 4 {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(&b[0]))
}

// The cast is on the side of the branch where the slice is short.
func WrongSide(b []byte) uint64 {
	if len(b) < 8 {
		return *(*uint64)(unsafe.Pointer(&b[0]))
	}
	return 0
}

// The check comes after the cast.
func Late(b []byte) uint64 {
	v := *(*uint64)(unsafe.Pointer(&b[0]))
	if len(b) < 8 {
		return 0
	}
	return v
}

func LateAlign(p *[8]byte) uint64 {
	v := *(*uint64)(unsafe.Pointer(p))
	if uintptr(unsafe.Pointer(p))%8 != 0 {
		return 0
	}
	return v
}

// unsafe.SliceData and unsafe.StringData give the first element.
func Data(b []byte) uint64 {
	return *(*uint64)(unsafe.Pointer(unsafe.SliceData(b)))
}

func StringData(s string) uint64 {
	return *(*uint64)(unsafe.Pointer(unsafe.StringData(s)))
}

// A small array that the code does not slice is not the unsafe.Slice
// idiom.
func GrowArray(p *[4]byte) *[8]byte {
	return (*[8]byte)(unsafe.Pointer(p))
}

// A type that is smaller than the common part.
type kindOnly struct{ kind int }

func NotWholeHeader(k *kindOnly) *full {
	return (*full)(unsafe.Pointer(k))
}

// ---- Buffers: false-positive traps.

// The function made the buffer with enough bytes.
func Made(v uint64) []byte {
	b := make([]byte, 8)
	*(*uint64)(unsafe.Pointer(&b[0])) = v
	return b
}

func MadeSized() *big {
	b := make([]byte, unsafe.Sizeof(big{}))
	return (*big)(unsafe.Pointer(&b[0]))
}

// The length is computed: the analysis cannot repeat the arithmetic.
func MadeVariable(n int) *big {
	b := make([]byte, n+16)
	return (*big)(unsafe.Pointer(&b[0]))
}

func ArraySlice() uint64 {
	var a [64]byte
	b := a[:]
	return *(*uint64)(unsafe.Pointer(&b[8]))
}

// Each form of a length check.
func CheckedData(b []byte) uint64 {
	if len(b) < 8 {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(unsafe.SliceData(b)))
}

func CheckedString(s string) uint64 {
	if len(s) >= 8 {
		return *(*uint64)(unsafe.Pointer(unsafe.StringData(s)))
	}
	return 0
}

func CheckedExact(b []byte) uint64 {
	if len(b) != 8 {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(&b[0]))
}

func CheckedReversed(b []byte) uint64 {
	if 8 > len(b) {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(&b[0]))
}

func CheckedSize(b []byte) *big {
	if uintptr(len(b)) < unsafe.Sizeof(big{}) {
		return nil
	}
	return (*big)(unsafe.Pointer(&b[0]))
}

func CheckedLoop(b []byte) (sum uint64) {
	for i := 0; i+8 <= len(b); i += 8 {
		sum += *(*uint64)(unsafe.Pointer(&b[i]))
	}
	return sum
}

func CheckedTail(b []byte, off int) uint64 {
	if len(b) < off+8 {
		return 0
	}
	rest := b[off:]
	return *(*uint64)(unsafe.Pointer(&rest[0]))
}

func CheckedGeneric[S ~[]byte](b S) uint64 {
	if len(b) < 8 {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(&b[0]))
}

// A *byte of unknown origin points into a buffer that only the caller
// knows.
func FromPointer(p *byte, n int) uint64 {
	if n < 8 {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(p))
}

// ---- Origins: false-positive traps.

// The pointer was cast from a larger type before.
func RoundTrip(q *uint64) *uint64 {
	p := (*byte)(unsafe.Pointer(q))
	return (*uint64)(unsafe.Pointer(p))
}

// The first field of the first field has the address of the struct.
type wrap struct{ in packet }

func Outermost(w *wrap) *wrap {
	return (*wrap)(unsafe.Pointer(&w.in.hdr.kind))
}

// A struct that starts with a number.
type counted struct {
	n    uint32
	rest [12]byte
}

func ContainerOfNumber(c *counted) *counted {
	return (*counted)(unsafe.Pointer(&c.n))
}

// A byte array at an aligned offset of an aligned struct.
type boxed struct {
	n   uint64
	buf [8]byte
}

func AlignedField(x *boxed) uint64 {
	return *(*uint64)(unsafe.Pointer(&x.buf))
}

func AlignedElement(x *boxed) uint32 {
	return *(*uint32)(unsafe.Pointer(&x.buf[4]))
}

// The same array at an odd offset. A uint64 has no pointers.
type packed struct {
	tag byte
	buf [8]byte
}

func OddField(x *packed) uint64 {
	return *(*uint64)(unsafe.Pointer(&x.buf))
}

// An alignment check on a converted address.
func AlignedInt(p *[8]byte) uint64 {
	if int(uintptr(unsafe.Pointer(p)))%8 != 0 {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(p))
}

// A small array that is sliced at once is the unsafe.Slice idiom.
func SmallSlice(p *uint32, n int) []uint32 {
	return (*[8]uint32)(unsafe.Pointer(p))[:n:n]
}

// The buffer is a field: each use reads the field again.
type message struct {
	kind int
	data []byte
}

func FieldChecked(m *message) uint64 {
	if len(m.data) < 8 {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(&m.data[0]))
}

func ValueFieldChecked(ms []message) (sum uint64) {
	for _, m := range ms {
		for i := 0; i+8 <= len(m.data); i += 8 {
			sum += *(*uint64)(unsafe.Pointer(&m.data[i]))
		}
	}
	return sum
}

func FieldUnchecked(m, other *message) uint64 {
	if len(other.data) < 8 {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(&m.data[0]))
}

// Mapped memory has the type of a huge array.
type mapping struct {
	data *[1 << 40]byte
	page int
}

func (m *mapping) Page(id int) *big {
	return (*big)(unsafe.Pointer(&m.data[id*m.page]))
}

// --- unsafe.Slice and unsafe.String bounds checks ---

func UnsafeSliceOutOfBounds() []byte {
	var x int32
	return unsafe.Slice((*byte)(unsafe.Pointer(&x)), 8) // want `unsafe\.Slice with length 8 requires 8 bytes, but the object has only 4`
}

func UnsafeSliceAfterAddOutOfBounds() []byte {
	var buf [4]byte
	p := (*byte)(unsafe.Add(unsafe.Pointer(&buf[0]), 2))
	return unsafe.Slice(p, 4) // want `unsafe\.Slice with length 4 requires 4 bytes, but the object has only 2`
}

func UnsafeStringOutOfBounds() string {
	var buf [4]byte
	return unsafe.String(&buf[0], 8) // want `unsafe\.String with length 8 requires 8 bytes, but the object has only 4`
}

func UnsafeSliceInBounds() []byte {
	var x int64
	return unsafe.Slice((*byte)(unsafe.Pointer(&x)), 8)
}

func UnsafeStringInBounds() string {
	var buf [4]byte
	return unsafe.String(&buf[0], 4)
}

func UnsafeSliceZeroLen() []byte {
	var x int32
	return unsafe.Slice((*byte)(unsafe.Pointer(&x)), 0)
}

func UnsafeSliceFromParamSafe(p *byte) []byte {
	return unsafe.Slice(p, 16)
}

func UnsafeSliceZeroSizeElemSafe() []struct{} {
	var x struct{}
	return unsafe.Slice(&x, 100)
}

func UnsafeSliceOverflow() []*int {
	var x *int
	return unsafe.Slice(&x, 1<<62) // want `unsafe\.Slice with length .* overflows the object size`
}

func UnsafeSliceMisalignedAfterAdd() []*int {
	var buf [32]byte
	p := (**int)(unsafe.Add(unsafe.Pointer(&buf[0]), 1)) // want `cast from \*byte \(alignment 1\) to \*\*int \(alignment 8\): the address may not be aligned for the new type`
	return unsafe.Slice(p, 1)
}

func UnsafeAddNegativeOffsetSafe() []byte {
	var buf [16]byte
	p := (*byte)(unsafe.Add(unsafe.Pointer(&buf[8]), -8))
	return unsafe.Slice(p, 16)
}

func UnsafeAddVariableOffsetSafe(i int) []byte {
	var buf [16]byte
	p := (*byte)(unsafe.Add(unsafe.Pointer(&buf[8]), i))
	return unsafe.Slice(p, 16)
}

func UnsafeAddChainedAlignedSafe() []*int {
	var arr [4]*int
	p := (**int)(unsafe.Add(unsafe.Add(unsafe.Pointer(&arr[0]), 4), 4))
	return unsafe.Slice(p, 1)
}

func UnsafeAddPastEndNoAccessSafe() *int16 {
	var x int32
	p := unsafe.Add(unsafe.Pointer(&x), 8)
	return (*int16)(p)
}

func UnsafeSliceNonConstLenSafe(n int) []byte {
	var buf [4]byte
	return unsafe.Slice(&buf[0], n)
}

func UnsafeSliceAlignCheckedSafe() []*int {
	var buf [32]byte
	p := unsafe.Add(unsafe.Pointer(&buf[0]), 1)
	if uintptr(p)%8 != 0 {
		return nil
	}
	return unsafe.Slice((**int)(p), 1)
}

func UnsafeSliceDeadNegativeLenSafe() []byte {
	var buf [4]byte
	n := -1
	if n >= 0 {
		return unsafe.Slice(&buf[0], n)
	}
	return nil
}

// ---- unsafe.StringData on string constants.

func StringDataSlicePastEnd() []byte {
	return unsafe.Slice(unsafe.StringData("abc"), 10) // want `unsafe\.Slice with length 10 requires 10 bytes, but the object has only 3`
}

func StringDataStringPastEnd() string {
	return unsafe.String(unsafe.StringData("abc"), 10) // want `unsafe\.String with length 10 requires 10 bytes, but the object has only 3`
}

func StringDataCastPastEnd() uint64 {
	return *(*uint64)(unsafe.Pointer(unsafe.StringData("abc"))) // want `cast from \*byte to \*uint64: the code uses 8 bytes at this address, but the object has only 3`
}

func StringDataAddPastEnd() []byte {
	p := (*byte)(unsafe.Add(unsafe.Pointer(unsafe.StringData("abcd")), 2))
	return unsafe.Slice(p, 4) // want `unsafe\.Slice with length 4 requires 4 bytes, but the object has only 2`
}

func StringDataExactSafe() []byte {
	return unsafe.Slice(unsafe.StringData("abc"), 3)
}

func StringDataSmallerSafe() string {
	return unsafe.String(unsafe.StringData("abc"), 2)
}

func StringDataNonConstSafe(s string) []byte {
	return unsafe.Slice(unsafe.StringData(s), 10)
}

func StringDataEmptyZeroSafe() []byte {
	return unsafe.Slice(unsafe.StringData(""), 0)
}

func StringDataUTF8ExactBytesSafe() []byte {
	return unsafe.Slice(unsafe.StringData("héllo"), 6)
}

func StringDataPhiSafe(c bool) []byte {
	s := "ab"
	if c {
		s = "abcdefgh"
	}
	return unsafe.Slice(unsafe.StringData(s), 4)
}
