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

// ---- True positives.

func Larger(p *small) *big {
	return (*big)(unsafe.Pointer(p)) // want `cast from \*small \(2 bytes\) to \*big \(16 bytes\): the new type is larger than the object`
}

func Wider(p *uint32) *uint64 {
	return (*uint64)(unsafe.Pointer(p)) // want `cast from \*uint32 \(4 bytes\) to \*uint64 \(8 bytes\)`
}

func Stricter(p *[8]byte) *uint64 {
	return (*uint64)(unsafe.Pointer(p)) // want `cast from \*\[8\]byte \(alignment 1\) to \*uint64 \(alignment 8\): the address may not be aligned`
}

func ShortArray(p *[4]byte) *uint64 {
	return (*uint64)(unsafe.Pointer(p)) // want `cast from \*\[4\]byte \(4 bytes\) to \*uint64 \(8 bytes\)`
}

func Bytes(b []byte) uint64 {
	return *(*uint64)(unsafe.Pointer(&b[0])) // want `cast from \*byte to \*uint64 reads 8 bytes from a slice element of 1 bytes without a length check`
}

func ArrayTail(p *[8]byte) *uint32 {
	return (*uint32)(unsafe.Pointer(&p[6])) // want `cast from \*byte \(2 bytes\) to \*uint32 \(4 bytes\)`
}

func StringHeaderAsSlice(s *string) *[]byte {
	return (*[]byte)(unsafe.Pointer(s)) // want `cast from \*string \(16 bytes\) to \*\[\]byte \(24 bytes\)`
}

// ---- False-positive traps.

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
	return (*full)(unsafe.Pointer(o)) // want `the new type is larger than the object`
}

// ---- Buffers: true positives.

// The function made the buffer, and it is too short.
func ShortMake() uint64 {
	b := make([]byte, 4)
	return *(*uint64)(unsafe.Pointer(&b[0])) // want `cast from \*byte to \*uint64 reads 8 bytes, but the buffer has only 4 bytes from this address`
}

func ShortTail() uint32 {
	b := make([]byte, 8)
	return *(*uint32)(unsafe.Pointer(&b[6])) // want `reads 4 bytes, but the buffer has only 2 bytes`
}

func ShortArraySlice() uint64 {
	var a [4]byte
	b := a[:]
	return *(*uint64)(unsafe.Pointer(&b[0])) // want `reads 8 bytes, but the buffer has only 4 bytes`
}

// A slice expression with constant bounds gives the length.
func Cut(b []byte) uint64 {
	b = b[:1]
	return *(*uint64)(unsafe.Pointer(&b[0])) // want `reads 8 bytes, but the buffer has only 1 bytes`
}

// A check of another slice says nothing.
func OtherSlice(b, c []byte) uint64 {
	if len(c) < 8 {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(&b[0])) // want `without a length check`
}

// "Not empty" is not enough for 8 bytes.
func NotEmpty(b []byte) uint64 {
	if len(b) == 0 {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(&b[0])) // want `without a length check`
}

// A bound that is too small.
func SmallBound(b []byte) uint64 {
	if len(b) < 4 {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(&b[0])) // want `without a length check`
}

// The cast is on the side of the branch where the slice is short.
func WrongSide(b []byte) uint64 {
	if len(b) < 8 {
		return *(*uint64)(unsafe.Pointer(&b[0])) // want `without a length check`
	}
	return 0
}

// The check comes after the cast.
func Late(b []byte) uint64 {
	v := *(*uint64)(unsafe.Pointer(&b[0])) // want `without a length check`
	if len(b) < 8 {
		return 0
	}
	return v
}

func LateAlign(p *[8]byte) uint64 {
	v := *(*uint64)(unsafe.Pointer(p)) // want `the address may not be aligned`
	if uintptr(unsafe.Pointer(p))%8 != 0 {
		return 0
	}
	return v
}

// unsafe.SliceData and unsafe.StringData give the first element.
func Data(b []byte) uint64 {
	return *(*uint64)(unsafe.Pointer(unsafe.SliceData(b))) // want `without a length check`
}

func StringData(s string) uint64 {
	return *(*uint64)(unsafe.Pointer(unsafe.StringData(s))) // want `without a length check`
}

// A small array that the code does not slice is not the unsafe.Slice
// idiom.
func GrowArray(p *[4]byte) *[8]byte {
	return (*[8]byte)(unsafe.Pointer(p)) // want `cast from \*\[4\]byte \(4 bytes\) to \*\[8\]byte \(8 bytes\)`
}

// A wrapper that is smaller than the common part.
type kindOnly struct{ kind int }

func NotWholeHeader(k *kindOnly) *full {
	return (*full)(unsafe.Pointer(k)) // want `the new type is larger than the object`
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

// The same array at an odd offset is not aligned.
type packed struct {
	tag byte
	buf [8]byte
}

func OddField(x *packed) uint64 {
	return *(*uint64)(unsafe.Pointer(&x.buf)) // want `cast from \*\[8\]byte \(alignment 1\) to \*uint64 \(alignment 8\)`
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
	return *(*uint64)(unsafe.Pointer(&m.data[0])) // want `without a length check`
}

// Mapped memory has the type of a huge array.
type mapping struct {
	data *[1 << 40]byte
	page int
}

func (m *mapping) Page(id int) *big {
	return (*big)(unsafe.Pointer(&m.data[id*m.page]))
}
