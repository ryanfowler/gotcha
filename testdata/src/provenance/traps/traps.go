// Package traps holds valid uses of uintptr that the uintptr-safepoint
// rule must not report.
package traps

import (
	"reflect"
	"sync/atomic"
	"syscall"
	"unsafe"
)

type T struct {
	a int
	f int
}

func foo() {}

// Rule 3: pointer arithmetic in one expression.
func Field(p *T) *int {
	return (*int)(unsafe.Pointer(uintptr(unsafe.Pointer(p)) + unsafe.Offsetof(p.f)))
}

func Index(p *[8]int, i int) *int {
	return (*int)(unsafe.Pointer(uintptr(unsafe.Pointer(p)) + uintptr(i)*unsafe.Sizeof(p[0])))
}

func End(b []byte) unsafe.Pointer {
	return unsafe.Pointer(uintptr(unsafe.Pointer(&b[0])) + uintptr(len(b)))
}

func AlignDown(p unsafe.Pointer) unsafe.Pointer {
	return unsafe.Pointer(uintptr(p) &^ 7)
}

// The same in two statements, with nothing between them.
func TwoStatements(p *T) *int {
	u := uintptr(unsafe.Pointer(p)) + unsafe.Offsetof(p.f)
	return (*int)(unsafe.Pointer(u))
}

// unsafe.Add needs no uintptr at all.
func Add(p *T) *int {
	return (*int)(unsafe.Add(unsafe.Pointer(p), unsafe.Offsetof(p.f)))
}

// Rule 4: a uintptr in the argument list of a system call.
func Ioctl(fd, req uintptr, arg *T) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(unsafe.Pointer(arg)))
	if errno != 0 {
		return errno
	}
	return nil
}

// Rule 5: the result of reflect.Value.Pointer converted in the same
// expression.
func Reflect(v reflect.Value) unsafe.Pointer {
	return unsafe.Pointer(v.Pointer())
}

func ReflectAddr(v reflect.Value) *int {
	return (*int)(unsafe.Pointer(v.UnsafeAddr()))
}

// A call before the first conversion or after the second is harmless.
func Around(p *T) *int {
	foo()
	q := (*int)(unsafe.Pointer(uintptr(unsafe.Pointer(p)) + unsafe.Offsetof(p.f)))
	foo()
	return q
}

// Each iteration converts a new uintptr.
func Loop(ps []*T) int {
	sum := 0
	for _, p := range ps {
		sum += *(*int)(unsafe.Pointer(uintptr(unsafe.Pointer(p)) + unsafe.Offsetof(p.f)))
	}
	return sum
}

// A uintptr that is only compared or printed is never a pointer again.
func Compare(p, q *T) bool {
	a := uintptr(unsafe.Pointer(p))
	foo()
	return a < uintptr(unsafe.Pointer(q))
}

func Hash(p *T) uintptr {
	u := uintptr(unsafe.Pointer(p))
	foo()
	return u >> 3
}

// An address that was never a Go pointer: the result of mmap.
func Mmap(length uintptr) (unsafe.Pointer, error) {
	addr, _, errno := syscall.Syscall6(syscall.SYS_MMAP, 0, length, 3, 0x22, ^uintptr(0), 0)
	if errno != 0 {
		return nil, errno
	}
	foo()
	return unsafe.Pointer(addr), nil
}

// The bytes of a mapping are not in the memory of Go.
func MmapBytes(offsets []uintptr) error {
	mapping, err := syscall.Mmap(-1, 0, 4096, syscall.PROT_READ, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return err
	}
	base := uintptr(unsafe.Pointer(&mapping[0]))
	for _, offset := range offsets {
		foo()
		_ = *(*byte)(unsafe.Pointer(base + offset))
	}
	return syscall.Munmap(mapping)
}

// A uintptr parameter has no known origin.
func FromParam(addr uintptr) unsafe.Pointer {
	foo()
	return unsafe.Pointer(addr)
}

// A struct field that holds such an address.
type mapping struct {
	base uintptr
}

func (m *mapping) Init(addr uintptr) { m.base = addr }

func (m *mapping) At(off uintptr) unsafe.Pointer {
	return unsafe.Pointer(m.base + off)
}

// The difference of two addresses is an offset, not an address.
func Offset(p *T, q *T) *int {
	off := uintptr(unsafe.Pointer(&p.f)) - uintptr(unsafe.Pointer(p))
	foo()
	return (*int)(unsafe.Pointer(uintptr(unsafe.Pointer(q)) + off))
}

// Intrinsics and pure builtins are not safepoints.
func Intrinsic(p *T, n *int64, b []byte) *int {
	u := uintptr(unsafe.Pointer(p))
	u += uintptr(atomic.LoadInt64(n))
	u += uintptr(len(b))
	return (*int)(unsafe.Pointer(u))
}

// A call inside the expression of the two conversions. The compiler
// keeps the pointer alive until the expression is complete.
func offset() uintptr { return 8 }

func CallInExpr(p *T) *int {
	return (*int)(unsafe.Pointer(uintptr(unsafe.Pointer(p)) + offset()))
}

func ReflectInExpr(v reflect.Value) unsafe.Pointer {
	return unsafe.Pointer(v.Pointer() + offset())
}

// A variable that a closure changes has no known value.
func Captured(p *T) *T {
	u := uintptr(unsafe.Pointer(p))
	f := func() { u = 0 }
	f()
	return (*T)(unsafe.Pointer(u))
}

// An unsafe.Pointer of unknown origin can point outside the Go heap.
func FromUnsafe(p unsafe.Pointer) unsafe.Pointer {
	u := uintptr(p)
	foo()
	return unsafe.Pointer(u)
}

type region struct{ base unsafe.Pointer }

func (r *region) At(off uintptr) unsafe.Pointer {
	u := uintptr(r.base)
	foo()
	return unsafe.Pointer(u + off)
}

// A package variable never moves and is never freed.
var global T

func Static() *int {
	u := uintptr(unsafe.Pointer(&global))
	foo()
	return (*int)(unsafe.Pointer(u + unsafe.Offsetof(global.f)))
}

// A header that is a view of a real slice: the garbage collector sees
// the data word as a pointer.
type sliceHeader struct {
	data uintptr
	len  int
	cap  int
}

func SetData(b *[]byte, p *[16]byte) {
	h := (*sliceHeader)(unsafe.Pointer(b))
	h.data = uintptr(unsafe.Pointer(p))
	h.len, h.cap = 16, 16
}

func Data(b *[]byte) unsafe.Pointer {
	h := (*sliceHeader)(unsafe.Pointer(b))
	return unsafe.Pointer(h.data)
}

func ReflectHeader(b *[]byte, p *[16]byte) unsafe.Pointer {
	h := (*reflect.SliceHeader)(unsafe.Pointer(b))
	h.Data = uintptr(unsafe.Pointer(p))
	return unsafe.Pointer(h.Data)
}

// A narrow integer cannot hold an address.
func Narrow(p *T, base uintptr) unsafe.Pointer {
	low := uint32(uintptr(unsafe.Pointer(p)))
	foo()
	return unsafe.Pointer(base + uintptr(low))
}

// The low bits of an address are not an address.
func LowBits(p *T, base uintptr) unsafe.Pointer {
	low := uintptr(unsafe.Pointer(p)) & 7
	foo()
	return unsafe.Pointer(base + low)
}

// Other arithmetic gives a hash, not an address.
func Mix(p *T, base uintptr) unsafe.Pointer {
	h := uintptr(unsafe.Pointer(p)) * 31
	foo()
	return unsafe.Pointer(base + h%64)
}

// A value that the loop makes again in each iteration, with a call
// after the use.
func Fresh(ps []*T) int {
	sum := 0
	for _, p := range ps {
		u := uintptr(unsafe.Pointer(p)) + unsafe.Offsetof(p.f)
		sum += *(*int)(unsafe.Pointer(u))
		foo()
	}
	return sum
}

// A helper that returns a number that is not an address.
func sizeOf(p *T) uintptr {
	return uintptr(unsafe.Pointer(&p.f)) - uintptr(unsafe.Pointer(p))
}

func UseSize(p *T, base uintptr) unsafe.Pointer {
	return unsafe.Pointer(base + sizeOf(p))
}
