// Package api checks the results that the provenance analyzer gives to
// other analyzers. A test analyzer reports the provenance of each
// returned value, the mutated arguments of each call, and each call of
// a C function.
package api

import (
	"io"
	"unsafe"
)

func foo() {}

func Go() *int {
	return new(int) // want `of: go-pointer int`
}

func Unsafe(p *int32) unsafe.Pointer {
	return unsafe.Pointer(p) // want `of: unsafe-pointer int32`
}

// A cast through unsafe.Pointer keeps the type of the object.
func Cast(p *int32) *float32 {
	return (*float32)(unsafe.Pointer(p)) // want `of: go-pointer int32`
}

func Opaque(p unsafe.Pointer) unsafe.Pointer {
	return p // want `of: unknown`
}

func Clean(n int) int {
	return n + 1 // want `of: clean`
}

func ReadOnly(s string) []byte {
	return unsafe.Slice(unsafe.StringData(s), len(s)) // want `of: read-only-bytes`
}

func Fresh(p *int) uintptr {
	return uintptr(unsafe.Pointer(p)) // want `of: derived-uintptr$`
}

func Crossed(p *int) uintptr {
	u := uintptr(unsafe.Pointer(p))
	foo()
	return u // want `of: derived-uintptr crossed`
}

// A value of a loop depends on itself.
func LoopPtr(p *int32, n int) unsafe.Pointer {
	q := unsafe.Pointer(p)
	for i := 0; i < n; i++ {
		q = unsafe.Add(q, 4)
	}
	return q // want `of: unsafe-pointer int32`
}

func fill(dst []byte, src []byte) {
	for i := range dst {
		dst[i] = src[i]
	}
}

func Calls(r io.Reader, a, b []byte) {
	fill(a, b)        // want `mutated: a`
	copy(b, a)        // want `mutated: b`
	r.Read(a)         // want `mutated: a`
	io.ReadFull(r, b) // want `mutated: b`
	_ = len(a)
}

// cgo gives these names to the stubs of C functions.
func _Cfunc_malloc(n uintptr) unsafe.Pointer { return nil }

func _C2func_read(fd int) (int, error) { return 0, nil }

func C() unsafe.Pointer {
	_C2func_read(0)       // want `C function read`
	p := _Cfunc_malloc(8) // want `C function malloc`
	return p              // want `of: foreign`
}
