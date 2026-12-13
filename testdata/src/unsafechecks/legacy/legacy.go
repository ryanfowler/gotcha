// Package legacy holds fixtures for the legacy-header rule.
package legacy

import (
	"reflect"
	"runtime"
	"unsafe"
)

// ---- True positives.

func Literal(p *byte, n int) []byte {
	h := reflect.SliceHeader{Data: uintptr(unsafe.Pointer(p)), Len: n, Cap: n}
	return *(*[]byte)(unsafe.Pointer(&h)) // want `a variable of type reflect.SliceHeader does not keep its data alive; .* use unsafe.Slice`
}

func Variable(b []byte) string {
	var h reflect.StringHeader
	h.Data = uintptr(unsafe.Pointer(&b[0]))
	h.Len = len(b)
	return *(*string)(unsafe.Pointer(&h)) // want `a variable of type reflect.StringHeader does not keep its data alive; .* use unsafe.String`
}

func Copy(b []byte) []int8 {
	h := *(*reflect.SliceHeader)(unsafe.Pointer(&b))
	return *(*[]int8)(unsafe.Pointer(&h)) // want `reflect.SliceHeader does not keep`
}

func FromString(s string) []byte {
	sh := (*reflect.StringHeader)(unsafe.Pointer(&s))
	h := reflect.SliceHeader{Data: sh.Data, Len: sh.Len, Cap: sh.Len}
	return *(*[]byte)(unsafe.Pointer(&h)) // want `reflect.SliceHeader does not keep`
}

// ---- False-positive traps.

// The address can be that of a mapped file.
func Mapped(addr uintptr, n int) []byte {
	h := reflect.SliceHeader{Data: addr, Len: n, Cap: n}
	return *(*[]byte)(unsafe.Pointer(&h))
}

// The string stays alive until after the conversion.
func KeptAlive(s string) []byte {
	sh := (*reflect.StringHeader)(unsafe.Pointer(&s))
	h := reflect.SliceHeader{Data: sh.Data, Len: sh.Len, Cap: sh.Len}
	b := *(*[]byte)(unsafe.Pointer(&h))
	runtime.KeepAlive(s)
	return b
}

// Rule 6 of package unsafe permits a header that refers to a real slice or
// string.
func Cast(b []byte) uintptr {
	h := (*reflect.SliceHeader)(unsafe.Pointer(&b))
	return h.Data
}

func StringToBytes(s string) (b []byte) {
	from := (*reflect.StringHeader)(unsafe.Pointer(&s))
	to := (*reflect.SliceHeader)(unsafe.Pointer(&b))
	to.Data = from.Data
	to.Len = from.Len
	to.Cap = from.Len
	return b
}

// The code only reads the numbers.
func header() reflect.SliceHeader {
	var h reflect.SliceHeader
	return h
}

func FieldOfResult() uintptr {
	return header().Data
}

// The modern functions.
func Modern(p *byte, n int) []byte {
	return unsafe.Slice(p, n)
}

func ModernString(b []byte) string {
	return unsafe.String(unsafe.SliceData(b), len(b))
}

// Other types of package reflect.
func Other(v reflect.Value) reflect.Kind {
	var t reflect.Type = v.Type()
	return t.Kind()
}

// A local type with the same name.
type SliceHeader struct {
	Data uintptr
	Len  int
}

func Local() int {
	h := SliceHeader{Len: 1}
	return h.Len
}
