// Package legacy holds fixtures for the legacy-header rule.
package legacy

import (
	"reflect"
	"unsafe"
)

// ---- True positives.

func Cast(b []byte) uintptr {
	h := (*reflect.SliceHeader)(unsafe.Pointer(&b)) // want `reflect.SliceHeader is deprecated and unsafe with the garbage collector; use unsafe.Slice and unsafe.SliceData`
	return h.Data                                   // want `reflect.SliceHeader is deprecated`
}

func StringCast(s string) int {
	h := (*reflect.StringHeader)(unsafe.Pointer(&s)) // want `reflect.StringHeader is deprecated and unsafe with the garbage collector; use unsafe.String and unsafe.StringData`
	return h.Len                                     // want `reflect.StringHeader is deprecated`
}

func Literal(p unsafe.Pointer, n int) []byte {
	h := reflect.SliceHeader{Data: uintptr(p), Len: n, Cap: n} // want `reflect.SliceHeader is deprecated`
	return *(*[]byte)(unsafe.Pointer(&h))
}

func Variable() int {
	var h reflect.StringHeader // want `reflect.StringHeader is deprecated`
	return h.Len               // want `reflect.StringHeader is deprecated`
}

// A value that is never in memory has no instruction to report.
func header() reflect.SliceHeader {
	var h reflect.SliceHeader
	return h
}

// A field of a header value that a function returns.
func FieldOfResult() uintptr {
	return header().Data // want `reflect.SliceHeader is deprecated`
}

// ---- False-positive traps.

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
