// Package cgostub holds fixtures for the cgo-nested-ptr rule. It has no
// C code: the functions below have the names and signatures of the stubs
// that cgo generates, so the test runs without a C compiler.
package cgostub

import (
	"runtime"
	"unsafe"
)

type _Ctype_char int8

type _Ctype_struct_req struct {
	name *_Ctype_char
	size int32
}

func _Cfunc_malloc(n uintptr) unsafe.Pointer { return nil }
func _Cfunc_free(p unsafe.Pointer)           {}
func _Cfunc_process(p unsafe.Pointer)        {}
func _Cfunc_send(p *Request)                 {}
func _Cfunc_sum(p *int32, n int32) int32     { return 0 }
func _Cfunc_write(p *Flat)                   {}
func _Cfunc_submit(p *_Ctype_struct_req)     {}
func _Cfunc_fill(buf []byte)                 {}
func _Cfunc_names(names []string)            {}
func _Cfunc_CString(s string) *_Ctype_char   { return nil }
func _Cfunc_put(slot **Request, n int)       {}
func _Cfunc_getp(out *unsafe.Pointer)        {}
func _Cfunc_getv(out ***_Ctype_char)         {}

// The errno form of a call has another stub name.
func _C2func_geterr(p unsafe.Pointer) (int32, error) { return 0, nil }

type Request struct {
	ID      int32
	Payload string
}

type Nested struct {
	ID    int32
	Inner struct {
		Tags [2][]int
	}
}

type Flat struct {
	ID   int32
	Data [16]byte
	F    float64
}

// ---- True positives.

func Send(r *Request) {
	_Cfunc_send(r) // want `Go memory passed to C.send contains a Go pointer: Request.Payload \(string\)`
}

func SendUnsafe(r *Request) {
	_Cfunc_process(unsafe.Pointer(r)) // want `Go memory passed to C.process contains a Go pointer: Request.Payload \(string\)`
}

func SendNested(n *Nested) {
	_Cfunc_process(unsafe.Pointer(n)) // want `Go memory passed to C.process contains a Go pointer: Nested.Inner.Tags\[i\] \(slice\)`
}

func SendStrings(names []string) {
	_Cfunc_names(names) // want `Go memory passed to C.names contains a Go pointer: string \(string\)`
}

func SendPointerToPointer(r *Request) {
	_Cfunc_put(&r, 1) // want `Go memory passed to C.put contains a Go pointer: \*Request \(pointer\)`
}

func StoreInC() {
	r := &Request{ID: 1}
	slot := (**Request)(_Cfunc_malloc(8))
	*slot = r // want `Go pointer is stored in memory that Go does not manage`
	_Cfunc_free(unsafe.Pointer(slot))
}

type cnode struct {
	next *Request
	id   int32
}

func StoreFieldInC() {
	n := (*cnode)(_Cfunc_malloc(16))
	n.id = 1
	n.next = new(Request) // want `Go pointer is stored in memory that Go does not manage`
}

// A slice is a Go pointer too.
func StoreSliceInC() {
	slot := (*[]int)(_Cfunc_malloc(24))
	*slot = make([]int, 4) // want `Go pointer is stored in memory that Go does not manage`
}

// The errno form of a call.
func SendErrno(r *Request) error {
	_, err := _C2func_geterr(unsafe.Pointer(r)) // want `Go memory passed to C.geterr contains a Go pointer: Request.Payload \(string\)`
	return err
}

// A cast to the C struct type hides the Go type of the object.
func SendAsC(r *Request) {
	_Cfunc_submit((*_Ctype_struct_req)(unsafe.Pointer(r))) // want `Go memory passed to C.submit contains a Go pointer: Request.Payload \(string\)`
}

// A local variable that holds a Go pointer.
func SendLocal(name string) {
	var r Request
	r.Payload = name
	_Cfunc_send(&r) // want `contains a Go pointer: Request.Payload`
}

func fillRequest(r *Request) {
	r.Payload = string([]byte("hello"))
}

func fillUnsafe(p unsafe.Pointer) {}

func SendFilledByHelper() {
	var req Request
	fillRequest(&req)
	_Cfunc_process(unsafe.Pointer(&req)) // want `Go memory passed to C.process contains a Go pointer: Request.Payload \(string\)`
}

func SendFilledByClosure(name string) {
	var req Request
	func() { req.Payload = name }()
	_Cfunc_process(unsafe.Pointer(&req)) // want `Go memory passed to C.process contains a Go pointer: Request.Payload \(string\)`
}

func SendFilledInsideClosure(name string) {
	var req Request
	func() {
		req.Payload = name
		_Cfunc_process(unsafe.Pointer(&req)) // want `Go memory passed to C.process contains a Go pointer: Request.Payload \(string\)`
	}()
}

func SendFilledByUnsafeHelper() {
	var req Request
	fillUnsafe(unsafe.Pointer(&req))
	_Cfunc_process(unsafe.Pointer(&req)) // want `Go memory passed to C.process contains a Go pointer: Request.Payload \(string\)`
}

func SendFilledByAlias(name string) {
	var req Request
	var holder *Request
	holder = &req
	holder.Payload = name
	_Cfunc_process(unsafe.Pointer(&req)) // want `Go memory passed to C.process contains a Go pointer: Request.Payload \(string\)`
}

// ---- False-positive traps.

// The variable holds no Go pointer at the call.
func Unset() string {
	var s string
	_Cfunc_process(unsafe.Pointer(&s))
	s = string([]byte("x"))
	var r Request
	r.ID = 1
	r.Payload = "constant"
	_Cfunc_send(&r)
	func() { _Cfunc_process(unsafe.Pointer(&r)) }()
	return s
}

func UnsetInLoop(names []string) (out []string) {
	for _, name := range names {
		var v struct{ p *string }
		_Cfunc_process(unsafe.Pointer(&v))
		v.p = &name
		out = append(out, *v.p)
	}
	return out
}

func Sum(xs []int32) int32 {
	return _Cfunc_sum(&xs[0], int32(len(xs)))
}

func Write(f *Flat) {
	_Cfunc_write(f)
	_Cfunc_process(unsafe.Pointer(f))
}

func Fill(buf []byte) {
	_Cfunc_fill(buf)
}

// A C struct that holds a C pointer.
func Submit(name string) {
	var req _Ctype_struct_req
	req.name = _Cfunc_CString(name)
	req.size = int32(len(name))
	_Cfunc_submit(&req)
}

// C memory can hold C pointers, and numbers.
func CMemory() {
	p := _Cfunc_malloc(64)
	_Cfunc_process(p)
	slot := (*unsafe.Pointer)(p)
	*slot = _Cfunc_malloc(8)
	n := (*cnode)(_Cfunc_malloc(16))
	n.id = 2
	_Cfunc_free(p)
}

// A Go function with the same shape is not a C function.
func process(p *Request) {}

func NotC(r *Request) {
	process(r)
}

// Output parameters: C writes a C pointer into the Go variable.
func Out() (unsafe.Pointer, **_Ctype_char) {
	var p unsafe.Pointer
	_Cfunc_getp(&p)
	var v **_Ctype_char
	_Cfunc_getv(&v)
	return p, v
}

// An array of C pointers. An unsafe.Pointer is the Go type of void*.
func CPointers(ps []unsafe.Pointer) {
	_Cfunc_process(unsafe.Pointer(&ps[0]))
}

type handles struct {
	a, b unsafe.Pointer
	name **_Ctype_char
}

func CPointerStruct(h *handles) {
	_Cfunc_process(unsafe.Pointer(h))
}

// A list in C memory: the nodes point to each other.
type list struct{ head *lnode }

type lnode struct {
	next *lnode
	id   int32
}

func (l *list) Push() {
	n := (*lnode)(_Cfunc_malloc(16))
	n.next = l.head
	l.head = n
}

// A pointer of unknown origin can be a C pointer.
func Link(n, next *lnode) {
	c := (*lnode)(_Cfunc_malloc(16))
	c.next = next
	_ = n
}

// A Go struct type in C memory.
func SendCMemory() {
	r := (*Request)(_Cfunc_malloc(24))
	_Cfunc_send(r)
}

// A pinned pointer can be in memory that C sees.
func Pinned(b []byte) {
	var pin runtime.Pinner
	defer pin.Unpin()
	x := struct{ d *byte }{&b[0]}
	pin.Pin(x.d)
	_Cfunc_process(unsafe.Pointer(&x))
	slot := (**byte)(_Cfunc_malloc(8))
	*slot = &b[0]
}

// A pin after the call does not help.
func PinnedLate(b []byte) {
	var pin runtime.Pinner
	defer pin.Unpin()
	x := struct{ d *byte }{&b[0]}
	_Cfunc_process(unsafe.Pointer(&x)) // want `contains a Go pointer: struct\{d \*byte\}.d \(pointer\)`
	pin.Pin(x.d)
}

// A type parameter can be a plain number.
func Generic[T any](x *T) {
	_Cfunc_process(unsafe.Pointer(x))
}

// An array of length 0 holds nothing.
type noCopy struct {
	_ [0]func()
	x int32
}

func ZeroArray(n *noCopy) {
	_Cfunc_process(unsafe.Pointer(n))
}

func SendUnsetFilledAfter() {
	var req Request
	_Cfunc_process(unsafe.Pointer(&req))
	fillRequest(&req)
}

func SendUnsetDeferredClosure() {
	var req Request
	defer func() { fillRequest(&req) }()
	_Cfunc_process(unsafe.Pointer(&req))
}

func SendUnsetClosureCalledAfter(name string) {
	var req Request
	f := func() { req.Payload = name }
	_Cfunc_process(unsafe.Pointer(&req))
	f()
}
