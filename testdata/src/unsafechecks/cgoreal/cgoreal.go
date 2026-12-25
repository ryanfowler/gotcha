// Package cgoreal checks the rules of the unsafe module on real cgo code.
package cgoreal

/*
#include <errno.h>
#include <stdlib.h>
#include <stdint.h>

typedef struct { int32_t id; double f; } flat;
typedef struct { const char *name; int32_t size; } req;
typedef struct { int tag; union { int64_t i; double d; } u; } var_t;
typedef struct { void (*cb)(void); struct opaque *next; } hooks;
typedef struct { char data[4]; } small;

static void process(void *p) {}
static void write_flat(flat *p) {}
static void send_req(req *p) {}
static void get_strings(char ***out) { *out = 0; }
static void set_hooks(hooks *h) {}
static int get_err(void *p) { errno = 0; return 0; }
*/
import "C"

import (
	"runtime"
	"unsafe"
)

type Request struct {
	ID      int32
	Payload string
}

// ---- True positives.

func Send(r *Request) {
	C.process(unsafe.Pointer(r)) // want `Go memory passed to C.process contains a Go pointer: Request.Payload \(string\)`
}

func SendErrno(r *Request) error {
	_, err := C.get_err(unsafe.Pointer(r)) // want `Go memory passed to C.get_err contains a Go pointer: Request.Payload \(string\)`
	return err
}

// A cast to the C struct type hides the Go type of the object.
func SendAsC(r *Request) {
	C.send_req((*C.req)(unsafe.Pointer(r))) // want `Go memory passed to C.send_req contains a Go pointer: Request.Payload \(string\)`
}

func StoreInC() {
	r := &Request{ID: 1}
	slot := (**Request)(C.malloc(8))
	*slot = r // want `Go pointer is stored in memory that Go does not manage`
	C.free(unsafe.Pointer(slot))
}

func fillRequest(r *Request) {
	r.Payload = string([]byte("hello"))
}

func SendFilledByHelper() {
	var req Request
	fillRequest(&req)
	C.process(unsafe.Pointer(&req)) // want `Go memory passed to C.process contains a Go pointer: Request.Payload \(string\)`
}

// ---- False-positive traps.

func Flat() {
	var f C.flat
	f.id = 1
	C.write_flat(&f)
	p := C.malloc(16)
	C.process(p)
	C.free(p)
}

// A C struct with C pointers, in Go memory.
func CStruct(name *C.char) {
	r := C.req{name: name, size: 4}
	C.send_req(&r)
	var h C.hooks
	C.set_hooks(&h)
}

// An output parameter: C writes a C pointer into the Go variable.
func Strings() **C.char {
	var v **C.char
	C.get_strings(&v)
	return v
}

// A pinned pointer can be in memory that C sees.
func Pinned(b []byte) {
	var pin runtime.Pinner
	defer pin.Unpin()
	x := struct{ d *byte }{&b[0]}
	pin.Pin(x.d)
	C.process(unsafe.Pointer(&x))
}

// cgo gives a C union the type of a byte array. A cast is the usual way
// to read a member, and the C compiler aligned the union.
func Union(v *C.var_t) int64 {
	return *(*int64)(unsafe.Pointer(&v.u))
}

// The layout of a C type follows the C compiler; a pointer to one often
// points to a larger object.
func FromC(p *C.small) *Request {
	return (*Request)(unsafe.Pointer(p))
}

// Memory from C.malloc has the size that the call gave.
func Malloc() *uint64 {
	p := (*byte)(C.malloc(16))
	return (*uint64)(unsafe.Pointer(p))
}

// Passing an unset local variable to two C calls must not false-positive.
func UnsetTwice() {
	var req Request
	C.process(unsafe.Pointer(&req))
	C.process(unsafe.Pointer(&req))
}
