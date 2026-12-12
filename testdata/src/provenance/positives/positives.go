// Package positives holds uintptr conversions that the uintptr-safepoint
// rule must report.
package positives

import (
	"reflect"
	"unsafe"
)

type T struct{ a, b int }

func foo() {}

// A call between the two conversions.
func Basic(p *T) *int {
	u := uintptr(unsafe.Pointer(p))
	foo()
	return (*int)(unsafe.Pointer(u)) // want `uintptr is converted back to unsafe.Pointer after a GC safepoint \(call to positives.foo at positives.go:17\)`
}

// Arithmetic keeps the provenance.
func Arithmetic(p *T) *int {
	u := uintptr(unsafe.Pointer(p)) + unsafe.Offsetof(p.b)
	foo()
	u &^= 7
	return (*int)(unsafe.Pointer(u)) // want `after a GC safepoint \(call to positives.foo`
}

// The uintptr is stored in a struct field and converted in another method.
type holder struct {
	addr uintptr
}

func (h *holder) Set(p *T) {
	h.addr = uintptr(unsafe.Pointer(p))
}

func (h *holder) Get() *T {
	return (*T)(unsafe.Pointer(h.addr)) // want `uintptr loaded from field holder.addr \(stored at positives.go:35\) is converted to unsafe.Pointer`
}

// The uintptr is stored in a package variable.
var saved uintptr

func Save(p *T) { saved = uintptr(unsafe.Pointer(p)) }

func Restore() *T {
	return (*T)(unsafe.Pointer(saved)) // want `uintptr loaded from variable saved \(stored at positives.go:45\)`
}

// A helper returns the uintptr.
func addrOf(p *T) uintptr { // want addrOf:`^returns-uintptr$`
	return uintptr(unsafe.Pointer(p))
}

func Caller(p *T) *T {
	return (*T)(unsafe.Pointer(addrOf(p))) // want `uintptr returned by positives.addrOf is converted to unsafe.Pointer`
}

// The helper result passes through another helper.
func addrPlus(p *T, off uintptr) uintptr { // want addrPlus:`^returns-uintptr$`
	return addrOf(p) + off
}

func Caller2(p *T) *int {
	return (*int)(unsafe.Pointer(addrPlus(p, 8))) // want `uintptr returned by positives.addrPlus`
}

// The uintptr lives across loop iterations.
func Loop(p *[4]int) int {
	sum := 0
	base := uintptr(unsafe.Pointer(p))
	for i := uintptr(0); i < 4; i++ {
		sum += *(*int)(unsafe.Pointer(base + i*8)) // want `after a GC safepoint \(next loop iteration`
	}
	return sum
}

// A pointer that walks through memory as a uintptr.
func Walk(b []byte) int {
	sum := 0
	end := uintptr(unsafe.Pointer(&b[0])) + uintptr(len(b))
	for p := uintptr(unsafe.Pointer(&b[0])); p < end; p++ {
		sum += int(*(*byte)(unsafe.Pointer(p))) // want `after a GC safepoint \(next loop iteration`
	}
	return sum
}

// Allocations and channel operations are safepoints.
func Alloc(p *T) *T {
	u := uintptr(unsafe.Pointer(p))
	_ = make([]int, u&1)
	return (*T)(unsafe.Pointer(u)) // want `after a GC safepoint \(allocation`
}

func Chan(p *T, ch chan int) *T {
	u := uintptr(unsafe.Pointer(p))
	ch <- 1
	return (*T)(unsafe.Pointer(u)) // want `after a GC safepoint \(channel send`
}

func Recv(p *T, ch chan int) *T {
	u := uintptr(unsafe.Pointer(p))
	<-ch
	return (*T)(unsafe.Pointer(u)) // want `after a GC safepoint \(channel receive`
}

func Go(p *T) *T {
	u := uintptr(unsafe.Pointer(p))
	go foo()
	return (*T)(unsafe.Pointer(u)) // want `after a GC safepoint \(go statement`
}

// A safepoint on one path is enough.
func Branch(p *T, c bool) *T {
	u := uintptr(unsafe.Pointer(p))
	if c {
		foo()
	}
	return (*T)(unsafe.Pointer(u)) // want `after a GC safepoint \(call to positives.foo`
}

// The value is one of two uintptrs; one crossed a safepoint.
func Phi(p, q *T, c bool) *T {
	u := uintptr(unsafe.Pointer(p))
	foo()
	if c {
		u = uintptr(unsafe.Pointer(q))
	}
	return (*T)(unsafe.Pointer(u)) // want `after a GC safepoint \(call to positives.foo`
}

// The result of reflect.Value.Pointer must be converted at once.
func Reflect(v reflect.Value) unsafe.Pointer {
	u := v.Pointer()
	foo()
	return unsafe.Pointer(u) // want `result of reflect.Value.Pointer is converted to unsafe.Pointer after a GC safepoint \(call to positives.foo`
}

// A uintptr that the loop carries from one iteration to the next.
func Step(p *[4]int) int {
	sum := 0
	u := uintptr(unsafe.Pointer(p))
	for i := 0; i < 4; i++ {
		sum += *(*int)(unsafe.Pointer(u)) // want `after a GC safepoint \(next loop iteration`
		u += 8
	}
	return sum
}

// The previous address is kept in a second variable.
func PrevCur(p *[4]int) int {
	sum := 0
	prev, cur := uintptr(0), uintptr(unsafe.Pointer(p))
	for i := 0; i < 4; i++ {
		if prev != 0 {
			sum += *(*int)(unsafe.Pointer(prev)) // want `after a GC safepoint \(next loop iteration`
		}
		prev, cur = cur, cur+8
	}
	return sum
}

// A caller that the file declares before its helper.
func Early(p *T) *T {
	return (*T)(unsafe.Pointer(lateAddr(p))) // want `uintptr returned by positives.lateAddr`
}

func lateAddr(p *T) uintptr { // want lateAddr:`^returns-uintptr$`
	return uintptr(unsafe.Pointer(p))
}

// A reader that the file declares before the writer of the field.
type lateHolder struct{ addr uintptr }

func (h *lateHolder) Get() *T {
	return (*T)(unsafe.Pointer(h.addr)) // want `uintptr loaded from field lateHolder.addr`
}

func (h *lateHolder) Set(p *T) { h.addr = uintptr(unsafe.Pointer(p)) }

// Only one of the results is an address.
func sizeAddr(p *T) (size, addr uintptr, err error) { // want sizeAddr:`^returns-uintptr\[1\]$`
	return unsafe.Sizeof(*p), uintptr(unsafe.Pointer(p)), nil
}

func Tuple(p *T) *T {
	_, addr, _ := sizeAddr(p)
	return (*T)(unsafe.Pointer(addr)) // want `uintptr returned by positives.sizeAddr`
}

// The size result is not an address.
func TupleSize(p *T, base unsafe.Pointer) unsafe.Pointer {
	size, _, _ := sizeAddr(p)
	foo()
	return unsafe.Add(base, int(size))
}

// Two helpers that call each other.
func ping(p *T, n int) uintptr { // want ping:`^returns-uintptr$`
	if n == 0 {
		return uintptr(unsafe.Pointer(p))
	}
	return pong(p, n-1)
}

func pong(p *T, n int) uintptr { // want pong:`^returns-uintptr$`
	return ping(p, n)
}

func Recursive(p *T) *T {
	return (*T)(unsafe.Pointer(pong(p, 3))) // want `uintptr returned by positives.pong`
}

// A variable that a closure only reads lives in memory, and keeps its
// value.
func Cell(p *T) *T {
	u := uintptr(unsafe.Pointer(p))
	show := func() uintptr { return u >> 3 }
	show()
	return (*T)(unsafe.Pointer(u)) // want `after a GC safepoint`
}

// Alignment keeps the address.
func Align(p *T) unsafe.Pointer {
	u := uintptr(unsafe.Pointer(p))
	foo()
	u = (u + 7) & ^uintptr(7)
	return unsafe.Pointer(u) // want `after a GC safepoint \(call to positives.foo`
}

// A 64-bit integer holds the whole address.
func Wide(p *T) unsafe.Pointer {
	u := uint64(uintptr(unsafe.Pointer(p)))
	foo()
	return unsafe.Pointer(uintptr(u)) // want `after a GC safepoint \(call to positives.foo`
}
