// Package dep exports functions whose unsafe summaries other fixtures // want package:"pkg-uintptr pkg-readonly pkg-foreign pkg-mutates"
// import.
package dep

import (
	"os"
	"reflect"
	"syscall"
	"unsafe"
)

func Addr(p *int) uintptr { // want Addr:`^returns-uintptr$`
	return uintptr(unsafe.Pointer(p))
}

func Bytes(s string) []byte { // want Bytes:`^returns-readonly$`
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

func Fill(b []byte, v byte) { // want Fill:`^mutates\[0\]$`
	for i := range b {
		b[i] = v
	}
}

func FillTail(n int, b []byte) { // want FillTail:`^mutates\[1\]$`
	Fill(b[n:], 0)
}

func CopyInto(dst, src []byte) { // want CopyInto:`^mutates\[0\]$`
	copy(dst, src)
}

// Sum only reads: it has no fact.
func Sum(b []byte) int {
	n := 0
	for _, v := range b {
		n += int(v)
	}
	return n
}

// The older ways to view a string as a []byte.
func ViaPointer(s string) []byte { // want ViaPointer:`^returns-readonly$`
	return *(*[]byte)(unsafe.Pointer(&s))
}

func ViaStruct(s string) []byte { // want ViaStruct:`^returns-readonly$`
	return *(*[]byte)(unsafe.Pointer(&struct {
		string
		Cap int
	}{s, len(s)}))
}

func ViaHeaders(s string) []byte { // want ViaHeaders:`^returns-readonly$`
	var b []byte
	bh := (*reflect.SliceHeader)(unsafe.Pointer(&b))
	sh := (*reflect.StringHeader)(unsafe.Pointer(&s))
	bh.Data, bh.Len, bh.Cap = sh.Data, sh.Len, sh.Len
	return b
}

func ViaLiteral(s string) []byte { // want ViaLiteral:`^returns-readonly$`
	sh := (*reflect.StringHeader)(unsafe.Pointer(&s))
	bh := reflect.SliceHeader{Data: sh.Data, Len: sh.Len, Cap: sh.Len}
	return *(*[]byte)(unsafe.Pointer(&bh))
}

func ViaArray(s string) []byte { // want ViaArray:`^returns-readonly$`
	return (*[1 << 30]byte)(unsafe.Pointer(unsafe.StringData(s)))[:len(s):len(s)]
}

// The second result is the read-only one.
func Split(s string) (int, []byte, error) { // want Split:`^returns-readonly\[1\]$`
	return len(s), unsafe.Slice(unsafe.StringData(s), len(s)), nil
}

// A copy is safe to change: no fact.
func Copy(s string) []byte {
	b := make([]byte, len(s))
	copy(b, s)
	return b
}

// append to a slice expression writes into the memory of the operand.
func Reuse(b []byte, v byte) []byte { // want Reuse:`^mutates\[0\]$`
	return append(b[:0], v)
}

// A plain append writes after the end only: no fact.
func Grow(b []byte, v byte) []byte {
	return append(b, v)
}

// Read fills its buffer by contract.
func ReadInto(r *os.File, b []byte) { // want ReadInto:`^mutates\[1\]$`
	r.Read(b)
}

type buf struct{ data []byte }

// A method: index 0 is the receiver.
func (*buf) Zero(b []byte) { // want Zero:`^mutates\[1\]$`
	clear(b)
}

func SizeAddr(p *int) (size, addr uintptr) { // want SizeAddr:`^returns-uintptr\[1\]$`
	return unsafe.Sizeof(*p), uintptr(unsafe.Pointer(p))
}

func Mmap(length uintptr) (unsafe.Pointer, error) { // want Mmap:`^returns-foreign$`
	addr, _, errno := syscall.Syscall6(syscall.SYS_MMAP, 0, length, 3, 0x22, ^uintptr(0), 0)
	if errno != 0 {
		return nil, errno
	}
	return unsafe.Pointer(addr), nil
}

// Transitive and mutually recursive derived-uintptr summaries.
func AddrPlus(p *int, off uintptr) uintptr { // want AddrPlus:`^returns-uintptr$`
	return Addr(p) + off
}

func Ping(p *int, n int) uintptr { // want Ping:`^returns-uintptr$`
	if n == 0 {
		return uintptr(unsafe.Pointer(p))
	}
	return Pong(p, n-1)
}

func Pong(p *int, n int) uintptr { // want Pong:`^returns-uintptr$`
	return Ping(p, n)
}
