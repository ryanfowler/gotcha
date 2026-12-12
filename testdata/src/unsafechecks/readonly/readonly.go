// Package readonly holds fixtures for the readonly-mutation rule.
package readonly

import (
	"bytes"
	"encoding/binary"
	"hash"
	"io"
	"reflect"
	"unsafe"
)

func alias(s string) []byte {
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

func upper(b []byte) {
	for i := range b {
		b[i] -= 32
	}
}

func upperTail(n int, b []byte) {
	upper(b[n:])
}

func count(b []byte) int {
	n := 0
	for _, c := range b {
		n += int(c)
	}
	return n
}

// ---- True positives.

func Write(s string) {
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	b[0] = 'x' // want `write to a byte slice that shares the memory of a string`
}

func WriteSub(s string) {
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	sub := b[1:3]
	sub[0] = 'x' // want `write to a byte slice that shares the memory of a string`
}

func Copy(s string, src []byte) {
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	copy(b, src) // want `passed to copy, which writes to it`
}

func ViaHelper(s string) {
	b := alias(s)
	b[0] = 'x' // want `write to a byte slice that shares the memory of a string`
}

func ToCallee(s string) {
	upper(alias(s)) // want `passed to readonly.upper, which writes to it`
}

func ToCalleeTransitive(s string) {
	upperTail(1, alias(s)) // want `passed to readonly.upperTail, which writes to it`
}

func Read(s string, r io.Reader) {
	r.Read(alias(s)) // want `passed to Read, which writes to it`
}

func ReadFull(s string, r io.Reader) {
	io.ReadFull(r, alias(s)) // want `passed to io.ReadFull, which writes to it`
}

func Put(s string) {
	binary.LittleEndian.PutUint32(alias(s), 1) // want `passed to PutUint32, which writes to it`
}

func LegacyCast(s string) {
	b := *(*[]byte)(unsafe.Pointer(&s)) // want `cast from \*string`
	b[0] = 'x'                          // want `write to a byte slice that shares the memory of a string`
}

func LegacyHeader(s string) {
	var b []byte
	sh := (*reflect.StringHeader)(unsafe.Pointer(&s)) // want `reflect.StringHeader is deprecated`
	bh := (*reflect.SliceHeader)(unsafe.Pointer(&b))  // want `reflect.SliceHeader is deprecated`
	bh.Data = sh.Data                                 // want `reflect.SliceHeader is deprecated` `reflect.StringHeader is deprecated`
	bh.Len = sh.Len                                   // want `reflect.SliceHeader is deprecated` `reflect.StringHeader is deprecated`
	bh.Cap = sh.Len                                   // want `reflect.SliceHeader is deprecated` `reflect.StringHeader is deprecated`
	b[0] = 'x'                                        // want `write to a byte slice that shares the memory of a string`
}

// The slice is nil or the string: the only memory is that of the
// string.
func Branch(s string, c bool) {
	var b []byte
	if c {
		b = alias(s)
	}
	if len(b) > 0 {
		b[0] = 'x' // want `write to a byte slice that shares the memory of a string`
	}
}

func Clear(s string) {
	clear(alias(s)) // want `passed to clear, which writes to it`
}

// append to a slice expression writes into the memory of the operand.
func AppendInPlace(s string) []byte {
	b := alias(s)
	return append(b[:0], 'x') // want `passed to append, which writes to it`
}

func ToReuse(s string) {
	reuse(alias(s)) // want `passed to readonly.reuse, which writes to it`
}

func reuse(b []byte) []byte {
	return append(b[:1], 'x')
}

// ---- False-positive traps.

func ReadOnly(s string) byte {
	b := alias(s)
	return b[0]
}

func Len(s string) int {
	b := alias(s)
	return len(b) + cap(b)
}

func WriteTo(s string, w io.Writer) {
	w.Write(alias(s))
}

func Hash(s string, h hash.Hash) {
	h.Write(alias(s))
}

func Index(s string, sep []byte) int {
	return bytes.Index(alias(s), sep)
}

func Count(s string) int {
	return count(alias(s))
}

func CopyFrom(s string, dst []byte) {
	copy(dst, alias(s))
}

// A real copy of the string is safe to change.
func Copied(s string) {
	b := []byte(s)
	b[0] = 'x'
	upper(b)
}

func Cloned(s string) {
	b := bytes.Clone(alias(s))
	b[0] = 'x'
}

func Appended(s string) []byte {
	b := append([]byte(nil), alias(s)...)
	b[0] = 'x'
	return b
}

// A slice of ordinary memory.
func Ordinary(p *byte, n int) {
	b := unsafe.Slice(p, n)
	b[0] = 'x'
}

// Copy on write: the code copies the string before the first write.
func CopyOnWrite(s string) []byte {
	b := alias(s)
	copied := false
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			if !copied {
				b = []byte(s)
				copied = true
			}
			b[i] += 'a' - 'A'
		}
	}
	return b
}

func MaybeOwned(s string, c bool) {
	b := make([]byte, 4)
	if c {
		b = alias(s)
	}
	_ = b
}

// A callee that copies its parameter before it writes does not change
// the memory of the caller.
func cow(b []byte, owned bool) []byte {
	if !owned {
		b = append([]byte(nil), b...)
	}
	b[0] = 1
	return b
}

func ToCow(s string) []byte {
	return cow(alias(s), false)
}

// A slice expression with a capacity limit makes append copy.
func AppendCopy(s string) []byte {
	b := alias(s)
	return append(b[:len(b):len(b)], 'x')
}

func AppendCopyConst(s string) []byte {
	b := alias(s)
	return append(b[:1:1], 'x')
}

// A plain append writes after the end only, and the alias has no spare
// capacity.
func AppendPlain(s string) []byte {
	return append(alias(s), 'x')
}
