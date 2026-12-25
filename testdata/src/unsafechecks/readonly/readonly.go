// Package readonly holds fixtures for the readonly-mutation rule.
package readonly

import (
	"bytes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"io"
	"math/big"
	"reflect"
	"unicode/utf8"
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
	sh := (*reflect.StringHeader)(unsafe.Pointer(&s))
	bh := (*reflect.SliceHeader)(unsafe.Pointer(&b))
	bh.Data = sh.Data
	bh.Len = sh.Len
	bh.Cap = sh.Len
	b[0] = 'x' // want `write to a byte slice that shares the memory of a string`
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

// ---- Additional stdlib/interface mutator positives and traps.

func ByteOrderIfacePut(s string, bo binary.ByteOrder) {
	bo.PutUint32(alias(s), 1) // want `passed to PutUint32, which writes to it`
}

func CipherStreamXOR(s string, st cipher.Stream, src []byte) {
	st.XORKeyStream(alias(s), src) // want `passed to XORKeyStream, which writes to it`
}

func CipherStreamXORSrcSafe(s string, st cipher.Stream, dst []byte) {
	st.XORKeyStream(dst, alias(s))
}

func CipherBlockEncrypt(s string, blk cipher.Block, src []byte) {
	blk.Encrypt(alias(s), src) // want `passed to Encrypt, which writes to it`
}

func CipherBlockEncryptSrcSafe(s string, blk cipher.Block, dst []byte) {
	blk.Encrypt(dst, alias(s))
}

func SubtleXORBytes(s string, x, y []byte) {
	subtle.XORBytes(alias(s), x, y) // want `passed to subtle.XORBytes, which writes to it`
}

func SubtleXORBytesSrcSafe(s string, dst, y []byte) {
	subtle.XORBytes(dst, alias(s), y)
}

func HexEncodeDst(s string, src []byte) {
	hex.Encode(alias(s), src) // want `passed to hex.Encode, which writes to it`
}

func HexEncodeSrcSafe(s string, dst []byte) {
	hex.Encode(dst, alias(s))
}

func Base64EncodeDst(s string, src []byte) {
	base64.StdEncoding.Encode(alias(s), src) // want `passed to Encode, which writes to it`
}

func Base64EncodeSrcSafe(s string, dst []byte) {
	base64.StdEncoding.Encode(dst, alias(s))
}

func BoundBase64EncodeDst(s string, src []byte) {
	enc := base64.StdEncoding.Encode
	enc(alias(s), src) // want `passed to Encode, which writes to it`
}

func BoundBase64EncodeSrcSafe(s string, dst []byte) {
	enc := base64.StdEncoding.Encode
	enc(dst, alias(s))
}

func BoundRead(s string, r *bytes.Reader) {
	rd := r.Read
	rd(alias(s)) // want `passed to Read, which writes to it`
}

func UTF8EncodeRune(s string) {
	utf8.EncodeRune(alias(s), 'a') // want `passed to utf8.EncodeRune, which writes to it`
}

func BigIntFillBytes(s string, n *big.Int) {
	n.FillBytes(alias(s)) // want `passed to FillBytes, which writes to it`
}

func BinaryReadDst(s string, r *bytes.Reader) {
	_ = binary.Read(r, binary.BigEndian, alias(s)) // want `passed to binary.Read, which writes to it`
}

func BinaryDecodeDst(s string, src []byte) {
	_, _ = binary.Decode(src, binary.BigEndian, alias(s)) // want `passed to binary.Decode, which writes to it`
}

func BinaryDecodeSrcSafe(s string) {
	var out uint32
	_, _ = binary.Decode(alias(s), binary.BigEndian, &out)
}

func BinaryReadPointerSafe(r *bytes.Reader) {
	var out uint32
	_ = binary.Read(r, binary.BigEndian, &out)
}

func binaryDecodeWrapper(src, dst []byte) {
	_, _ = binary.Decode(src, binary.BigEndian, dst)
}

func BinaryDecodeViaWrapper(s string, src []byte) {
	binaryDecodeWrapper(src, alias(s)) // want `passed to readonly\.binaryDecodeWrapper, which writes to it`
}

// Copying only Len/Cap from a StringHeader into a SliceHeader whose Data
// points to a mutable slice does not share string memory.
func SliceHeaderLenFromString(s string, buf []byte) {
	var b []byte
	sh := (*reflect.StringHeader)(unsafe.Pointer(&s))
	bh := (*reflect.SliceHeader)(unsafe.Pointer(&b))
	bh.Data = uintptr(unsafe.Pointer(&buf[0]))
	bh.Len = sh.Len
	bh.Cap = sh.Len
	b[0] = 'x'
}

func SliceHeaderDataFromStringLen(s string) {
	var b []byte
	sh := (*reflect.StringHeader)(unsafe.Pointer(&s))
	bh := (*reflect.SliceHeader)(unsafe.Pointer(&b))
	bh.Data = uintptr(sh.Len)
	bh.Len = 1
	bh.Cap = 1
	b[0] = 'x'
}
