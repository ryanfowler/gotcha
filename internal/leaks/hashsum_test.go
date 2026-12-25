package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestUnhashedData checks the calls of Sum with data that the hash does not contain.
func TestUnhashedData(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUnhashedData, `package p

import (
	"crypto"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"hash/fnv"
	"io"
)

func Bad(password string) string {
	return hex.EncodeToString(sha256.New().Sum([]byte(password))) // want "Sum does not hash its argument, and no code writes data to the hash"
}

func BadVariable(data []byte) []byte {
	h := md5.New()
	h.Reset()
	return h.Sum(data) // want "Sum does not hash its argument"
}

func BadKey(key, message []byte) []byte {
	mac := hmac.New(sha256.New, key)
	return mac.Sum(message) // want "Sum does not hash its argument"
}

func BadCrypto(data []byte) []byte {
	return crypto.SHA256.New().Sum(data) // want "Sum does not hash its argument"
}

func BadNilCheck(data []byte) []byte {
	h := sha256.New()
	if h == nil {
		return nil
	}
	return h.Sum(data) // want "Sum does not hash its argument"
}

func BadFNV(data []byte) []byte {
	h := fnv.New64a()
	return h.Sum(data) // want "Sum does not hash its argument"
}

func GoodWrite(prefix, data []byte) []byte {
	h := sha256.New()
	h.Write(data)
	return h.Sum(prefix)
}

func GoodCopy(r io.Reader, prefix []byte) []byte {
	h := sha256.New()
	io.Copy(h, r)
	return h.Sum(prefix)
}

func GoodNothing(buf []byte) [][]byte {
	return [][]byte{sha256.New().Sum(nil), sha256.New().Sum([]byte{}), sha256.New().Sum([]byte("")),
		sha256.New().Sum(buf[:0]), sha256.New().Sum(make([]byte, 0, 32))}
}

// Other code can write to the hash.
func GoodOther(h hash.Hash, dst []byte, more func(hash.Hash)) ([]byte, []byte) {
	own := sha256.New()
	more(own)
	return h.Sum(dst), own.Sum(dst)
}

func withPrefix(prefix []byte) hash.Hash {
	h := sha256.New()
	h.Write(prefix)
	return h
}

func GoodPrefix(prefix, dst []byte) []byte {
	return withPrefix(prefix).Sum(dst)
}

type digest struct{ h hash.Hash }

func newDigest() *digest { return &digest{h: sha256.New()} }

func (d *digest) GoodField(dst []byte) []byte { return d.h.Sum(dst) }
`)
}
