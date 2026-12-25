package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestConstantIV(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleConstantIV, `package p

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
)

const text = "1234567890123456"

var iv = []byte("abcdefghijklmnop")

func Bad(block cipher.Block, gcm cipher.AEAD, data []byte) {
	cipher.NewCBCEncrypter(block, []byte(text)) // want "the initialization vector or the nonce is a constant"
	cipher.NewCTR(block, iv)                    // want "the initialization vector or the nonce is a constant"
	nonce := []byte(text)[:12]
	gcm.Seal(nil, nonce, data, nil) // want "the initialization vector or the nonce is a constant"
	key := []byte("a very secret key")
	cipher.NewCBCEncrypter(block, key[:aes.BlockSize]) // want "the initialization vector or the nonce is a constant"
}

func Good(block cipher.Block, gcm cipher.AEAD, data, given []byte) {
	nonce := make([]byte, 12)
	rand.Read(nonce)
	gcm.Seal(nil, nonce, data, nil)
	cipher.NewCBCEncrypter(block, given)
	cipher.NewCBCEncrypter(block, make([]byte, 16))
	cipher.NewCBCDecrypter(block, []byte(text))
	cipher.NewCBCEncrypter(block, []byte("\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"))
}

// The code changes the constant bytes.
func Changed(block cipher.Block, gcm cipher.AEAD, data []byte) {
	a := []byte(text)
	rand.Read(a)
	cipher.NewCBCEncrypter(block, a)
	b := []byte(text)
	copy(b[4:], data)
	cipher.NewCBCEncrypter(block, b)
	d := []byte(text)
	d[0] = data[0]
	cipher.NewCTR(block, d)
	e := []byte(text)
	rand.Read(e)
	gcm.Seal(nil, e[:12], data, nil)
}
`)
}
