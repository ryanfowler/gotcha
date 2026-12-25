package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestConstantIV(t *testing.T) {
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
}
`)
}
