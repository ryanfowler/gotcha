package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestTimingMACCompare(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleTimingCompare, `package p

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strings"
	"sync"
)

func Bad(r *http.Request, key, body []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return expected == r.Header.Get("X-Signature") // want "the operator == stops at the first different byte"
}

func sign(key, body []byte) (string, error) {
	mac := hmac.New(sha256.New, key)
	if _, err := mac.Write(body); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}

func BadHelper(r *http.Request, key, body []byte) error {
	expected, err := sign(key, body)
	if err != nil {
		return err
	}
	if got := r.Header.Get("X-Signature"); got != expected { // want "the operator != stops at the first different byte"
		return fmt.Errorf("wrong signature")
	}
	return nil
}

func VerifyBytes(key, body, signature []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	return bytes.Equal(signature, mac.Sum(nil)) // want "bytes.Equal stops at the first different byte"
}

type message struct {
	Data      []byte
	Signature string
}

func receive(key []byte, m *message) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(m.Data)
	return hex.EncodeToString(mac.Sum(nil)) == m.Signature // want "the operator == stops at the first different byte"
}

func readEvent(key, body []byte, header string) bool {
	expected, err := sign(key, body)
	return err == nil && header == expected // want "the operator == stops at the first different byte"
}

// An attacker cannot measure the time of these functions.
func searchKey(keys [][]byte, body, signature []byte) []byte {
	for _, key := range keys {
		mac := hmac.New(sha256.New, key)
		mac.Write(body)
		if bytes.Equal(mac.Sum(nil), signature) {
			return key
		}
	}
	return nil
}

func VerifyAuditChain(key, body []byte, sum string) bool {
	expected, _ := sign(key, body)
	return expected == sum
}

var noSum [32]byte

func VerifyOwnValues(key, body []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	h := sha256.New()
	h.Write(body)
	return bytes.Equal(mac.Sum(nil), h.Sum(nil)) || bytes.Equal(mac.Sum(nil), noSum[:])
}

func fetch(response *http.Response, key, body []byte) bool {
	expected, _ := sign(key, body)
	return response.Header.Get("X-Signature") == expected
}

func BadWrapped(r *http.Request, key, body []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	got := strings.TrimPrefix(r.Header.Get("X-Signature"), "sha256=")
	return got == hex.EncodeToString(mac.Sum(nil)) // want "the operator == stops at the first different byte"
}

func Good(r *http.Request, key, body, signature []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	sum := mac.Sum(nil)
	if hex.EncodeToString(sum) == "" {
		return false
	}
	return hmac.Equal(sum, signature)
}

func GoodFixed(key, body []byte, other hash.Hash) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	return bytes.Equal(mac.Sum(nil), []byte("expected")) || bytes.Equal(mac.Sum(nil), []byte{}) || bytes.Equal(mac.Sum(nil), []byte{0, 1}) || bytes.Equal(mac.Sum(nil), other.Sum(nil))
}

func ValidateArray(key, body, encoded []byte) bool {
	var got [32]byte
	if _, err := hex.Decode(got[:], encoded); err != nil {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	return bytes.Equal(mac.Sum(nil), got[:]) // want "bytes.Equal stops at the first different byte"
}

var signMu sync.Mutex

func signWithDefer(key, body []byte) (string, error) {
	signMu.Lock()
	defer signMu.Unlock()
	mac := hmac.New(sha256.New, key)
	if _, err := mac.Write(body); err != nil {
		return "", err
	}
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func BadDeferHelper(r *http.Request, key, body []byte) error {
	expected, err := signWithDefer(key, body)
	if err != nil {
		return err
	}
	if r.Header.Get("X-Signature") != expected { // want "the operator != stops at the first different byte"
		return fmt.Errorf("wrong signature")
	}
	return nil
}

func BadFold(r *http.Request, key, body []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	return strings.EqualFold(fmt.Sprintf("%x", mac.Sum(nil)), r.Header.Get("X-Signature")) // want "strings.EqualFold stops at the first different byte"
}

func GoodHash(r io.Reader, want string) bool {
	h := sha256.New() // no key, so there is no secret
	io.Copy(h, r)
	return hex.EncodeToString(h.Sum(nil)) == want
}

type host struct{ salt, hash []byte }

func GoodSalt(h host, name []byte) bool {
	mac := hmac.New(sha256.New, h.salt) // the salt is not secret
	mac.Write(name)
	return bytes.Equal(mac.Sum(nil), h.hash)
}

func checkSignature(got string, key, body []byte) bool {
	x, _ := sign(key, body)
	y, _ := sign(key, body[1:])
	return got == x || got == y // want "the operator == stops at the first different byte"
}

func GoodBoth(key, a, b []byte) bool {
	x, _ := sign(key, a)
	y, _ := sign(key, b)
	return x == y
}
`)
}
