package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestTokenKeys checks the types of the keys for each signing method.
func TestTokenKeys(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/golang-jwt/jwt/v5/jwt.go": `package jwt

type SigningMethod interface{ Alg() string }

type SigningMethodHMAC struct{}

func (*SigningMethodHMAC) Alg() string { return "" }

type SigningMethodRSA struct{}

func (*SigningMethodRSA) Alg() string { return "" }

type SigningMethodECDSA struct{}

func (*SigningMethodECDSA) Alg() string { return "" }

var (
	SigningMethodHS256 = &SigningMethodHMAC{}
	SigningMethodRS256 = &SigningMethodRSA{}
	SigningMethodES256 = &SigningMethodECDSA{}
)

type Claims interface{}

type Token struct{ Method SigningMethod }

type Keyfunc func(*Token) (any, error)

func NewWithClaims(method SigningMethod, claims Claims) *Token { return &Token{} }

func (t *Token) SignedString(key any) (string, error) { return "", nil }

func Parse(text string, key Keyfunc) (*Token, error) { return nil, nil }

func ParseWithClaims(text string, claims Claims, key Keyfunc) (*Token, error) { return nil, nil }
`,
		"p/p.go": `package p

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"errors"

	"github.com/golang-jwt/jwt/v5"
)

type secret []byte

func Bad(text string, named secret, key *rsa.PrivateKey, pub *rsa.PublicKey) {
	jwt.NewWithClaims(jwt.SigningMethodES256, nil).SignedString([]byte(text)) // want "needs a key of the type .crypto/ecdsa.PrivateKey, and this key has the type ..byte"
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, nil)
	token.SignedString(text)                                              // want "needs a key of the type ..byte, and this key has the type string"
	token.SignedString(named)                                             // want "has the type p.secret"
	jwt.NewWithClaims(jwt.SigningMethodRS256, nil).SignedString(*key)     // want "has the type crypto/rsa.PrivateKey"
	jwt.NewWithClaims(jwt.SigningMethodRS256, nil).SignedString(pub)      // want "has the type .crypto/rsa.PublicKey"
}

func Good(text string, key *rsa.PrivateKey, curve *ecdsa.PrivateKey, any any, method jwt.SigningMethod) {
	jwt.NewWithClaims(jwt.SigningMethodHS256, nil).SignedString([]byte(text))
	jwt.NewWithClaims(jwt.SigningMethodHS256, nil).SignedString([]uint8(text))
	jwt.NewWithClaims(jwt.SigningMethodHS256, nil).SignedString(any)
	jwt.NewWithClaims(jwt.SigningMethodRS256, nil).SignedString(key)
	jwt.NewWithClaims(jwt.SigningMethodES256, nil).SignedString(curve)
	jwt.NewWithClaims(method, nil).SignedString(text)
}

func BadParse(text, key string) {
	jwt.Parse(text, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return "", errors.New("unexpected method")
		}
		return key, nil // want "gives a string as the key"
	})
}

func give(token *jwt.Token) (any, error) { return []byte("a"), nil }

func GoodParse(text string) {
	jwt.Parse(text, give)
	jwt.ParseWithClaims(text, nil, func(token *jwt.Token) (any, error) { return nil, errors.New("no key") })
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleTokenKey: true}})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}
