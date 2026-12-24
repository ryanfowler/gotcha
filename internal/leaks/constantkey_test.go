package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestConstantTokenKey(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/golang-jwt/jwt/v5/jwt.go": `package jwt

type Token struct{}

func (t *Token) SignedString(key any) (string, error) { return "", nil }
`,
		"github.com/gorilla/sessions/sessions.go": `package sessions

type CookieStore struct{}

func NewCookieStore(keyPairs ...[]byte) *CookieStore { return nil }
`,
		"p/p.go": `package p

import (
	"crypto/rand"
	"flag"
	"os"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/sessions"
)

const text = "my-secret"

var (
	key      = []byte("my-secret")
	secret   = "my-secret"
	Shared   = []byte("a different package can change it")
	changed  = []byte("default")
	random   = []byte("0123456789abcdef")
	copied   = []byte("0123456789abcdef")
	fromFlag = "default"
	fromEnv  = []byte(os.Getenv("KEY"))
	store    = sessions.NewCookieStore([]byte("my-secret")) // want "the key of the session cookie is a constant"
)

func init() {
	rand.Read(random)
	copy(copied, os.Getenv("KEY"))
}

func init() { flag.StringVar(&fromFlag, "key", "default", "") }

func Configure(k string) { changed = []byte(k) }

func Bad(t *jwt.Token) {
	t.SignedString(key)            // want "the key of the token is a constant"
	t.SignedString(key)            // the same key
	t.SignedString([]byte(text))   // want "the key of the token is a constant"
	t.SignedString([]byte(secret)) // want "the key of the token is a constant"
}

func Good(t *jwt.Token, own []byte) {
	t.SignedString(own)
	t.SignedString(Shared)
	t.SignedString(changed)
	t.SignedString(random)
	t.SignedString(copied)
	t.SignedString(fromEnv)
	t.SignedString([]byte(fromFlag))
	t.SignedString([]byte(os.Getenv("KEY")))
	sessions.NewCookieStore([]byte(os.Getenv("KEY")))
	sessions.NewCookieStore()
}
`,
		"p/fake.go": `package p

import "github.com/golang-jwt/jwt/v5"

func Fake(t *jwt.Token) { t.SignedString([]byte("a key for tests")) }
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleConstantTokenKey: true}})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}
