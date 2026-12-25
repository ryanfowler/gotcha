package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestConstantTokenKey(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/golang-jwt/jwt/v5/jwt.go": `package jwt

type Token struct{}

func Parse(text string, key func(*Token) (any, error)) (*Token, error) { return nil, nil }

func (t *Token) SignedString(key any) (string, error) { return "", nil }
`,
		"github.com/gorilla/sessions/sessions.go": `package sessions

type CookieStore struct{}

func NewCookieStore(keyPairs ...[]byte) *CookieStore { return nil }
`,
		"github.com/labstack/echo-jwt/v4/jwt.go": `package echojwt

type Config struct{ SigningKey any }

func JWT(key any) any             { return nil }
func WithConfig(config Config) any { return nil }
`,
		"github.com/labstack/echo/v4/middleware/jwt.go": `package middleware

type JWTConfig struct{ SigningKey any }

func JWTWithConfig(config JWTConfig) any { return nil }
`,
		"github.com/gofiber/contrib/jwt/jwt.go": `package jwtware

type SigningKey struct {
	JWTAlg string
	Key    any
}

type Config struct{ SigningKey SigningKey }

func New(config Config) any { return nil }
`,
		"p/p.go": `package p

import (
	"crypto/rand"
	"flag"
	"os"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/sessions"
	jwtware "github.com/gofiber/contrib/jwt"
	echojwt "github.com/labstack/echo-jwt/v4"
	"github.com/labstack/echo/v4/middleware"
)

const text = "second-secret"

var (
	key        = []byte("my-secret")
	litKey     = []byte{9, 8, 7, 6, 5, 4, 3, 2}
	anyKey any = []byte("any-secret")
	secret     = "third-secret"
	Shared     = []byte("a different package can change it")
	changed    = []byte("default")
	random     = []byte("0123456789abcdef")
	initRandom = []byte("0123456789abcdef")
	_, _       = rand.Read(initRandom)
	initLoaded = []byte("0123456789abcdef")
	_          = loadSecret(&initLoaded)
	copied     = []byte("0123456789abcdef")
	fromFlag   = "default"
	fromEnv    = []byte(os.Getenv("KEY"))
	store      = sessions.NewCookieStore([]byte("my-secret")) // want "the key of the session cookie is a constant"
	pkgConfig  = echojwt.Config{SigningKey: []byte("pkg-config-secret")} // want "the key of the token is a constant"
)

func loadSecret(dst *[]byte) int {
	*dst = []byte(os.Getenv("KEY"))
	return 0
}

func init() {
	rand.Read(random)
	copy(copied, os.Getenv("KEY"))
}

func init() { flag.StringVar(&fromFlag, "key", "default", "") }

func Configure(k string) { changed = []byte(k) }

func Bad(t *jwt.Token) {
	t.SignedString(key)            // want "the key of the token is a constant"
	t.SignedString(key)            // the same key
	t.SignedString(anyKey)         // want "the key of the token is a constant"
	t.SignedString([]byte(text))   // want "the key of the token is a constant"
	t.SignedString([]byte(secret)) // want "the key of the token is a constant"
	t.SignedString([]byte{1, 2, 3, 4, 5, 6, 7, 8}) // want "the key of the token is a constant"
	t.SignedString(litKey)                         // want "the key of the token is a constant"
	sessions.NewCookieStore([]byte(os.Getenv("AUTH_KEY")), []byte("hardcoded-enc-key")) // want "the key of the session cookie is a constant"
}

func BadParse(text string) {
	jwt.Parse(text, func(*jwt.Token) (any, error) { return key, nil }) // the same key
	jwt.Parse(text, func(*jwt.Token) (any, error) {
		return []byte("parse-secret"), nil // want "the key of the token is a constant"
	})
	jwt.Parse(text, func(*jwt.Token) (any, error) { return []byte(os.Getenv("KEY")), nil })
	jwt.Parse(text, nil)
}

func BadMiddleware() {
	echojwt.JWT([]byte("echo-secret"))                                      // want "the key of the token is a constant"
	echojwt.WithConfig(echojwt.Config{SigningKey: []byte("config-secret")}) // want "the key of the token is a constant"
	middleware.JWTWithConfig(middleware.JWTConfig{SigningKey: []byte("old-secret")})               // want "the key of the token is a constant"
	jwtware.New(jwtware.Config{SigningKey: jwtware.SigningKey{Key: []byte("fiber-secret")}}) // want "the key of the token is a constant"
	echojwt.WithConfig(echojwt.Config{SigningKey: []byte(os.Getenv("KEY"))})
}

func fillKey(b []byte) { rand.Read(b) }

func Good(t *jwt.Token, own []byte) {
	made := make([]byte, 32)
	fillKey(made)
	t.SignedString(made)
	t.SignedString(own)
	t.SignedString(Shared)
	t.SignedString(changed)
	t.SignedString(random)
	t.SignedString(initRandom)
	t.SignedString(initLoaded)
	t.SignedString(copied)
	t.SignedString(fromEnv)
	t.SignedString([]byte(fromFlag))
	t.SignedString([]byte(os.Getenv("KEY")))
	sessions.NewCookieStore([]byte(os.Getenv("KEY")))
	sessions.NewCookieStore([]byte(os.Getenv("AUTH_KEY")), []byte(os.Getenv("ENC_KEY")))
	sessions.NewCookieStore()
}
`,
		"p/fake.go": `package p

import "github.com/golang-jwt/jwt/v5"

func Fake(t *jwt.Token) { t.SignedString([]byte("a key for tests")) }
`,
		"p/helpers.go": `package p

import (
	"testing"

	"github.com/gorilla/sessions"
)

var helperStore = sessions.NewCookieStore([]byte("helper-test-key"))

func newHelper(t *testing.T) *sessions.CookieStore { return helperStore }
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleConstantTokenKey: true}})
	analyzertest.Run(t, dir, a, "p")
}
