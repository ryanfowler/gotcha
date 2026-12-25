package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

const fakeJWT = `package jwt

type Claims interface{ Valid() error }

type MapClaims map[string]any

func (m MapClaims) Valid() error { return nil }

type SigningMethod interface{ Alg() string }

var SigningMethodHS256 SigningMethod

type Token struct {
	Header map[string]any
	Claims Claims
}

func NewWithClaims(method SigningMethod, claims Claims) *Token { return &Token{Claims: claims} }

type ParserOption func()

func WithExpirationRequired() ParserOption { return nil }

func (t *Token) SignedString(key any) (string, error) { return "", nil }
`

func TestTokenWithoutEnd(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/golang-jwt/jwt/v5/jwt.go": fakeJWT,
		"p/p.go": `package p

import (
	"log"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var key = []byte(read())

func read() string { return "" }

func GenerateToken(id int) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_id": id}) // want "the claims of this token have no \"exp\""
	return token.SignedString(key)
}

func Login(id int, email string) (string, error) {
	claims := jwt.MapClaims{}
	claims["id"] = id
	claims["Email"] = email
	log.Println(claims)
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims) // want "the claims of this token have no \"exp\""
	token.Header["kid"] = "1"
	return token.SignedString(key)
}

func LoginWithEnd(id int) (string, error) {
	claims := jwt.MapClaims{"user_id": id}
	claims["exp"] = time.Now().Add(time.Hour).Unix()
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}

func addEnd(claims jwt.MapClaims) {}

func LoginWithHelper(id int) (string, error) {
	claims := jwt.MapClaims{"user_id": id}
	addEnd(claims)
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}

func LoginWithExtra(id int, extra map[string]any) (string, error) {
	claims := jwt.MapClaims{"user_id": id}
	for k, v := range extra {
		claims[k] = v
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}

func LoginChanged(id int) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_id": id})
	token.Claims.(jwt.MapClaims)["exp"] = time.Now().Add(time.Hour).Unix()
	return token.SignedString(key)
}

// The server can refuse the session.
func LoginSession(id int, session string) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_id": id, "session_id": session}).SignedString(key)
}

func MakeAPIKey(id int) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_id": id}).SignedString(key)
}

func SignRequest(user, secretID, secretKey string) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": secretID, "user": user}).SignedString(secretKey)
}

func Sign(document string) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"document": document}).SignedString(key)
}

type APIKeys struct{}

func (APIKeys) Generate(id int) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_id": id}).SignedString(key)
}

func setEnds(values ...any) {}

func LoginVariadic(id int) (string, error) {
	claims := jwt.MapClaims{"user_id": id}
	setEnds(claims)
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}

func SignAgent(agent, guid string) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_agent": agent, "guid": guid}).SignedString(key)
}

func LoginExport(id int) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"userID": id, "can_export": true}).SignedString(key) // want "the claims of this token have no \"exp\""
}

func lookup(texts map[string]string) string { return texts["exp"] }

func SignAny(claims jwt.MapClaims) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}
`,
		"q/q.go": `package q

import "github.com/golang-jwt/jwt/v5"

func Login(id int, now int64) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_id": id, "iat": now}).SignedString([]byte("x"))
}

func isOld(claims jwt.MapClaims, now int64) bool { return now-claims["iat"].(int64) > 3600 }
`,
		"r/r.go": `package r

import "github.com/golang-jwt/jwt/v5"

func Login(id int) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_id": id}).SignedString([]byte("x"))
}

var options = []jwt.ParserOption{jwt.WithExpirationRequired()}
`,
		"s/s.go": `package s

import "github.com/golang-jwt/jwt/v5"

type User struct{ Token string }

func Login(id int) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_id": id}).SignedString([]byte("x"))
}

func check(user *User, text string) bool { return user.Token == text }
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleTokenWithoutEnd: true}}), "p", "q", "r", "s")
}
