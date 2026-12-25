package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

const fakeJWT = `package jwt

type Claims interface {
	Valid() error
	GetExpirationTime() (*NumericDate, error)
	GetIssuedAt() (*NumericDate, error)
}

type MapClaims map[string]any

func (m MapClaims) Valid() error                             { return nil }
func (m MapClaims) GetExpirationTime() (*NumericDate, error) { return nil, nil }
func (m MapClaims) GetIssuedAt() (*NumericDate, error)       { return nil, nil }

type SigningMethod interface{ Alg() string }

var SigningMethodHS256 SigningMethod

type Token struct {
	Header map[string]any
	Claims Claims
}

type NumericDate struct{}

type RegisteredClaims struct {
	Issuer, Subject, ID string
	ExpiresAt, IssuedAt *NumericDate
}

func (RegisteredClaims) Valid() error                             { return nil }
func (RegisteredClaims) GetExpirationTime() (*NumericDate, error) { return nil, nil }
func (RegisteredClaims) GetIssuedAt() (*NumericDate, error)       { return nil, nil }

func (*RegisteredClaims) VerifyExpiresAt(now int64, required bool) bool { return false }

func NewWithClaims(method SigningMethod, claims Claims, options ...TokenOption) *Token { return &Token{Claims: claims} }

type TokenOption func(*Token)

func New(method SigningMethod, options ...TokenOption) *Token { return &Token{Claims: MapClaims{}} }

type ParserOption func()

func WithExpirationRequired() ParserOption { return nil }

func (t *Token) SignedString(key any) (string, error) { return "", nil }
`

func TestTokenWithoutEnd(t *testing.T) {
	t.Parallel()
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

// The server possibly keeps the identifier of the token.
func LoginTwoIdentifiers(id int, token string) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_id": id, "id": token}).SignedString(key)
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
		"t/t.go": `package t

import "github.com/golang-jwt/jwt/v5"

func Login(id int, now int64) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_id": id, "iat": now}).SignedString([]byte("x"))
}

func check(token *jwt.Token) bool {
	iat, err := token.Claims.GetIssuedAt()
	return err == nil && iat != nil
}
`,
		"u/u.go": `package u

import "github.com/golang-jwt/jwt/v5"

func Login(id int) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_id": id}).SignedString([]byte("x"))
}

func check(token *jwt.Token) bool {
	exp, err := token.Claims.GetExpirationTime()
	return err == nil && exp != nil
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleTokenWithoutEnd: true}}), "p", "q", "r", "s", "t", "u")
}

func TestTokenWithoutEndInStruct(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/golang-jwt/jwt/v5/jwt.go": fakeJWT,
		"p/p.go": `package p

import (
	"log"

	"github.com/golang-jwt/jwt/v5"
)

var key = []byte("x")

type Claims struct {
	UserID int
	Name   string
	jwt.RegisteredClaims
}

type PointerClaims struct {
	Username string
	*jwt.RegisteredClaims
}

type CheckedClaims struct {
	UserID int
	jwt.RegisteredClaims
}

func (CheckedClaims) Valid() error { return nil }

type validator struct{}

func (validator) Validate() error { return nil }

type ValidatedClaims struct {
	UserID int
	jwt.RegisteredClaims
	validator
}

func sign(claims jwt.Claims) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}

func Login(id int) (string, error) {
	claims := &Claims{UserID: id}
	log.Println(claims)
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key) // want "the claims of this token have no \"exp\""
}

func LoginValue(id int, now *jwt.NumericDate) (string, error) {
	claims := Claims{UserID: id, RegisteredClaims: jwt.RegisteredClaims{Issuer: "x", IssuedAt: now}}
	claims.Name = "y"
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key) // want "the claims of this token have no \"exp\""
}

func LoginStandard(id int) (string, error) {
	standard := jwt.RegisteredClaims{Issuer: "x"}
	claims := Claims{id, "y", standard}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key) // want "the claims of this token have no \"exp\""
}

func LoginPointer(name string) (string, error) {
	claims := PointerClaims{Username: name, RegisteredClaims: &jwt.RegisteredClaims{}}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key) // want "the claims of this token have no \"exp\""
}

func LoginEnd(id int, end *jwt.NumericDate) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, Claims{UserID: id, RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: end}}).SignedString(key)
}

func LoginEndLater(id int, end *jwt.NumericDate) (string, error) {
	claims := &Claims{UserID: id}
	claims.ExpiresAt = end
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}

func LoginEndPointer(name string, end *jwt.NumericDate) (string, error) {
	claims := PointerClaims{Username: name, RegisteredClaims: &jwt.RegisteredClaims{}}
	claims.ExpiresAt = end
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}

func standard() jwt.RegisteredClaims { return jwt.RegisteredClaims{} }

func LoginOther(id int) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, Claims{UserID: id, RegisteredClaims: standard()}).SignedString(key)
}

func LoginStandardEnd(id int, end *jwt.NumericDate) (string, error) {
	standard := jwt.RegisteredClaims{Issuer: "x"}
	standard.ExpiresAt = end
	claims := Claims{id, "y", standard}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}

func addEnd(claims *Claims) {}

func LoginHelper(id int) (string, error) {
	claims := &Claims{UserID: id}
	addEnd(claims)
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}

func LoginIdentifier(id int, token string) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, Claims{UserID: id, RegisteredClaims: jwt.RegisteredClaims{ID: token}}).SignedString(key)
}

func LoginChecked(id int) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, CheckedClaims{UserID: id}).SignedString(key)
}

func LoginValidated(id int) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, ValidatedClaims{UserID: id}).SignedString(key)
}

func LoginNobody() (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, Claims{Name: "x"}).SignedString(key)
}

func LoginParameter(claims Claims) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}

func LoginAssigned(id int, other Claims) (string, error) {
	claims := Claims{UserID: id}
	claims = other
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}
`,
		"q/q.go": `package q

import "github.com/golang-jwt/jwt/v5"

type Claims struct {
	UserID int
	jwt.RegisteredClaims
}

func Login(id int, now *jwt.NumericDate) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, Claims{UserID: id, RegisteredClaims: jwt.RegisteredClaims{IssuedAt: now}}).SignedString([]byte("x"))
}

func isOld(claims *Claims) bool { return claims.IssuedAt == nil }
`,
		"r/r.go": `package r

import "github.com/golang-jwt/jwt/v5"

type Claims struct {
	UserID int
	jwt.RegisteredClaims
}

func Login(id int) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, &Claims{UserID: id}).SignedString([]byte("x"))
}

func check(claims *Claims, now int64) bool { return claims.VerifyExpiresAt(now, true) }
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleTokenWithoutEnd: true}}), "p", "q", "r")
}

// TestTokenWithoutEndSetLater examines tokens that get their claims after jwt.New.
func TestTokenWithoutEndSetLater(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/golang-jwt/jwt/v5/jwt.go": fakeJWT,
		"p/p.go": `package p

import "github.com/golang-jwt/jwt/v5"

var key = []byte(read())

func read() string { return "" }

func Login(id int, email string) (string, error) {
	token := jwt.New(jwt.SigningMethodHS256) // want "the claims of this token have no \"exp\""
	claims := token.Claims.(jwt.MapClaims)
	claims["user_id"] = id
	claims["email"] = email
	return token.SignedString(key)
}

func LoginChecked(id int) (string, error) {
	token := jwt.New(jwt.SigningMethodHS256) // want "the claims of this token have no \"exp\""
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return "", nil
	}
	claims["user_id"] = id
	return token.SignedString(key)
}

func LoginInParts(id int, email string) (string, error) {
	token := jwt.New(jwt.SigningMethodHS256) // want "the claims of this token have no \"exp\""
	token.Header["kid"] = "a"
	token.Claims.(jwt.MapClaims)["user_id"] = id
	token.Claims.(jwt.MapClaims)["email"] = email
	return token.SignedString(key)
}

func LoginWithMap(id int) (string, error) {
	token := jwt.New(jwt.SigningMethodHS256) // want "the claims of this token have no \"exp\""
	token.Claims = jwt.MapClaims{"user_id": id}
	return token.SignedString(key)
}

type claims struct {
	UserID int
	jwt.RegisteredClaims
}

func LoginWithStruct(id int) (string, error) {
	token := jwt.New(jwt.SigningMethodHS256) // want "the claims of this token have no \"exp\""
	token.Claims = &claims{UserID: id}
	return token.SignedString(key)
}

func GoodEnd(id int, end int64) (string, error) {
	token := jwt.New(jwt.SigningMethodHS256)
	token.Claims.(jwt.MapClaims)["user_id"] = id
	token.Claims.(jwt.MapClaims)["exp"] = end
	return token.SignedString(key)
}

func GoodStruct(id int, end *jwt.NumericDate) (string, error) {
	token := jwt.New(jwt.SigningMethodHS256)
	token.Claims = &claims{id, jwt.RegisteredClaims{ExpiresAt: end}}
	return token.SignedString(key)
}

func setEnd(claims jwt.MapClaims) { claims["exp"] = 1 }

func GoodHelper(id int) (string, error) {
	token := jwt.New(jwt.SigningMethodHS256)
	claims := token.Claims.(jwt.MapClaims)
	claims["user_id"] = id
	setEnd(claims)
	return token.SignedString(key)
}

func setClaims(token *jwt.Token) {}

func GoodTokenHelper(id int) (string, error) {
	token := jwt.New(jwt.SigningMethodHS256)
	token.Claims.(jwt.MapClaims)["user_id"] = id
	setClaims(token)
	return token.SignedString(key)
}

func GoodNoPerson(scope string) (string, error) {
	token := jwt.New(jwt.SigningMethodHS256)
	token.Claims.(jwt.MapClaims)["scope"] = scope
	return token.SignedString(key)
}

func GoodOtherMap(id int, more map[string]any) (string, error) {
	token := jwt.New(jwt.SigningMethodHS256)
	claims := token.Claims.(jwt.MapClaims)
	claims["user_id"] = id
	for name, value := range more {
		claims[name] = value
	}
	return token.SignedString(key)
}

func withEnd(end int64) jwt.TokenOption {
	return func(token *jwt.Token) { token.Claims.(jwt.MapClaims)["exp"] = end }
}

func GoodOption(id int, end int64) (string, error) {
	token := jwt.New(jwt.SigningMethodHS256, withEnd(end))
	token.Claims.(jwt.MapClaims)["user_id"] = id
	return token.SignedString(key)
}

func GoodOptionWithClaims(id int, end int64) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_id": id}, withEnd(end)).SignedString(key)
}

func startLogin(userID, uri string) (string, error) {
	state := jwt.New(jwt.SigningMethodHS256)
	claims := state.Claims.(jwt.MapClaims)
	claims["user_id"] = userID
	claims["uri"] = uri
	return state.SignedString(key)
}

type robotClient struct{}

func (*robotClient) token(id int) (string, error) {
	token := jwt.New(jwt.SigningMethodHS256)
	token.Claims.(jwt.MapClaims)["uid"] = id
	return token.SignedString(key)
}

func main() {
	token := jwt.New(jwt.SigningMethodHS256)
	token.Claims.(jwt.MapClaims)["user"] = "jack"
	println(token.SignedString(key))
}

func GoodEmpty() (string, error) { return jwt.New(jwt.SigningMethodHS256).SignedString(key) }
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleTokenWithoutEnd: true}}), "p")
}
