package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestUncheckedToken(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleUncheckedToken, map[string]string{
		"github.com/golang-jwt/jwt/v5/jwt.go": `package jwt

type Claims interface{ GetSubject() (string, error) }

type MapClaims map[string]any

func (m MapClaims) GetSubject() (string, error) { return "", nil }

type Method interface{ Verify(text, signature string) error }

type Token struct {
	Method    Method
	Signature string
	Claims Claims
	Valid  bool
}

type Keyfunc func(*Token) (any, error)

func Parse(text string, key Keyfunc) (*Token, error)                          { return nil, nil }
func ParseWithClaims(text string, claims Claims, key Keyfunc) (*Token, error) { return nil, nil }
`,
		"p/p.go": `package p

import (
	"errors"
	"io"
	"net/http"

	"github.com/golang-jwt/jwt/v5"
)

var secret []byte

func key(*jwt.Token) (any, error) { return secret, nil }

func ValidateToken(text string) (jwt.Claims, error) {
	token, _ := jwt.Parse(text, func(token *jwt.Token) (any, error) { return secret, nil }) // want "the code ignores the error of Parse, which gives the claims also if the signature is wrong"
	if token == nil {
		return nil, errors.New("no token")
	}
	return token.Claims, nil
}

func CheckAuth(text string) string {
	claims := jwt.MapClaims{}
	_, _ = jwt.ParseWithClaims(text, claims, key) // want "ignores the error of ParseWithClaims"
	return claims["name"].(string)
}

func Auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := jwt.Parse(r.Header.Get("Authorization"), key) // want "ignores the error of Parse"
		if token.Claims == nil {
			return
		}
		next.ServeHTTP(w, r)
	})
}

func AuthFunc(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		jwt.Parse(r.Header.Get("Authorization"), key) // want "ignores the error of Parse"
		if r.Method == http.MethodPut {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func ValidateTokenWith(w io.Writer, text string, secret []byte) jwt.Claims {
	io.WriteString(w, text)
	token, _ := jwt.ParseWithClaims(text, nil, func(*jwt.Token) (any, error) { return secret, nil }) // want "ignores the error of ParseWithClaims"
	return token.Claims
}

func VerifyTokenText(text, signed string) bool {
	token, _ := jwt.Parse(text, key)
	return token.Method.Verify(signed, token.Signature) == nil
}

// AuthOptions refuses no request because of the token.
func AuthOptions(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			return
		}
		token, _ := jwt.Parse(r.Header.Get("Authorization"), key)
		if token != nil {
			println(token.Claims)
		}
		next.ServeHTTP(w, r)
	})
}

// Limit refuses a request, but not because of the token.
func Limit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if text := r.Header.Get("Token"); text != "" {
			token, _ := jwt.Parse(text, key)
			if token != nil {
				println(token.Claims)
			}
		}
		if r.Header.Get("Block") != "" {
			http.Error(w, "no", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type role struct {
	jwt.MapClaims
	admin bool
}

func OnlyAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data role
		jwt.ParseWithClaims(r.Header.Get("Token"), &data, key) // want "ignores the error of ParseWithClaims"
		if !data.admin {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ReadToken refuses no request, because a different server checks the token.
func ReadToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := jwt.Parse(r.Header.Get("Authorization"), key)
		if token != nil {
			name, _ := token.Claims.GetSubject()
			r.Header.Set("User", name)
		}
		next.ServeHTTP(w, r)
	})
}

type parser struct{}

func (parser) read(text string) (jwt.Claims, error) { return nil, nil }

func CheckTokenOther(p parser, text string) jwt.Claims {
	if _, err := p.read(text); err != nil && err.Error() != "expired" {
		return nil
	}
	token, _ := jwt.Parse(text, key)
	return token.Claims
}

func isBlacklisted(text string) (bool, error) { return false, nil }

func ValidateTokenList(text string) (jwt.Claims, error) {
	token, _ := jwt.Parse(text, key) // want "ignores the error of Parse"
	blocked, err := isBlacklisted(text)
	if err != nil || blocked {
		return nil, err
	}
	return token.Claims, nil
}

func ValidateGood(text string) (*jwt.Token, error) { return jwt.Parse(text, key) }

func CheckTokenValid(text string) bool {
	token, _ := jwt.Parse(text, key)
	return token != nil && token.Valid
}

func CheckTokenError(text string) bool {
	_, err := jwt.Parse(text, key)
	return err == nil
}

func CheckTokenLater(text string) *jwt.Token {
	token, _ := jwt.Parse(text, key)
	return token
}

func CheckTokenTwice(text string) jwt.Claims {
	if !CheckTokenError(text) {
		return nil
	}
	token, _ := jwt.Parse(text, key)
	return token.Claims
}

func CheckTokenAgain(text string) jwt.Claims {
	if _, err := jwt.Parse(text, key); err != nil {
		return nil
	}
	token, _ := jwt.Parse(text, key)
	return token.Claims
}

// Handler runs after a middleware that checks the token.
func Handler(w http.ResponseWriter, r *http.Request) {
	token, _ := jwt.Parse(r.Header.Get("Authorization"), key)
	name, _ := token.Claims.GetSubject()
	w.Write([]byte(name))
}

// The functions that do not want a check give no key.
func CheckTokenTime(text string) {
	first, _ := jwt.Parse(text, nil)
	second, _ := jwt.Parse(text, func(*jwt.Token) (any, error) { return []byte{}, nil })
	third, _ := jwt.Parse(text, func(token *jwt.Token) (any, error) { return token, nil })
	fourth, _ := jwt.Parse(text, func(*jwt.Token) (any, error) { return []byte(""), nil })
	fifth, _ := jwt.Parse(text, func(*jwt.Token) (any, error) { return nil, errors.New("only the time") })
	println(first.Claims, second.Claims, third.Claims, fourth.Claims, fifth.Claims)
}
`,
	}, "p")
}
