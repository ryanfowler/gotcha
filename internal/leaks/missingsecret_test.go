package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestMissingSecret(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleMissingSecret, `package p

import (
	"crypto/subtle"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
)

func direct(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-API-Key") != os.Getenv("API_KEY") { // want "if the environment has no variable API_KEY, a request without the secret passes this comparison"
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	fmt.Fprintln(w, "secret")
}

func again(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-API-Key") != os.Getenv("API_KEY") {
		w.WriteHeader(http.StatusUnauthorized)
	}
}

var adminToken = os.Getenv("ADMIN_TOKEN")

func isAdmin(r *http.Request) bool {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	log.Println("token of the length", token)
	return subtle.ConstantTimeCompare([]byte(token), []byte(adminToken)) == 1 // want "has no variable ADMIN_TOKEN"
}

func basic(w http.ResponseWriter, r *http.Request) {
	user, password, ok := r.BasicAuth()
	if !ok || user != os.Getenv("ADMIN_USER") || password != os.Getenv("ADMIN_PASSWORD") { // want "has no variable ADMIN_PASSWORD"
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func emptyText(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("X-API-Key")
	if key == "" || key != os.Getenv("EMPTY_KEY") {
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func prefix(w http.ResponseWriter, r *http.Request) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") || strings.TrimPrefix(header, "Bearer ") != os.Getenv("PREFIX_KEY") {
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func joined(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+os.Getenv("JOINED_KEY") {
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func examined(w http.ResponseWriter, r *http.Request) {
	secret := os.Getenv("EXAMINED_SECRET")
	if secret == "" || r.Header.Get("X-API-Key") != secret {
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func atStart(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-API-Key") != os.Getenv("START_SECRET") {
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func inList(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-API-Key") != os.Getenv("LIST_SECRET") {
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func main() {
	if len(os.Getenv("START_SECRET")) == 0 {
		log.Fatal("no secret")
	}
	for _, name := range []string{"LIST_SECRET"} {
		if os.Getenv(name) == "" {
			log.Fatal(name)
		}
	}
}

func otherCase(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("x-api-key") == "" {
		return
	}
	if r.Header.Get("X-API-Key") != os.Getenv("CASE_API_KEY") {
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func trimmed(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-API-Key") != strings.TrimSpace(os.Getenv("TRIMMED_API_KEY")) { // want "has no variable TRIMMED_API_KEY"
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func two(r *http.Request) bool {
	key := r.Header.Get("X-API-Key")
	return key == os.Getenv("FIRST_API_KEY") || key == os.Getenv("SECOND_API_KEY") // want "FIRST_API_KEY" "SECOND_API_KEY"
}

func otherName(r *http.Request) bool {
	return r.Header.Get("X-API-Key") == os.Getenv("SERVICE") // want "has no variable SERVICE"
}

func twoTexts(r *http.Request) bool {
	if r.FormValue("key") == os.Getenv("TWO_KEY") {
		return false
	}
	return r.Header.Get("Authorization") == os.Getenv("TWO_KEY") // want "has no variable TWO_KEY"
}

func otherHeader(r *http.Request) bool {
	return r.Header.Get("X-Region") == os.Getenv("SECRET_REGION")
}

func inPath(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("token") != os.Getenv("PATH_TOKEN") {
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func noSecret(r *http.Request) bool {
	return r.FormValue("author") == os.Getenv("AUTHOR") || r.FormValue("key") == os.Getenv("SORT_KEY")
}

func setting(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("region") == os.Getenv("REGION") {
		w.WriteHeader(http.StatusOK)
	}
}
`)
}

func TestMissingTokenKey(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleMissingSecret, map[string]string{
		"github.com/golang-jwt/jwt/v5/jwt.go": `package jwt

type Token struct{ Valid bool }
type Claims interface{}
type MapClaims map[string]any
type SigningMethod interface{}
type Keyfunc func(*Token) (any, error)

var SigningMethodHS256 SigningMethod

func NewWithClaims(method SigningMethod, claims Claims) *Token { return nil }
func (t *Token) SignedString(key any) (string, error)        { return "", nil }
func Parse(text string, key Keyfunc) (*Token, error)         { return nil, nil }
`,
		"p/p.go": `package p

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

func sign() (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{}).SignedString([]byte(os.Getenv("SIGN_SECRET"))) // want "has no variable SIGN_SECRET, the key of the token is empty"
}

var jwtKey = []byte(os.Getenv("VAR_SECRET"))

func parse(text string) (*jwt.Token, error) {
	return jwt.Parse(text, func(*jwt.Token) (any, error) {
		return jwtKey, nil // want "has no variable VAR_SECRET, the key of the token is empty"
	})
}

func signExamined() (string, error) {
	secret := os.Getenv("EXAMINED_SECRET")
	if secret == "" {
		return "", errors.New("no secret")
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{}).SignedString([]byte(secret))
}

func verify(body, signature []byte) bool {
	mac := hmac.New(sha256.New, []byte(os.Getenv("HOOK_SECRET"))) // want "the key of the signature is empty"
	mac.Write(body)
	return hmac.Equal(mac.Sum(nil), signature)
}

func verifyHex(body []byte, signature string) bool {
	mac := hmac.New(sha256.New, hexKey) // want "has no variable HEX_SECRET"
	mac.Write(body)
	return hmac.Equal([]byte("sha256="+hex.EncodeToString(mac.Sum(nil))), []byte(signature))
}

var hexKey = []byte(strings.TrimSpace(os.Getenv("HEX_SECRET")))

func verifyExamined(body, signature []byte) bool {
	secret := []byte(os.Getenv("NIL_SECRET"))
	if bytes.Equal(secret, nil) {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hmac.Equal(mac.Sum(nil), signature)
}

func otherComparison(id, a, b []byte) ([]byte, bool) {
	mac := hmac.New(sha256.New, []byte(os.Getenv("SALT")))
	mac.Write(id)
	return mac.Sum(nil), bytes.Equal(a, b)
}

var loadedKey = []byte(os.Getenv("LOADED_SECRET"))

func load(data []byte) error { return json.Unmarshal(data, &loadedKey) }

func signLoaded() (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{}).SignedString(loadedKey)
}

func signOwn(body []byte) []byte {
	mac := hmac.New(sha256.New, []byte(os.Getenv("OWN_SECRET")))
	mac.Write(body)
	return mac.Sum(nil)
}
`,
	}, "p")
}
