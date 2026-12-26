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
	if secret == "" || r.Header.Get("X-Secret") != secret {
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func atStart(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Secret") != os.Getenv("START_SECRET") {
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func inList(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Secret") != os.Getenv("LIST_SECRET") {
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
