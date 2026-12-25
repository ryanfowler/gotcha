package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestConstantLoginPassword checks the logins with a password in the source code.
func TestConstantLoginPassword(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
)

type login struct{ Username, Password string }

var config login

func Login(w http.ResponseWriter, r *http.Request) {
	var req login
	json.NewDecoder(r.Body).Decode(&req)
	if req.Username == "admin" && req.Password == "secret" { // want "the login compares the password with a constant"
		w.WriteHeader(200)
	}
}

func Form(w http.ResponseWriter, r *http.Request) {
	user := r.FormValue("username")
	password := r.FormValue("password")
	if user != "admin" || password != "secret" { // want "the login compares the password with a constant"
		w.WriteHeader(401)
	}
}

func Basic(w http.ResponseWriter, r *http.Request) {
	user, pass, ok := r.BasicAuth()
	if !ok || user != "admin" || pass != "secret" { // want "the login compares the password with a constant"
		w.WriteHeader(401)
	}
}

func Validate(username, password string) bool {
	return subtle.ConstantTimeCompare([]byte(username), []byte("admin")) == 1 &&
		subtle.ConstantTimeCompare([]byte(password), []byte("secret")) == 1 // want "the login compares the password with a constant"
}

func GoodEmpty(username, password string) bool { return username == "" || password == "" }

func GoodConfig(username, password string) bool {
	return username == "admin" && password == config.Password
}

// The constant shows that the person did not change the password.
func GoodUpdate(r *http.Request) {
	var req login
	json.NewDecoder(r.Body).Decode(&req)
	if req.Password == "unchanged" {
		req.Password = ""
	}
}

func IsDefaultLogin(username, password string) bool {
	return username == "admin" && password == "admin"
}

func GoodSettings() bool { return config.Username == "admin" && config.Password == "admin" }
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleConstantPassword: true}}), "p")
}
