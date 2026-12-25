package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestPlainPassword(t *testing.T) {
	runRule(t, report.RulePlainPassword, `package p

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
)

type Login struct{ Name, Password string }

func Bad(db *sql.DB, r *http.Request) {
	name, password := r.FormValue("name"), r.FormValue("password")
	db.QueryRow("SELECT id FROM users WHERE name = ? AND password = ?", name, password)              // want "the query compares the stored password with the text that FormValue gives"
	db.QueryRow("SELECT name FROM users WHERE name = ? AND password = ?", name, password) // the same defect
}

func BadNumber(db *sql.DB, r *http.Request) {
	name := r.FormValue("name")
	db.QueryRow("SELECT id FROM users WHERE password=$2 AND name=$1", name, r.FormValue("password")) // want "the query compares the stored password with the text that FormValue gives"
}

func BadField(db *sql.DB, r *http.Request) {
	var body Login
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return
	}
	db.Query("SELECT id FROM users WHERE name = ? AND password = ?", body.Name, body.Password) // want "the query compares the stored password with the field Password of the request"
	body.Password = "" // after the query
}

type User struct {
	ID       int    `+"`db:\"id\"`"+`
	Password string `+"`db:\"password\"`"+`
}

type Config struct{ Password string }

func find(name string) *User { return nil }

func BadCompare(r *http.Request) bool {
	var body Login
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return false
	}
	return find(body.Name).Password == body.Password // want "the code compares the stored password with the field Password of the request"
}

func GoodCompare(r *http.Request, config *Config) bool {
	var body Login
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return false
	}
	user := find(body.Name)
	return user.Password == "" || config.Password == body.Password || user.Password == hash(body.Password)
}

func hash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func Good(db *sql.DB, r *http.Request) {
	name := r.FormValue("name")
	db.QueryRow("SELECT id FROM users WHERE name = ? AND password = ?", name, hash(r.FormValue("password")))
	db.QueryRow("SELECT id FROM users WHERE name = ? AND password = MD5(?)", name, r.FormValue("password"))
	db.QueryRow("SELECT password FROM users WHERE name = ?", name)
	db.Exec("UPDATE users SET password = ? WHERE name = ?", r.FormValue("password"), name)

	var body Login
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return
	}
	body.Password = hash(body.Password)
	var nested struct{ Auth Login }
	if err := json.NewDecoder(r.Body).Decode(&nested); err != nil {
		return
	}
	nested.Auth.Password = hash(nested.Auth.Password)
	db.Query("SELECT id FROM users WHERE password = ? AND 1 = 1", nested.Auth.Password)
	db.Query("SELECT id FROM users WHERE name = ? AND password = ?", body.Name, body.Password)
}
`)
}
