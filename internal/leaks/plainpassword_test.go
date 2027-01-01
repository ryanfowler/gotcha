package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestPlainPassword(t *testing.T) {
	t.Parallel()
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

func BadPreDecodeInit(db *sql.DB, r *http.Request) {
	body := Login{Password: ""}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return
	}
	db.Query("SELECT id FROM users WHERE name = ? AND password = ?", body.Name, body.Password) // want "the query compares the stored password with the field Password of the request"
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

func GoodLocal(r *http.Request) bool {
	var u User
	if r.Method == http.MethodPost {
		u.Password = r.FormValue("password")
	} else {
		u.Password = r.URL.Query().Get("password")
	}
	return u.Password != r.FormValue("confirm_password")
}

func GoodLiteral(r *http.Request) bool {
	u := &User{Password: r.FormValue("password")}
	return u.Password != r.FormValue("confirm_password")
}

func GoodPrinted(r *http.Request) bool {
	u := User{Password: r.FormValue("password")}
	if u.Password != r.FormValue("confirm_password") {
		return false
	}
	save(&u)
	return true
}

func save(u *User) {}

func BadScan(db *sql.DB, r *http.Request) bool {
	var u User
	u.Password = r.FormValue("password")
	db.QueryRow("SELECT id, password FROM users WHERE id = 1").Scan(&u.ID, &u.Password)
	return u.Password == r.FormValue("password") // want "the code compares the stored password with the text that FormValue gives"
}

func BadGet(db getter, r *http.Request) bool {
	var u User
	u.ID = 1
	db.Get(&u, "SELECT * FROM users")
	return u.Password == r.FormValue("password") // want "the code compares the stored password with the text that FormValue gives"
}

func BadRow(r *http.Request) bool {
	var u User
	u = *find("a")
	return u.Password == r.FormValue("password") // want "the code compares the stored password with the text that FormValue gives"
}

func BadCopiedRow(r *http.Request) bool {
	u := User{ID: 1, Password: find("a").Password}
	return u.Password == r.FormValue("password") // want "the code compares the stored password with the text that FormValue gives"
}

func BadSwapped(r *http.Request) bool {
	a, b := *find("a"), *find("b")
	a, b = b, a
	ok := a.Password == r.FormValue("password") // want "the code compares the stored password with the text that FormValue gives"
	save(&a)
	save(&b)
	return ok
}

func BadClosure(db getter, r *http.Request) bool {
	var u User
	func() { db.Get(&u, "SELECT * FROM users") }()
	return u.Password == r.FormValue("password") // want "the code compares the stored password with the text that FormValue gives"
}

func BadPointer(db getter, r *http.Request) bool {
	u := new(User)
	db.Get(u, "SELECT * FROM users")
	return u.Password == r.FormValue("password") // want "the code compares the stored password with the text that FormValue gives"
}

func BadMethod(db getter, r *http.Request) bool {
	var u User
	u.load(db)
	return u.Password == r.FormValue("password") // want "the code compares the stored password with the text that FormValue gives"
}

func (u *User) load(db getter) { db.Get(u, "SELECT * FROM users") }

type getter interface {
	Get(dest any, query string, args ...any) error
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
	db.QueryRow("SELECT id FROM users WHERE password = $9223372036854775807", r.FormValue("password"))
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

func TestPlainPasswordGorm(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RulePlainPassword, map[string]string{
		"gorm.io/gorm/gorm.go": `package gorm

type DB struct{}

func (db *DB) Where(query any, args ...any) *DB { return db }
func (db *DB) First(dest any, conds ...any) *DB { return db }
`,
		"p/p.go": `package p

import (
	"encoding/json"
	"net/http"

	"gorm.io/gorm"
)

type Login struct{ Name, Password string }
type User struct{ ID int }

func BadWhereSpaceless(db *gorm.DB, r *http.Request) {
	var body Login
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return
	}
	var user User
	db.Where("password=?", body.Password).First(&user) // want "the query compares the stored password with the field Password of the request"
}

func BadFirstSpaceless(db *gorm.DB, r *http.Request) {
	var body Login
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return
	}
	var user User
	db.First(&user, "password=$1", body.Password) // want "the query compares the stored password with the field Password of the request"
}
`,
	}, "p")
}
