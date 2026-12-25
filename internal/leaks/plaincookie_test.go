package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestPlainCookie checks the cookies that a server believes without a proof.
func TestPlainCookie(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) Cookie(name string) (string, error) { return "", nil }
func (c *Context) Set(key string, value any)          {}
`,
		"p/p.go": `package p

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

var db *sql.DB

type User struct{}

func GetUserByID(id int) *User { return nil }

func Profile(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("user_id")
	if err != nil {
		return
	}
	db.QueryRow("SELECT name FROM users WHERE id = ?", cookie.Value) // want "the server identifies a person with the cookie user_id"
}

func Number(w http.ResponseWriter, r *http.Request) {
	cookie, _ := r.Cookie("userID")
	id, err := strconv.Atoi(cookie.Value)
	if err != nil {
		return
	}
	GetUserByID(id) // want "the server identifies a person with the cookie userID"
}

func Middleware(c *gin.Context) {
	name, err := c.Cookie("username")
	if err != nil {
		return
	}
	c.Set("user", name) // want "the server identifies a person with the cookie username"
}

func Context(r *http.Request) context.Context {
	cookie, _ := r.Cookie("user-id")
	return context.WithValue(r.Context(), "user", cookie.Value) // want "the server identifies a person with the cookie user-id"
}

func Admin(w http.ResponseWriter, r *http.Request) {
	role, err := r.Cookie("role")
	if err != nil || role.Value != "admin" { // want "the server gives rights to a person with the cookie role"
		return
	}
	db.Exec("DELETE FROM posts")
}

func currentUserID(r *http.Request) (int, error) {
	cookie, err := r.Cookie("user_id")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(cookie.Value)
}

func UseHelper(w http.ResponseWriter, r *http.Request) {
	id, err := currentUserID(r)
	if err != nil {
		return
	}
	db.Exec("DELETE FROM posts WHERE user_id = ?", id) // want "the server identifies a person with the cookie user_id"
}

func OtherCookie(w http.ResponseWriter, r *http.Request) {
	cookie, _ := r.Cookie("user_id")
	http.SetCookie(w, &http.Cookie{Name: "last_seen", Value: "now"})
	db.QueryRow("SELECT name FROM users WHERE id = ?", cookie.Value) // want "the server identifies a person with the cookie user_id"
}

func RemovedCookie(w http.ResponseWriter, r *http.Request) {
	cookie, _ := r.Cookie("user_id")
	db.Exec("DELETE FROM users WHERE id = ?", cookie.Value) // want "the server identifies a person with the cookie user_id"
	http.SetCookie(w, &http.Cookie{Name: "user_id", MaxAge: -1})
}

func LowerRole(r *http.Request) bool {
	role, _ := r.Cookie("role")
	return strings.ToLower(role.Value) == "admin" // want "the server gives rights to a person with the cookie role"
}

func FoldedRole(r *http.Request) bool {
	role, _ := r.Cookie("role")
	return strings.EqualFold(role.Value, "admin") // want "the server gives rights to a person with the cookie role"
}

func Statement(stmt *sql.Stmt, r *http.Request) {
	cookie, _ := r.Cookie("user_id")
	stmt.Exec(cookie.Value) // want "the server identifies a person with the cookie user_id"
}

// Consider contains the letters "sid", and csrf_token is no login.
func Consider(r *http.Request) bool {
	cookie, err := r.Cookie("csrf_token")
	return err == nil && cookie.Value != ""
}

func GetUsername(name string) string { return name }
func SortByID(id string) string      { return id }

func GoodNames(w http.ResponseWriter, r *http.Request) {
	Consider(r)
	name, _ := r.Cookie("username")
	id, _ := r.Cookie("user_id")
	fmt.Fprintln(w, GetUsername(name.Value), SortByID(id.Value))
}

func GoodVisitor(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("user_id")
	if err != nil {
		cookie = &http.Cookie{Name: "user_id", Value: "random"}
		http.SetCookie(w, cookie)
	}
	db.QueryRow("SELECT name FROM visits WHERE id = ?", cookie.Value)
}

func GoodName(w http.ResponseWriter, r *http.Request) {
	cookie, _ := r.Cookie("username")
	fmt.Fprintln(w, "Hello", cookie.Value)
}

func GoodEmpty(w http.ResponseWriter, r *http.Request) bool {
	cookie, err := r.Cookie("role")
	return err == nil && cookie.Value != ""
}

func GoodOther(w http.ResponseWriter, r *http.Request) {
	cookie, _ := r.Cookie("language")
	db.QueryRow("SELECT name FROM languages WHERE id = ?", cookie.Value)
}

func check(text string) string { return text }

func GoodFunction(w http.ResponseWriter, r *http.Request) {
	cookie, _ := r.Cookie("user_id")
	db.QueryRow("SELECT name FROM users WHERE id = ?", check(cookie.Value))
}
`,
		"q/q.go": `package q

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func validSession(id string) bool { return id != "" }

func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session_id")
		if err == nil && validSession(cookie.Value) {
			next.ServeHTTP(w, r)
		}
	})
}

func Good(w http.ResponseWriter, r *http.Request) {
	cookie, _ := r.Cookie("user_id")
	db.QueryRow("SELECT name FROM users WHERE id = ?", cookie.Value)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RulePlainCookie: true}}), "p", "q")
}
