package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestReadableLoginCookie checks the cookies for a login that a script can read.
func TestReadableLoginCookie(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) SetCookie(name, value string, maxAge int, path, domain string, secure, httpOnly bool) {}
func (c *Context) Cookie(name string) (string, error) { return "", nil }
`,
		"p/p.go": `package p

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func Login(c *gin.Context, token string) {
	c.SetCookie("token", token, 3600, "/", "", true, false) // want "the cookie token does not have HttpOnly"
	c.SetCookie("csrf_token", token, 3600, "/", "", true, false)
	c.SetCookie("refresh_token", token, 3600, "/", "", true, false)
	c.SetCookie("auth", token, 3600, "/", "", true, true)
	c.SetCookie("theme", token, 3600, "/", "", true, false)
	c.SetCookie("author", token, 3600, "/", "", true, false)
	c.SetCookie("Authorization", token, 3600, "/", "", true, false) // want "the cookie Authorization does not have HttpOnly"
}

func Logout(c *gin.Context) { c.SetCookie("token", "", -1, "/", "", true, false) }

func Check(c *gin.Context) {
	c.Cookie("token")
	c.Cookie("csrf_token")
	c.Cookie("auth")
	c.Cookie("theme")
	c.Cookie("author")
	c.Cookie("Authorization")
}

func Set(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: id}) // want "the cookie session does not have HttpOnly"
	http.SetCookie(w, &http.Cookie{Name: "jwt", Value: id, HttpOnly: true})
}

func Later(w http.ResponseWriter, id string, only bool) {
	cookie := &http.Cookie{Name: "session_a", Value: id}
	cookie.HttpOnly = only
	http.SetCookie(w, cookie)
	other := &http.Cookie{Name: "session_b", Value: id}
	protect(other)
	http.SetCookie(w, other)
}

func Copy(w http.ResponseWriter, id string) {
	cookie := http.Cookie{Name: "session_copy", Value: id}
	http.SetCookie(w, &cookie) // want "the cookie session_copy does not have HttpOnly"
	safe := http.Cookie{Name: "session_safe", Value: id, HttpOnly: true}
	http.SetCookie(w, &safe)
}

func GoodOther(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{Name: "oauth_state", Value: id})
	http.SetCookie(w, &http.Cookie{Name: "session_theme", Value: id})
	http.SetCookie(w, &http.Cookie{Name: "session_old", Value: id, MaxAge: -1})
	cookie := &http.Cookie{Name: "session_flag", Value: id}
	set(&cookie.HttpOnly)
	http.SetCookie(w, cookie)
}

func set(flag *bool) { *flag = true }

func protect(cookie *http.Cookie) { cookie.HttpOnly = true }

func Read(r *http.Request) {
	r.Cookie("session")
	r.Cookie("jwt")
	r.Cookie("session_a")
	r.Cookie("session_b")
	r.Cookie("session_copy")
	r.Cookie("session_safe")
	r.Cookie("oauth_state")
	r.Cookie("session_theme")
	r.Cookie("session_old")
	r.Cookie("session_flag")
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleReadableCookie: true}}), "p")
}
