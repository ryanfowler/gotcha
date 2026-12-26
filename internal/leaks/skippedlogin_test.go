package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestSkippedLogin(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleSkippedLogin, `package p

import (
	"net/http"
	"strings"
)

func valid(token string) bool { return token == "x" }

func auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.RequestURI, "/login") || strings.Contains(r.RequestURI, "/register") { // want "a request such as /admin\\?x=/login needs no login"
			next.ServeHTTP(w, r)
			return
		}
		if !valid(r.Header.Get("Authorization")) {
			http.Error(w, "no login", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func routes(next http.Handler, public []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("Authorization")
		for _, route := range public {
			if strings.HasSuffix(r.URL.String(), route) { // want "the code does not examine the login if the address contains a text"
				next.ServeHTTP(w, r)
				return
			}
		}
		if valid(token) {
			next.ServeHTTP(w, r)
		} else {
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
}

func negated(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.RequestURI(), "/login") { // want "needs no login"
			if _, err := r.Cookie("session"); err != nil {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		next(w, r)
	}
}

func onlyPath(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/login") || strings.HasPrefix(r.RequestURI, "/login") {
			next.ServeHTTP(w, r)
			return
		}
		if !valid(r.Header.Get("Authorization")) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func examinedFirst(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !valid(r.Header.Get("Authorization")) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.Contains(r.RequestURI, "/public") {
			next.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("X-Admin") == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func otherToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("Authorization")
		if strings.Contains(r.RequestURI, "/hook") {
			if token != "hook" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if !valid(token) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func lowerCase(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(strings.ToLower(r.RequestURI), "/login") { // want "needs no login"
			next.ServeHTTP(w, r)
			return
		}
		if !valid(r.Header.Get("Authorization")) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func language(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.RequestURI, "/static") {
			next.ServeHTTP(w, r)
			return
		}
		lang := r.FormValue("lang")
		if !valid(lang) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "lang", Value: lang})
		next.ServeHTTP(w, r)
	})
}

func eachClient(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.RequestURI, "/health") {
			next.ServeHTTP(w, r)
			return
		}
		if !valid(r.Header.Get("Authorization")) {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func logger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.RequestURI, "/health") {
			next.ServeHTTP(w, r)
			return
		}
		_ = r.Header.Get("Authorization")
		next.ServeHTTP(w, r)
	})
}

func limited(next http.Handler, full func() bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.RequestURI, "/health") {
			next.ServeHTTP(w, r)
			return
		}
		if full() {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`)
}

func TestSkippedLoginGin(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleSkippedLogin, map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

import "net/http"

type HandlerFunc func(*Context)

type Context struct{ Request *http.Request }

func (c *Context) Next()                          {}
func (c *Context) Abort()                         {}
func (c *Context) AbortWithStatus(code int)       {}
func (c *Context) GetHeader(name string) string { return "" }
`,
		"p/p.go": `package p

import (
	"strings"

	"github.com/gin-gonic/gin"
)

func auth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if strings.Contains(c.Request.RequestURI, "login") { // want "needs no login"
			c.Next()
		} else {
			if c.GetHeader("Authorization") != "x" {
				c.AbortWithStatus(401)
				return
			}
			c.Next()
		}
	}
}

func returns(c *gin.Context) {
	if strings.Contains(c.Request.RequestURI, "login") { // want "needs no login"
		return
	}
	if c.GetHeader("Authorization") != "x" {
		c.Abort()
		return
	}
	c.Next()
}

func records(c *gin.Context) {
	if strings.Contains(c.Request.RequestURI, "login") {
		c.Next()
		return
	}
	if c.GetHeader("Authorization") == "" {
		return // gin runs the next handler
	}
	c.Next()
}
`,
	}, "p")
}
