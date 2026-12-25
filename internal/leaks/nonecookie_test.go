package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// cookiePackages has the parts of gin and gorilla that set cookies.
var cookiePackages = map[string]string{
	"github.com/gin-gonic/gin/gin.go": `package gin

import "net/http"

type Context struct{}

func (c *Context) SetSameSite(mode http.SameSite) {}
func (c *Context) SetCookie(name, value string, maxAge int, path, domain string, secure, httpOnly bool) {}
`,
	"github.com/gorilla/sessions/sessions.go": `package sessions

import "net/http"

type Options struct {
	Path     string
	MaxAge   int
	Secure   bool
	SameSite http.SameSite
}

type CookieStore struct{ Options *Options }
`,
	"github.com/gin-contrib/sessions/sessions.go": `package sessions

import "net/http"

type Options struct {
	Path     string
	MaxAge   int
	Secure   bool
	SameSite http.SameSite
}

type Store interface{ Options(Options) }
`,
}

func testCookies(t *testing.T, rule, program string) {
	t.Helper()
	files := map[string]string{"p/p.go": program}
	for name, text := range cookiePackages {
		files[name] = text
	}
	dir, cleanup, err := analysistest.WriteFiles(files)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{rule: true}}), "p")
}

func TestNoneCookie(t *testing.T) {
	t.Parallel()
	testCookies(t, report.RuleNoneCookie, `package p

import (
	"net/http"

	ginsessions "github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/sessions"
)

func Bad(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    id,
		SameSite: http.SameSiteNoneMode, // want "SameSite=None but not Secure"
	})
}

func BadLater(w http.ResponseWriter, id string) {
	cookie := http.Cookie{Name: "session", Value: id, Secure: false}
	cookie.SameSite = http.SameSiteNoneMode // want "SameSite=None but not Secure"
	http.SetCookie(w, &cookie)
}

func BadStore(store *sessions.CookieStore) {
	store.Options = &sessions.Options{Path: "/", SameSite: http.SameSiteNoneMode} // want "SameSite=None but not Secure"
}

func BadOptions(store ginsessions.Store) {
	store.Options(ginsessions.Options{Path: "/", SameSite: http.SameSiteNoneMode}) // want "SameSite=None but not Secure"
}

func BadGin(c *gin.Context, id string) {
	c.SetSameSite(http.SameSiteNoneMode)
	c.SetCookie("a", id, 3600, "/", "", false, true) // want "SameSite=None but not Secure"
	c.SetCookie("b", id, 3600, "/", "", true, true)
}

func BadGinLast(c *gin.Context, id string) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie("a", id, 3600, "/", "", false, true)
	c.SetSameSite(http.SameSiteNoneMode)
	c.SetCookie("b", id, 3600, "/", "", false, true) // want "SameSite=None but not Secure"
}

func Good(w http.ResponseWriter, id string, https bool) {
	http.SetCookie(w, &http.Cookie{Name: "a", Value: id, SameSite: http.SameSiteNoneMode, Secure: true})
	http.SetCookie(w, &http.Cookie{Name: "b", Value: id, SameSite: http.SameSiteNoneMode, Secure: https})
	http.SetCookie(w, &http.Cookie{Name: "c", Value: id, SameSite: http.SameSiteLaxMode})
}

// The code changes the cookie later.
func Later(w http.ResponseWriter, id string, https bool) {
	cookie := &http.Cookie{Name: "a", Value: id, SameSite: http.SameSiteNoneMode}
	if https {
		cookie.Secure = true
	}
	http.SetCookie(w, cookie)
}

func Mode(w http.ResponseWriter, id string, https bool) {
	cookie := &http.Cookie{Name: "a", Value: id, SameSite: http.SameSiteNoneMode}
	if !https {
		cookie.SameSite = http.SameSiteLaxMode
	}
	http.SetCookie(w, cookie)
}

// A different function can make the cookie secure.
func Returned(id string) *http.Cookie {
	return &http.Cookie{Name: "a", Value: id, SameSite: http.SameSiteNoneMode}
}

func Passed(w http.ResponseWriter, id string) {
	cookie := &http.Cookie{Name: "a", Value: id, SameSite: http.SameSiteNoneMode}
	secure(cookie)
	http.SetCookie(w, cookie)
}

func secure(cookie *http.Cookie) { cookie.Secure = true }

func StoreLater(store *sessions.CookieStore, https bool) {
	store.Options = &sessions.Options{Path: "/", SameSite: http.SameSiteNoneMode}
	store.Options.Secure = https
}

func GoodGin(c *gin.Context, id string, https bool) {
	if https {
		c.SetSameSite(http.SameSiteNoneMode)
	} else {
		c.SetSameSite(http.SameSiteLaxMode)
	}
	c.SetCookie("a", id, 3600, "/", "", false, true)
}

func GinAgain(c *gin.Context, id string) {
	c.SetSameSite(http.SameSiteNoneMode)
	c.SetCookie("a", id, 3600, "/", "", true, true)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie("b", id, 3600, "/", "", false, true)
}

// A different function gets the address of a field, the context, or the store.
func Address(w http.ResponseWriter, id string) {
	cookie := &http.Cookie{Name: "a", Value: id, SameSite: http.SameSiteNoneMode}
	enable(&cookie.Secure)
	http.SetCookie(w, cookie)
}

func enable(on *bool) { *on = true }

func Helper(c *gin.Context, id string) {
	c.SetSameSite(http.SameSiteNoneMode)
	reset(c)
	c.SetCookie("a", id, 3600, "/", "", false, true)
}

func reset(c *gin.Context) { c.SetSameSite(http.SameSiteLaxMode) }

func TwoContexts(c1, c2 *gin.Context, id string) {
	c1.SetSameSite(http.SameSiteNoneMode)
	c2.SetCookie("a", id, 3600, "/", "", false, true)
}

func NewStore() *sessions.CookieStore {
	store := &sessions.CookieStore{}
	store.Options = &sessions.Options{Path: "/", SameSite: http.SameSiteNoneMode}
	secureStore(store)
	return store
}

func secureStore(store *sessions.CookieStore) { store.Options.Secure = true }

type setter struct{}

func (setter) Options(o ginsessions.Options) { o.Secure = true }

func OwnSetter(s setter) {
	s.Options(ginsessions.Options{Path: "/", SameSite: http.SameSiteNoneMode})
}

// The client of a server does not examine these properties.
func Client(r *http.Request, id string) {
	r.AddCookie(&http.Cookie{Name: "a", Value: id, SameSite: http.SameSiteNoneMode})
}
`)
}

func TestCookieAge(t *testing.T) {
	t.Parallel()
	testCookies(t, report.RuleMixedTimeUnits, `package p

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/sessions"
)

func Bad(w http.ResponseWriter, ttl time.Duration, hours int) {
	http.SetCookie(w, &http.Cookie{Name: "a", MaxAge: int(24 * time.Hour)})                   // want "the maximum age of a cookie is a number of seconds, but the code gives a number of nanoseconds"
	http.SetCookie(w, &http.Cookie{Name: "b", MaxAge: int(ttl)})                              // want "number of nanoseconds"
	http.SetCookie(w, &http.Cookie{Name: "c", MaxAge: int(time.Duration(hours) * time.Hour)}) // want "number of nanoseconds"
	http.SetCookie(w, &http.Cookie{Name: "d", MaxAge: int(ttl.Milliseconds())})               // want "number of milliseconds"
}

func BadGin(c *gin.Context, ttl time.Duration) {
	c.SetCookie("a", "", int(time.Hour), "/", "", true, true) // want "needs a number of seconds here, but gets a number of nanoseconds"
	c.SetCookie("b", "", int(ttl), "/", "", true, true)       // want "needs a number of seconds here, but gets a number of nanoseconds"
	c.SetCookie("c", "", int(int64(ttl)), "/", "", true, true) // want "needs a number of seconds here, but gets a number of nanoseconds"
}

func BadOptions(store *sessions.CookieStore) {
	store.Options = &sessions.Options{MaxAge: int(time.Hour)} // want "number of nanoseconds"
}

func Good(w http.ResponseWriter, c *gin.Context, ttl time.Duration, seconds int) {
	http.SetCookie(w, &http.Cookie{Name: "a", MaxAge: int(ttl.Seconds())})
	http.SetCookie(w, &http.Cookie{Name: "b", MaxAge: int(ttl / time.Second)})
	http.SetCookie(w, &http.Cookie{Name: "c", MaxAge: int(24 * time.Hour / time.Second)})
	http.SetCookie(w, &http.Cookie{Name: "d", MaxAge: 86400 * 30})
	http.SetCookie(w, &http.Cookie{Name: "e", MaxAge: -1})
	http.SetCookie(w, &http.Cookie{Name: "f", MaxAge: int(time.Duration(seconds))})
	c.SetCookie("a", "", int(ttl.Seconds()), "/", "", true, true)
	c.SetCookie("b", "", 3600, "/", "", true, true)
}
`)
}
