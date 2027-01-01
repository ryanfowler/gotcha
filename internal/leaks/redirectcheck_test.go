package leaks_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/leaks/security"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestWeakRedirectCheck(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleWeakRedirectCheck, `package p

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

func inHandler(w http.ResponseWriter, r *http.Request) {
	next := strings.TrimSpace(r.FormValue("next"))
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		next = "/"
	}
	if r.Method == "GET" {
		println("get")
	}
	http.Redirect(w, r, next, http.StatusFound) // want "the check for the text that FormValue gives accepts /.evil.example, and a browser reads the backslash"
}

func sameKey(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.FormValue("next"), "/") {
		http.Redirect(w, r, r.FormValue("next"), http.StatusFound) // want "accepts //evil.example, and a browser reads // as the start"
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

func safeNext(next string) string {
	if len(next) > 0 && next[0] == '/' && (len(next) == 1 || next[1] != '/') {
		return next
	}
	return "/"
}

func usesFunction(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, safeNext(r.URL.Query().Get("next")), http.StatusFound) // want "safeNext for the text that Get gives accepts /.evil.example"
}

func usesFunctionAgain(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, safeNext(r.URL.Query().Get("to")), http.StatusFound) // one finding for safeNext is sufficient
}

func isLocal(target string) bool {
	u, err := url.Parse(target)
	if err != nil {
		return false
	}
	return u.Host == "" && u.Scheme == "" && strings.HasPrefix(target, "/")
}

func usesBool(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if !isLocal(next) {
		http.Error(w, "refused", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, next, http.StatusFound) // want "isLocal for the text that Get gives accepts /.evil.example"
}

func cleanTarget(target string) (string, error) {
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") {
		return "", errors.New("not a path")
	}
	for _, char := range target {
		if char < ' ' {
			return "", errors.New("control character")
		}
	}
	return target, nil
}

func usesError(w http.ResponseWriter, r *http.Request) {
	next, err := cleanTarget(r.URL.Query().Get("next"))
	if err != nil {
		http.Error(w, "refused", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, next, http.StatusFound) // want "cleanTarget for the text that Get gives accepts /.evil.example"
}

// Correct code.

func escapes(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(r.FormValue("next"))
	if err != nil || u.Host != "" || u.Scheme != "" {
		return
	}
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func refusesBackslash(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, "\\") {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusFound)
}

func examinesSecond(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	if len(next) < 2 || next[0] != '/' || next[1] == '/' || next[1] == '\\' {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusFound)
}

func isLetter(char rune) bool { return 'a' <= char && char <= 'z' || char == '/' }

func examinesCharacters(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return
	}
	for _, char := range next {
		if !isLetter(char) {
			return
		}
	}
	http.Redirect(w, r, next, http.StatusFound)
}

func addsHost(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "https://example.com"+safeNext(r.FormValue("next")), http.StatusFound)
}

func examinesList(w http.ResponseWriter, r *http.Request, allowed map[string]bool) {
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || !allowed[next] {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusFound)
}

func noCheck(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound) // a different rule reports this
}

func finishes(w http.ResponseWriter, r *http.Request, next string) { http.Redirect(w, r, next, http.StatusFound) } // want "the check for the text"

func closure(next string) string {
	ok := true
	check := func() {
		if strings.Contains(next, "\\") {
			ok = false
		}
	}
	check()
	if !ok || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/"
	}
	return next
}

func refuse(next string, ok *bool) {
	if strings.Contains(next, "\\") {
		*ok = false
	}
}

func pointer(next string) string {
	ok := true
	refuse(next, &ok)
	if !ok || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/"
	}
	return next
}

func deferred(next string) (out string) {
	defer func() {
		if strings.Contains(out, "\\") {
			out = "/"
		}
	}()
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/"
	}
	return next
}

func changesPath(next string) string {
	u, err := url.Parse(next)
	if err != nil || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	u.Path = strings.ReplaceAll(u.Path, "\\", "")
	return u.Path
}

type refusal struct{}

func (*refusal) Error() string { return "" }

func typedNil(next string) string {
	var none *refusal
	var err error = none
	if err != nil && strings.Contains(next, "\\") || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/"
	}
	return next
}

func manyBranches(next string, flags [20]*int) string {
	n := 0
	for _, flag := range []*int{flags[0], flags[1]} {
		if flag != nil {
			n++
		}
	}
	if flags[2] != nil {
		n += 2
	}
	if flags[3] != nil {
		n += 4
	}
	if flags[4] != nil {
		n += 8
	}
	if flags[5] != nil {
		n += 16
	}
	if strings.Contains(next, "\\") || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/"
	}
	println(n)
	return next
}

func correct(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	http.Redirect(w, r, closure(next), http.StatusFound)
	http.Redirect(w, r, pointer(next), http.StatusFound)
	http.Redirect(w, r, deferred(next), http.StatusFound)
	http.Redirect(w, r, changesPath(next), http.StatusFound)
	http.Redirect(w, r, typedNil(next), http.StatusFound)
	http.Redirect(w, r, manyBranches(next, [20]*int{}), http.StatusFound)
}

func cuts(next string) string {
	if rest, ok := strings.CutPrefix(next, "/"); !ok || strings.HasPrefix(rest, "/") {
		return "/"
	}
	return next
}

func refuses(next string) (string, error) {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return next, errors.New("not a path")
	}
	return next, nil
}

func manyConditions(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		if r.Header.Get(name) != "" {
			println(name)
		}
	}
	if r.Host == "a" {
		println("a")
	}
	if r.Host == "b" {
		println("b")
	}
	if r.Host == "c" {
		println("c")
	}
	http.Redirect(w, r, cuts(next), http.StatusFound) // want "cuts for the text"
	target, err := refuses(next)
	if err != nil {
		return
	}
	http.Redirect(w, r, target, http.StatusFound) // want "refuses for the text"
}

func helper(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	if strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//") {
		finishes(w, r, next)
	}
}

func targetOf(r *http.Request, fallback string) string {
	next := strings.TrimSpace(r.FormValue("next"))
	if strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//") {
		return next
	}
	return fallback
}

func usesTargetOf(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, targetOf(r, "/"), http.StatusFound) // want "targetOf for a text of the request accepts"
}

func addsHostToTarget(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "https://example.com"+targetOf(r, "/"), http.StatusFound)
}

func inHeader(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		next = "/"
	}
	w.Header().Set("Location", next) // want "the check for the text"
	w.WriteHeader(http.StatusFound)
}

type state struct {
	ReturnTo string
	Other    string
	Checked  string
	Changed  string
}

var states = map[string]state{}

func startLogin(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		next = "/"
	}
	states["x"] = state{ReturnTo: next, Other: "https://example.com" + next, Checked: next, Changed: next}
	http.SetCookie(w, &http.Cookie{Name: "return_to", Value: url.QueryEscape(next)})
	http.SetCookie(w, &http.Cookie{Name: "other", Value: "x"})
}

func finishLogin(w http.ResponseWriter, r *http.Request) {
	st := states["x"]
	if st.ReturnTo == "" {
		st.ReturnTo = "/"
	}
	st = states["y"]
	http.Redirect(w, r, st.Other, http.StatusFound)
}

func finishState(w http.ResponseWriter, r *http.Request) {
	st, ok := states["x"]
	if !ok {
		return
	}
	http.Redirect(w, r, st.ReturnTo, http.StatusFound) // want "the check for the text that FormValue gives accepts"
}

func takeState(key string) (string, bool) {
	st, ok := states[key]
	delete(states, key)
	return st.ReturnTo, ok
}

func finishWithHelper(w http.ResponseWriter, r *http.Request) {
	next, ok := takeState(r.FormValue("state"))
	if !ok {
		return
	}
	http.Redirect(w, r, next, http.StatusFound) // want "the check for the text that FormValue gives accepts"
}

func finishAfterChange(w http.ResponseWriter, r *http.Request) {
	states["x"] = state{ReturnTo: "/safe"}
	next, _ := takeState("x")
	http.Redirect(w, r, next, http.StatusFound)
}

func finishChecked(w http.ResponseWriter, r *http.Request) {
	if st := states["x"]; !strings.Contains(st.Checked, "\\") {
		http.Redirect(w, r, st.Checked, http.StatusFound)
	}
}

func finishChanged(w http.ResponseWriter, r *http.Request) {
	st := states["x"]
	st.Changed = "https://example.com" + st.Changed
	http.Redirect(w, r, st.Changed, http.StatusFound)
}

func finishCookie(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("return_to")
	if err != nil {
		return
	}
	next, err := url.QueryUnescape(cookie.Value)
	if err != nil {
		return
	}
	http.Redirect(w, r, next, http.StatusFound) // want "the check for the text that FormValue gives accepts"
}

func finishOtherCookie(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("other"); err == nil {
		http.Redirect(w, r, cookie.Value, http.StatusFound)
	}
}

func onlyFolder(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "/app/") {
		next = "/app/"
	}
	http.Redirect(w, r, next, http.StatusFound)
}
`)
}

func TestWeakRedirectCheckOfOtherPackage(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleWeakRedirectCheck, map[string]string{
		"auth/auth.go": `package auth

import (
	"errors"
	"net/http"
	"strings"
)

type Auth struct{}

func (Auth) SafeNext(fallback, next string) string {
	if strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//") {
		return next
	}
	return fallback
}

func (Auth) Next(next string) string {
	if strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//") {
		return next
	}
	return "/"
}

func Target(r *http.Request) (string, error) {
	next := r.URL.Query().Get("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "", errors.New("wrong address")
	}
	return next, nil
}

func SafePath(next string) string {
	if strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//") && !strings.HasPrefix(next, "/\\") {
		return next
	}
	return "/"
}
`,
		"p/p.go": `package p

import (
	"auth"
	"net/http"
)

func login(w http.ResponseWriter, r *http.Request, a auth.Auth) {
	http.Redirect(w, r, a.SafeNext("/", r.URL.Query().Get("next")), http.StatusFound) // want "SafeNext for the text that Get gives accepts /.evil.example"
}

func expression(w http.ResponseWriter, r *http.Request, a auth.Auth) {
	http.Redirect(w, r, auth.Auth.Next(a, r.URL.Query().Get("next")), http.StatusFound) // want "Next for the text"
}

func target(w http.ResponseWriter, r *http.Request) {
	next, err := auth.Target(r)
	if err != nil {
		return
	}
	http.Redirect(w, r, next, http.StatusFound) // want "Target for a text of the request accepts"
}

func logout(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, auth.SafePath(r.URL.Query().Get("next")), http.StatusFound)
}
`,
	}, "p")
}

func TestRedirectPreFilter(t *testing.T) {
	filter := leaks.FactPreFilter(security.RedirectAnalyzer)
	for _, test := range []struct {
		name, src string
		want      bool
	}{
		{"text", `func Safe(next string) string { if next == "/" { return "" }; return next }`, true},
		{"character", `func Safe(next string) bool { return next[0] == '/' }`, true},
		{"method", `type T struct{}; func (T) Safe(next string) bool { return next[0] == '/' }`, true},
		{"no slash", `func Safe(next string) bool { return next == "//" }`, false},
		{"not exported", `func safe(next string) bool { return next[0] == '/' }`, false},
		{"no text", `func Safe(next int) bool { return next == '/' }`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "p.go", "package p; "+test.src, 0)
			if err != nil {
				t.Fatal(err)
			}
			info := &types.Info{Types: make(map[ast.Expr]types.TypeAndValue), Defs: make(map[*ast.Ident]types.Object)}
			pkg, err := new(types.Config).Check("p", fset, []*ast.File{file}, info)
			if err != nil {
				t.Fatal(err)
			}
			if got := filter(pkg, info, nil); got != test.want {
				t.Errorf("got %v, want %v", got, test.want)
			}
		})
	}
}

func TestWeakRedirectCheckKeptAddress(t *testing.T) {
	t.Parallel()
	const login = `package p

import (
	"net/http"
	"net/url"
	"strings"
)

type state struct{ ReturnTo string }

var states = map[string]state{}

func startLogin(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		next = "/"
	}
	states["x"] = state{ReturnTo: next}
	u := &url.URL{Scheme: "https", Host: "example.com"}
	u.Path = next
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func otherLink(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.URL.Path, http.StatusFound)
}
`
	runFiles(t, report.RuleWeakRedirectCheck, map[string]string{
		"p/p.go": login,
		"p/fake.go": `package p

import "net/http"

func fakeFinish(w http.ResponseWriter, r *http.Request) {
	st := states["x"]
	http.Redirect(w, r, st.ReturnTo, http.StatusFound)
}
`,
	}, "p")
}

// TestRedirectCheckOrder checks that the finding for a check is always at the same redirect. One call keeps the address in several cookies.
func TestRedirectCheckOrder(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleWeakRedirectCheck, map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) Query(key string) string            { return "" }
func (c *Context) Cookie(name string) (string, error) { return "", nil }
func (c *Context) Redirect(code int, location string) {}
func (c *Context) SetCookie(name, value string, maxAge int, path, domain string, secure, httpOnly bool) {
}
`,
		"p/p.go": `package p

import (
	"strings"

	"github.com/gin-gonic/gin"
)

func safe(next string) string {
	if strings.HasPrefix(next, "/") {
		return next
	}
	return "/"
}

func keep(c *gin.Context, name, next string) { c.SetCookie(name, next, 60, "/", "", true, true) }

func start(c *gin.Context) {
	next := safe(c.Query("next"))
	keep(c, "e", next)
	keep(c, "d", next)
	keep(c, "c", next)
	keep(c, "b", next)
	keep(c, "a", next)
}

func finishA(c *gin.Context) {
	next, _ := c.Cookie("a")
	c.Redirect(302, next) // want "safe for the text that Query gives accepts"
}

func finishB(c *gin.Context) {
	next, _ := c.Cookie("b")
	c.Redirect(302, next)
}

func finishC(c *gin.Context) {
	next, _ := c.Cookie("c")
	c.Redirect(302, next)
}

func finishD(c *gin.Context) {
	next, _ := c.Cookie("d")
	c.Redirect(302, next)
}

func finishE(c *gin.Context) {
	next, _ := c.Cookie("e")
	c.Redirect(302, next)
}
`}, "p")
}
