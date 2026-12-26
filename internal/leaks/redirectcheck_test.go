package leaks_test

import (
	"testing"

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

import "strings"

type Auth struct{}

func (Auth) SafeNext(fallback, next string) string {
	if strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//") {
		return next
	}
	return fallback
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

func logout(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, auth.SafePath(r.URL.Query().Get("next")), http.StatusFound)
}
`,
	}, "p")
}
