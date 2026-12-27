package integration

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestReflectedOriginSetting tests a CORS answer in a different package than the code that sends the cookie.
func TestReflectedOriginSetting(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, login string // the statement that sends the cookie
		found       int
	}{
		{name: "no cookie"},
		{name: "no attribute", login: `http.SetCookie(w, &http.Cookie{Name: "session"})`},
		{name: "none", login: `http.SetCookie(w, &http.Cookie{Name: "session", SameSite: http.SameSiteNoneMode})`, found: 1},
		{name: "strict", login: `http.SetCookie(w, &http.Cookie{Name: "session", SameSite: http.SameSiteStrictMode})`},
		{name: "fiber none", login: `_ = &fiber.Cookie{Name: "session", SameSite: "None"}`, found: 1},
		{name: "fiber lax", login: `_ = &fiber.Cookie{Name: "session", SameSite: "Lax"}`},
		{name: "fiber session none", login: `_ = &session.Config{CookieSameSite: "none"}`, found: 1},
		{name: "fiber session strict", login: `_, _ = &session.Config{CookieSameSite: "Strict"}, &fiber.Cookie{SameSite: "None"}`},
		{name: "fiber csrf", login: `_ = &csrf.Config{CookieSameSite: "None"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{
				"go.mod":                              "module example.com/demo\n\ngo 1.24\n\nrequire github.com/gofiber/fiber/v2 v2.0.0\n\nreplace github.com/gofiber/fiber/v2 => ./fiber\n",
				"fiber/go.mod":                        "module github.com/gofiber/fiber/v2\n\ngo 1.24\n",
				"fiber/fiber.go":                      "package fiber\n\ntype Cookie struct{ Name, SameSite string }\n",
				"fiber/middleware/session/session.go": "package session\n\ntype Config struct{ CookieSameSite string }\n",
				"fiber/middleware/csrf/csrf.go":       "package csrf\n\ntype Config struct{ CookieSameSite string }\n",
				"web/web.go": `package web

import "net/http"

func Allow(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		next.ServeHTTP(w, r)
	})
}
`,
				"main.go": `package main

import (
	"net/http"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/csrf"
	"github.com/gofiber/fiber/v2/middleware/session"

	"example.com/demo/web"
)

var (
	_ fiber.Cookie
	_ csrf.Config
	_ session.Config
)

func login(w http.ResponseWriter, r *http.Request) {
	` + tc.login + `
}

func main() {
	http.HandleFunc("/login", login)
	http.ListenAndServe(":8080", web.Allow(http.DefaultServeMux))
}
`,
			})
			rep := clitest.JSONReportIn(t, dir, "--enable="+report.RuleReflectedOrigin, "./...")
			if len(rep.Findings) != tc.found {
				t.Errorf("got %d findings, want %d:\n%+v", len(rep.Findings), tc.found, rep.Findings)
			}
		})
	}
}
