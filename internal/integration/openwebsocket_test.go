package integration

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestOpenWebSocketSetting tests a WebSocket in a different package than the code that sends the cookie.
func TestOpenWebSocketSetting(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, login string // the statement that sends the cookie
		mode        string // a function that login uses
		found       int
	}{
		{name: "no attribute", login: `http.SetCookie(w, &http.Cookie{Name: "session"})`},
		{name: "none", login: `http.SetCookie(w, &http.Cookie{Name: "session", SameSite: http.SameSiteNoneMode})`, found: 1},
		{name: "lax", login: `http.SetCookie(w, &http.Cookie{Name: "session", SameSite: http.SameSiteLaxMode})`},
		{name: "function", login: `http.SetCookie(w, &http.Cookie{Name: "session", SameSite: mode()})`, mode: "func mode() http.SameSite { return http.SameSiteStrictMode }"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{
				"go.mod":           "module example.com/demo\n\ngo 1.24\n\nrequire github.com/gorilla/websocket v1.5.0\n\nreplace github.com/gorilla/websocket => ./websocket\n",
				"websocket/go.mod": "module github.com/gorilla/websocket\n\ngo 1.24\n",
				"websocket/websocket.go": `package websocket

import "net/http"

type Conn struct{}
type Upgrader struct{ CheckOrigin func(r *http.Request) bool }

func (u *Upgrader) Upgrade(w http.ResponseWriter, r *http.Request, h http.Header) (*Conn, error) {
	return nil, nil
}
`,
				"chat/chat.go": `package chat

import (
	"net/http"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

func Serve(w http.ResponseWriter, r *http.Request) {
	if _, err := r.Cookie("session"); err != nil {
		return
	}
	upgrader.Upgrade(w, r, nil)
}
`,
				"main.go": `package main

import (
	"net/http"

	"example.com/demo/chat"
)

` + tc.mode + `

func login(w http.ResponseWriter, r *http.Request) {
	` + tc.login + `
}

func main() {
	http.HandleFunc("/login", login)
	http.HandleFunc("/chat", chat.Serve)
	http.ListenAndServe(":8080", nil)
}
`,
			})
			rep := clitest.JSONReportIn(t, dir, "--enable="+report.RuleOpenWebSocket, "./...")
			if len(rep.Findings) != tc.found {
				t.Errorf("got %d findings, want %d:\n%+v", len(rep.Findings), tc.found, rep.Findings)
			}
		})
	}
}

// TestOpenWebSocketSessions tests the default options of the sessions of gorilla, which depend on the version.
func TestOpenWebSocketSessions(t *testing.T) {
	t.Parallel()
	const partitioned = "Partitioned bool"
	for _, tc := range []struct {
		name, field string // a field of sessions.Options
		options     string // the statement that changes the options
		found       int
	}{
		{name: "version 1.4", field: partitioned, found: 1},
		{name: "version 1.2"},
		{name: "one field", field: partitioned, options: "store.Options.HttpOnly = true", found: 1},
		{name: "new options", field: partitioned, options: `store.Options = &sessions.Options{Path: "/", HttpOnly: true}`},
		{name: "options that remove", field: partitioned, options: "(&sessions.Session{}).Options = &sessions.Options{MaxAge: -1}", found: 1},
		{name: "copy", field: partitioned, options: "options := *store.Options\n\toptions.HttpOnly = true\n\tstore.Options = &options", found: 1},
		{name: "new options with none", options: `store.Options = &sessions.Options{Path: "/", SameSite: http.SameSiteNoneMode}`, found: 1},
		{name: "lax", field: partitioned, options: "store.Options.SameSite = http.SameSiteLaxMode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{
				"go.mod": "module example.com/demo\n\ngo 1.24\n\nrequire (\n\tgithub.com/coder/websocket v1.8.0\n\tgithub.com/gorilla/sessions v1.4.0\n)\n\n" +
					"replace github.com/coder/websocket => ./websocket\n\nreplace github.com/gorilla/sessions => ./sessions\n",
				"websocket/go.mod": "module github.com/coder/websocket\n\ngo 1.24\n",
				"websocket/websocket.go": `package websocket

import "net/http"

type Conn struct{}
type AcceptOptions struct{ InsecureSkipVerify bool }

func Accept(w http.ResponseWriter, r *http.Request, o *AcceptOptions) (*Conn, error) { return nil, nil }
`,
				"sessions/go.mod": "module github.com/gorilla/sessions\n\ngo 1.24\n",
				"sessions/sessions.go": `package sessions

import "net/http"

type Options struct {
	Path     string
	MaxAge   int
	HttpOnly bool
	SameSite http.SameSite
	` + tc.field + `
}
type Session struct {
	Values  map[any]any
	Options *Options
}
type CookieStore struct{ Options *Options }

func NewCookieStore(keys ...[]byte) *CookieStore { return &CookieStore{Options: new(Options)} }

func (s *CookieStore) Get(r *http.Request, name string) (*Session, error) { return nil, nil }
`,
				"main.go": `package main

import (
	"net/http"
	"os"

	"github.com/coder/websocket"
	"github.com/gorilla/sessions"
)

var store = sessions.NewCookieStore([]byte(os.Getenv("KEY")))

func chat(w http.ResponseWriter, r *http.Request) {
	session, err := store.Get(r, "data")
	if err != nil || session.Values["user"] == nil {
		return
	}
	websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
}

func main() {
	` + tc.options + `
	http.HandleFunc("/chat", chat)
	http.ListenAndServe(":8080", nil)
}
`,
			})
			rep := clitest.JSONReportIn(t, dir, "--enable="+report.RuleOpenWebSocket, "./...")
			if len(rep.Findings) != tc.found {
				t.Errorf("got %d findings, want %d:\n%+v", len(rep.Findings), tc.found, rep.Findings)
			}
		})
	}
}
