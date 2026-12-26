package main

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestOpenWebSocketSetting tests a WebSocket in a different package than the code that sends the cookie.
func TestOpenWebSocketSetting(t *testing.T) {
	for _, tc := range []struct {
		name, login string // the statement that sends the cookie
		mode        string // a function that login uses
		found       int
	}{
		{name: "no attribute", login: `http.SetCookie(w, &http.Cookie{Name: "session"})`, found: 1},
		{name: "none", login: `http.SetCookie(w, &http.Cookie{Name: "session", SameSite: http.SameSiteNoneMode})`, found: 1},
		{name: "lax", login: `http.SetCookie(w, &http.Cookie{Name: "session", SameSite: http.SameSiteLaxMode})`},
		{name: "function", login: `http.SetCookie(w, &http.Cookie{Name: "session", SameSite: mode()})`, mode: "func mode() http.SameSite { return http.SameSiteStrictMode }"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			module(t, map[string]string{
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
			rep := jsonReport(t, "-enable="+report.RuleOpenWebSocket, "./...")
			if len(rep.Findings) != tc.found {
				t.Errorf("got %d findings, want %d:\n%+v", len(rep.Findings), tc.found, rep.Findings)
			}
		})
	}
}
