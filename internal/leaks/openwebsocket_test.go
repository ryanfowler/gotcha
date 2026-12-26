package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestOpenWebSockets(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleOpenWebSocket, map[string]string{
		"github.com/gorilla/websocket/websocket.go": `package websocket

import "net/http"

type Conn struct{}

type Upgrader struct {
	ReadBufferSize int
	CheckOrigin    func(r *http.Request) bool
}

func (u *Upgrader) Upgrade(w http.ResponseWriter, r *http.Request, h http.Header) (*Conn, error) { return nil, nil }
`,
		"github.com/gorilla/sessions/sessions.go": `package sessions

import "net/http"

type Session struct{ Values map[any]any }
type CookieStore struct{}

func (s *CookieStore) Get(r *http.Request, name string) (*Session, error) { return nil, nil }
`,
		"github.com/coder/websocket/websocket.go": `package websocket

import "net/http"

type Conn struct{}

type AcceptOptions struct {
	InsecureSkipVerify bool
	OriginPatterns     []string
}

func Accept(w http.ResponseWriter, r *http.Request, o *AcceptOptions) (*Conn, error) { return nil, nil }
`,
		"p/p.go": `package p

import (
	"net/http"

	coder "github.com/coder/websocket"
	"github.com/gorilla/sessions"
	"github.com/gorilla/websocket"
)

var (
	open    = websocket.Upgrader{ReadBufferSize: 1024, CheckOrigin: func(r *http.Request) bool { return true }}
	pointer = &websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	same    = websocket.Upgrader{ReadBufferSize: 1024}
	some    = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return r.Host == "a" }}
	set     = websocket.Upgrader{CheckOrigin: accept}
	store   = &sessions.CookieStore{}
)

func accept(r *http.Request) bool { return true }

func global(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("session_token")
	if err != nil || cookie.Value == "" {
		return
	}
	open.Upgrade(w, r, nil) // want "this WebSocket accepts the pages of all sites"
}

func user(r *http.Request) string {
	session, _ := store.Get(r, "data")
	name, _ := session.Values["name"].(string)
	return name
}

func helper(w http.ResponseWriter, r *http.Request) {
	pointer.Upgrade(w, r, nil) // want "this WebSocket accepts the pages of all sites"
	_ = user(r)
}

func function(w http.ResponseWriter, r *http.Request) {
	r.Cookie("sid")
	set.Upgrade(w, r, nil) // want "this WebSocket accepts the pages of all sites"
}

type handler struct{ upgrader websocket.Upgrader }

func newHandler() *handler {
	return &handler{upgrader: websocket.Upgrader{CheckOrigin: accept}}
}

func (h *handler) serve(w http.ResponseWriter, r *http.Request) {
	r.Cookie("jwt")
	h.upgrader.Upgrade(w, r, nil) // want "this WebSocket accepts the pages of all sites"
}

func local(w http.ResponseWriter, r *http.Request) {
	r.Cookie("jwt")
	upgrader := websocket.Upgrader{}
	upgrader.CheckOrigin = func(r *http.Request) bool { return true }
	upgrader.Upgrade(w, r, nil) // want "this WebSocket accepts the pages of all sites"
}

func other(w http.ResponseWriter, r *http.Request) {
	r.Cookie("jwt")
	coder.Accept(w, r, &coder.AcceptOptions{InsecureSkipVerify: true}) // want "this WebSocket accepts the pages of all sites"
	coder.Accept(w, r, &coder.AcceptOptions{OriginPatterns: []string{"example.com"}})
	coder.Accept(w, r, nil)
}

// Correct code.

func sameHost(w http.ResponseWriter, r *http.Request) {
	r.Cookie("jwt")
	same.Upgrade(w, r, nil)
	some.Upgrade(w, r, nil)
}

func withoutCookie(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("token") == "" {
		return
	}
	open.Upgrade(w, r, nil)
}

func otherCookie(w http.ResponseWriter, r *http.Request) {
	r.Cookie("theme")
	open.Upgrade(w, r, nil)
}

func examines(w http.ResponseWriter, r *http.Request) {
	r.Cookie("jwt")
	if r.Header.Get("Origin") != "https://example.com" {
		return
	}
	open.Upgrade(w, r, nil)
}

func examinesMap(w http.ResponseWriter, r *http.Request) {
	r.Cookie("jwt")
	if len(r.Header["Origin"]) == 0 {
		return
	}
	open.Upgrade(w, r, nil)
}

func examinesFetch(w http.ResponseWriter, r *http.Request) {
	r.Cookie("jwt")
	if r.Header.Get("Sec-Fetch-Site") != "same-origin" {
		return
	}
	open.Upgrade(w, r, nil)
}

func changed(w http.ResponseWriter, r *http.Request, skip bool) {
	r.Cookie("jwt")
	options := &coder.AcceptOptions{InsecureSkipVerify: true}
	options.InsecureSkipVerify = skip
	coder.Accept(w, r, options)
}
`,
	}, "p")
}
