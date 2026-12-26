package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestWeakOriginCheck(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleWeakOriginCheck, map[string]string{
		"github.com/gorilla/websocket/websocket.go": `package websocket

import "net/http"

type Upgrader struct{ CheckOrigin func(r *http.Request) bool }
`,
		"github.com/rs/cors/cors.go": `package cors

type Options struct {
	AllowOriginFunc  func(origin string) bool
	AllowOriginsFunc func(origin string) (bool, error)
	AllowedOrigins   []string
}
`,
		"p/p.go": `package p

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/gorilla/websocket"
	"github.com/rs/cors"
)

type (
	upgrader = websocket.Upgrader
	config   = cors.Options
	// The fields of this type have only the names of such fields.
	own struct{ CheckOrigin func(origin string) bool }
)

func suffix(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if strings.HasSuffix(origin, "example.com") { // want "HasSuffix with .example.com. accepts the origin https://evilexample.com, and an attacker can register this name"
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}
}

func suffixWithDot(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "https://example.com" || strings.HasSuffix(origin, ".example.com") {
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}
}

func shared(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if strings.HasPrefix(origin, "https://") && strings.HasSuffix(origin, ".vercel.app") { // want "each person can make a website below vercel.app"
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}
}

func log(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); strings.HasSuffix(origin, "example.com") {
		w.Header().Set("X-Seen", origin)
	}
}

func fixed(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); strings.HasSuffix(origin, "example.com") {
		w.Header().Set("Access-Control-Allow-Origin", "https://example.com")
	}
}

func allowed(origin string) bool {
	return origin == "https://example.com" || strings.HasPrefix(origin, "http://localhost") // want "accepts the origin http://localhost.evil.example"
}

func helper(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); allowed(origin) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}
}

var up = upgrader{CheckOrigin: func(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Origin"), "localhost") // want "accepts the origin https://localhost.evil.example"
}}

type server struct{}

func (server) check(r *http.Request) bool {
	u, err := url.Parse(r.Header.Get("Origin"))
	if err != nil {
		return false
	}
	return strings.HasSuffix(u.Hostname(), "example.com") // want "accepts the origin https://evilexample.com"
}

func (server) checkHost(r *http.Request) bool {
	u, err := url.Parse(r.Header.Get("Origin"))
	if err != nil {
		return false
	}
	return u.Host == "example.com" || strings.HasSuffix(u.Host, ".example.com") || strings.HasPrefix(u.Host, "localhost:")
}

func (s server) use() []upgrader { return []upgrader{{CheckOrigin: s.check}, {CheckOrigin: s.checkHost}} }

var errOrigin = errors.New("wrong origin")

var configs = []config{
	{AllowOriginFunc: func(origin string) bool { return strings.HasPrefix(origin, "http://localhost:") }},
	{AllowOriginFunc: func(origin string) bool { return strings.HasPrefix(origin, "http://192.168.") }}, // want "accepts the origin http://192.168.evil.example"
	{AllowOriginFunc: func(origin string) bool { return strings.HasPrefix(origin, "https://") }},
	{AllowOriginFunc: func(origin string) bool { return strings.HasPrefix(origin, "chrome-extension://") }},
	{AllowOriginFunc: func(origin string) bool { return strings.HasSuffix(origin, "localhost") }},
	{AllowOriginFunc: func(origin string) bool { return strings.Contains(origin, ":3000") }}, // want "accepts the origin https://evil.example:3000"
	{AllowOriginFunc: func(origin string) bool { return strings.Contains(origin, "..") || strings.Contains(origin, ":abc") || strings.Contains(origin, ":080") || strings.HasSuffix(origin, "a..com") }},
	{AllowOriginsFunc: func(origin string) (bool, error) {
		if strings.HasSuffix(origin, "example.com") {
			return true, errors.New("wrong origin")
		}
		return false, nil
	}},
	{AllowOriginsFunc: func(origin string) (bool, error) { return strings.HasSuffix(origin, "example.com"), errOrigin }},
	{AllowOriginsFunc: func(origin string) (bool, error) { return strings.HasSuffix(origin, "example.com"), nil }}, // want "accepts the origin https://evilexample.com"
}

var ownCheck = own{CheckOrigin: func(origin string) bool { return strings.HasSuffix(origin, "example.org") }} // want "accepts the origin https://evilexample.org"
`,
	}, "p")
}
