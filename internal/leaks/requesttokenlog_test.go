package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestRequestTokenInLog checks the messages with the header Authorization of a request.
func TestRequestTokenInLog(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleRequestTokenInLog, map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

import "net/http"

type Context struct{ Request *http.Request }

func (c *Context) GetHeader(name string) string { return "" }
`,
		"p/p.go": `package p

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

func check(token string) error { return errors.New("wrong") }

func Handle(w http.ResponseWriter, r *http.Request) {
	header := r.Header.Get("Authorization")
	log.Println(header) // want "the message contains the header (A|a)uthorization"
	if header == "" {
		log.Println("no header", header)
		return
	}
	if !strings.HasPrefix(header, "Bearer ") {
		log.Println("wrong header", header)
		return
	}
	parts := strings.Split(header, " ")
	if len(parts) != 2 {
		log.Println("wrong header", header)
		return
	}
	log.Println(parts[0])
	log.Printf("token: %s", parts[1]) // want "the message contains the header (A|a)uthorization"
	token := strings.TrimPrefix(header, "Bearer ")
	log.Printf("%T", token)
	log.Println(len(token))
	if err := check(token); err != nil {
		log.Println("wrong token", token, err)
		return
	}
	fmt.Println("token: " + token) // want "the message contains the header (A|a)uthorization"
	log.Println(r.Header.Get("User-Agent"))
	log.Println(r.Header)                    // want "the message contains all the headers of a request"
	log.Printf("%v", r.Header)               // want "the message contains all the headers of a request"
	log.Println(r.Header.Get("X-Api-Key"))   // want "the message contains the header X-Api-Key"
	log.Println(len(r.Header), w.Header())
}

func Lengths(r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if ok {
		log.Println(token) // want "the message contains the header (A|a)uthorization"
	}
	if len(token) == 0 {
		log.Println("no token", token)
		return
	}
	if len(token) > 0 {
		log.Println(token) // want "the message contains the header (A|a)uthorization"
	}
	if len(token) < 20 {
		log.Println("short token", token)
	}
	if !isProduction() {
		log.Println(token)
	}
	log.Println(strings.Replace(token, "Bearer ", "", 1)) // want "the message contains the header (A|a)uthorization"
	log.Println(strings.ReplaceAll(token, token, "***"))
	log.Println(token[:4])
}

func isProduction() bool { return false }

func GoodHidden(w http.ResponseWriter, r *http.Request) {
	r.Header.Del("Authorization")
	log.Println(r.Header)
}

func GoodSend(request *http.Request) {
	log.Println(request.Header)
	other := &http.Request{Header: http.Header{"Accept": {"application/json"}}}
	log.Println(other.Header)
}

func GoodClient(response *http.Response) {
	request, _ := http.NewRequest("GET", "https://example.com", nil)
	log.Println(request.Header, response.Header)
	log.Println(request.Header.Get("Authorization"), response.Header.Get("Authorization"))
}

func Gin(c *gin.Context) {
	token := c.GetHeader("authorization")
	if token != "" {
		fmt.Println(token) // want "the message contains the header (A|a)uthorization"
	}
	fmt.Println(c.GetHeader("Accept"))
	fmt.Println(c.Request.Header) // want "the message contains all the headers of a request"
}

func Paths(w http.ResponseWriter, r *http.Request, next http.Handler, mode string) {
	if r.URL.Path == "/health" {
		next.ServeHTTP(w, r)
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	log.Println("auth token:", token) // want "the message contains the header (A|a)uthorization"
	if r.Method != "POST" {
		log.Println(r.Header) // want "the message contains all the headers of a request"
		return
	}
	if r.Header.Get("Accept") == "" {
		log.Println("no type", token) // want "the message contains the header (A|a)uthorization"
		return
	}
	if mode == "debug" {
		return
	}
	log.Println(token) // want "the message contains the header (A|a)uthorization"
}

func tokenOf(r *http.Request) string { return r.Header.Get("X-Auth-Token") }

type login struct{ token string }

func Checks(w http.ResponseWriter, r *http.Request, strict bool) {
	header := r.Header.Get("Authorization")
	if parts := strings.Fields(header); parts[0] != "Bearer" {
		log.Println("wrong scheme", header)
		return
	}
	if scheme, _, _ := strings.Cut(header, " "); strings.ToLower(scheme) != "bearer" {
		log.Println("wrong scheme", header)
		return
	}
	if header[:7] != "Bearer " {
		log.Println("wrong scheme", header)
		return
	}
	if tokenOf(r) == "" {
		log.Println("no token", r.Header)
		return
	}
	if values := r.Header["X-Api-Key"]; values[0] == "" {
		log.Println("no key", r.Header)
		return
	}
	if user, _, _ := r.BasicAuth(); user == "" {
		log.Println("no user", r.Header)
		return
	}
	var l login
	l.token = header
	if strict {
		l.token = tokenOf(r)
	}
	if l.token == "" {
		log.Println("no token", header)
		return
	}
	func() {
		if l.token != "admin" {
			log.Println("wrong token", r.Header.Get("Authorization"))
		}
	}()
	log.Println(header) // want "the message contains the header (A|a)uthorization"
}
`,
		"open/open.go": `package open

import (
	"log"
	"net/http"
)

// This server has no login.
func Handle(w http.ResponseWriter, r *http.Request) {
	log.Println(r.Header, r.Header.Get("Accept"))
}
`,
	}, "p", "open")
}
