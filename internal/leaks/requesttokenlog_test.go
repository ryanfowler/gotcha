package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestRequestTokenInLog checks the messages with the header Authorization of a request.
func TestRequestTokenInLog(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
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
		log.Println(token) // want "the message contains the header (A|a)uthorization"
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
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleRequestTokenInLog: true}}), "p", "open")
}
