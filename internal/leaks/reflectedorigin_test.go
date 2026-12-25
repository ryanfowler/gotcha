package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestReflectedOrigin(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

import "net/http"

type Context struct {
	Request *http.Request
	Writer  http.ResponseWriter
}

func (c *Context) GetHeader(key string) string { return "" }
func (c *Context) Header(key, value string)    {}
`,
		"github.com/gofiber/fiber/v3/fiber.go": `package fiber

type Ctx interface {
	Get(key string, defaultValue ...string) string
	Set(key, value string)
}
`,
		"github.com/rs/cors/cors.go": `package cors

type Options struct {
	AllowOriginFunc  func(origin string) bool
	AllowCredentials bool
}

func New(options Options) any { return nil }
`,
		"p/p.go": `package p

import (
	"log"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v3"
	"github.com/rs/cors"
)

func Bad(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Credentials", "true") // want "the code permits credentials, and allows the origin of each request"
	}
}

func BadGin(c *gin.Context) {
	c.Header("Access-Control-Allow-Origin", c.GetHeader("Origin"))
	c.Header("Access-Control-Allow-Credentials", "true") // want "the code permits credentials, and allows the origin of each request"
}

func BadFiber(c fiber.Ctx) {
	c.Set("Access-Control-Allow-Origin", c.Get("Origin"))
	c.Set("Access-Control-Allow-Credentials", "true") // want "the code permits credentials, and allows the origin of each request"
}

func BadConfig() any {
	return cors.New(cors.Options{
		AllowOriginFunc:  func(string) bool { return true },
		AllowCredentials: true, // want "the code permits credentials, and allows the origin of each request"
	})
}

func BadConfigDefer() any {
	return cors.New(cors.Options{
		AllowOriginFunc: func(o string) bool {
			defer log.Println(o)
			return true
		},
		AllowCredentials: true, // want "the code permits credentials, and allows the origin of each request"
	})
}

func GoodConfigPanic() any {
	return cors.New(cors.Options{
		AllowOriginFunc:  func(string) bool { panic("unimplemented") },
		AllowCredentials: true,
	})
}

func GoodConfig() any {
	return cors.New(cors.Options{
		AllowOriginFunc:  func(origin string) bool { return strings.HasSuffix(origin, ".example.com") },
		AllowCredentials: true,
	})
}

func Good(w http.ResponseWriter, r *http.Request, allowed map[string]bool) {
	origin := r.Header.Get("Origin")
	if !allowed[origin] {
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}

func allowedOrigin(r *http.Request) bool { return r.Header.Get("Origin") == "https://example.com" }

func GoodRequest(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); origin != "" && allowedOrigin(r) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
}

func GoodWithoutCredentials(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleReflectedOrigin: true}})
	analyzertest.Run(t, dir, a, "p")
}
