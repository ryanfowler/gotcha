package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestServedEnvFile(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/joho/godotenv/godotenv.go": `package godotenv

func Load(files ...string) error { return nil }
`,
		"github.com/joho/godotenv/autoload/autoload.go": `package autoload
`,
		"github.com/gofiber/fiber/v2/fiber.go": `package fiber

type Static struct{}
type App struct{}

func (a *App) Static(prefix, root string, config ...Static) *App { return a }
func (a *App) Listen(addr string) error                          { return nil }
`,
		"github.com/gin-gonic/gin/gin.go": `package gin

import "net/http"

type Context struct{}
type HandlerFunc func(*Context)
type Engine struct{}

func (e *Engine) Static(path, root string)                  {}
func (e *Engine) GET(path string, handlers ...HandlerFunc) {}
func (e *Engine) Run(addr ...string) error                  { return nil }
func (e *Engine) RunTLS(addr, certFile, keyFile string) error { return nil }

func WrapH(h http.Handler) HandlerFunc { return nil }
`,
		"github.com/labstack/echo/v4/echo.go": `package echo

type Echo struct{}

func (e *Echo) Static(prefix, root string) {}
func (e *Echo) Start(address string) error { return nil }
`,
		"github.com/gorilla/mux/mux.go": `package mux

import "net/http"

type Router struct{}
type Route struct{}

func (r *Router) Handle(path string, h http.Handler) *Route { return nil }
func (r *Router) PathPrefix(prefix string) *Route { return nil }
func (r *Router) Path(path string) *Route         { return nil }
func (r *Route) Handler(h http.Handler) *Route    { return r }
`,
		"p/p.go": `package p

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/gorilla/mux"
	"github.com/joho/godotenv"
)

func init() { godotenv.Load() }

const root = http.Dir(".")

func count(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { next.ServeHTTP(w, r) })
}

func hideDots(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/.") {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func label(name string, next http.Handler) http.Handler { return next }

func cache(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".css") {
			w.Header().Set("Cache-Control", "max-age=86400")
		}
		next.ServeHTTP(w, r)
	})
}

func Debug() { http.ListenAndServe("localhost:6060", nil) }

func Bad(m *http.ServeMux, e *gin.Engine, r *mux.Router, f *fiber.App) {
	m.Handle("/", label("starting /server", cache(http.FileServer(root)))) // want "the server serves all files of its working folder"
	f.Static("/", "./") // want "the server serves all files of its working folder"
	http.Handle("/", http.FileServer(http.Dir("."))) // want "the program reads its settings from the file .env there"
	folder := "./"
	m.Handle("/app/", count(http.StripPrefix("/app", http.FileServer(http.Dir(folder)))))    // want "the server serves all files of its working folder"
	m.Handle("GET /app/", http.StripPrefix("/app/", count(http.FileServer(root))))           // want "the server serves all files of its working folder"
	m.Handle("/files/{name...}", http.StripPrefix("/files", http.FileServer(root)))          // want "the server serves all files of its working folder"
	m.Handle("/", http.StripPrefix("/app/", http.FileServer(root)))                          // want "the server serves all files of its working folder"
	http.ListenAndServe(":80", http.FileServer(root))                                        // want "the server serves all files of its working folder"
	r.PathPrefix("/docs/").Handler(http.StripPrefix("/docs/", http.FileServer(root)))        // want "the server serves all files of its working folder"
	e.GET("/app/*file", gin.WrapH(http.StripPrefix("/app", http.FileServer(root))))          // want "the server serves all files of its working folder"
	e.Static("/static", ".")                                                                 // want "the server serves all files of its working folder"
	files := http.FileServer(root)                                                           // want "the server serves all files of its working folder"
	server := http.Server{Addr: ":80", Handler: files}
	server.ListenAndServe()
}

func Good(m *http.ServeMux, e *gin.Engine, r *mux.Router) {
	m.Handle("/", http.FileServer(http.Dir("./public")))
	m.Handle("/swagger.yaml", http.FileServer(root))
	m.Handle("/one.yaml", label("allow /*", http.FileServer(root)))
	m.Handle("/{$}", http.FileServer(root))
	m.Handle("/app/*", http.StripPrefix("/app", http.FileServer(root)))
	m.Handle("/api/{version}/", http.StripPrefix("/api", http.FileServer(root)))
	m.Handle("/", hideDots(http.FileServer(root)))
	m.Handle("GET /login.css", http.FileServer(root))
	m.Handle("/app/", http.FileServer(root)) // serves the folder app
	m.Handle("/app/js/", http.StripPrefix("/app", http.FileServer(root)))
	r.PathPrefix("/docs/").Handler(http.FileServer(root))
	r.Handle("/", http.FileServer(root)) // only for the path "/"
	r.Path("/swagger.yaml").Handler(http.FileServer(root))
	e.GET("/swagger.yaml", gin.WrapH(http.FileServer(root)))
	e.Static("/static", "./static")
}
`,
		"q/q.go": `package q

import (
	"net/http"

	"github.com/joho/godotenv"
)

func Good() {
	godotenv.Load("/etc/app/.env")
	godotenv.Load("config/.env")
	http.Handle("/", http.FileServer(http.Dir(".")))
}
`,
		"r/r.go": `package r

import "net/http"

func Good() { http.Handle("/", http.FileServer(http.Dir("."))) }
`,
		"s/s.go": `package s

import (
	"net"
	"net/http"

	"github.com/joho/godotenv"
)

func Local() {
	godotenv.Load(".env.local", "/etc/app/.env")
	http.Handle("/", http.FileServer(http.Dir(".")))
	go http.ListenAndServe("localhost:8080", nil)
	listener, _ := net.Listen("tcp", "127.0.0.1:80")
	http.Serve(listener, http.FileServer(http.Dir(".")))
}
`,
		"t/t.go": `package t

import (
	"net/http"

	"github.com/joho/godotenv"
)

func Bad() {
	godotenv.Load("/etc/app/.env", ".env.local")
	http.Handle("/", http.FileServer(http.Dir("."))) // want "reads its settings from the file .env.local there"
}
`,
		"u/u.go": `package u

import (
	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"
)

func LocalGin(e *gin.Engine) {
	godotenv.Load()
	e.Static("/files", ".")
	e.Run("127.0.0.1:8080")
}
`,
		"v/v.go": `package v

import (
	"github.com/joho/godotenv"
	"github.com/labstack/echo/v4"
)

func LocalEcho(e *echo.Echo) {
	godotenv.Load()
	e.Static("/files", ".")
	e.Start("localhost:1323")
}
`,
		"w/w.go": `package w

import (
	"net/http"

	_ "github.com/joho/godotenv/autoload"
)

func BadAutoload() {
	http.Handle("/", http.FileServer(http.Dir("."))) // want "the program reads its settings from the file .env there"
}
`,
		"x/x.go": `package x

import (
	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"
)

func RemoteGin(e *gin.Engine) {
	godotenv.Load()
	e.Static("/files", ".") // want "the server serves all files of its working folder"
	e.Run()
}
`,
		"y/y.go": `package y

import (
	"github.com/gofiber/fiber/v2"
	"github.com/joho/godotenv"
)

func LocalFiber(f *fiber.App) {
	godotenv.Load()
	f.Static("/files", ".")
	f.Listen("127.0.0.1:3000")
}
`,
		"z/z.go": `package z

import (
	"github.com/gin-gonic/gin"
	_ "github.com/joho/godotenv/autoload"
)

func LocalTLS(e *gin.Engine) {
	e.Static("/files", ".")
	e.RunTLS("localhost:8443", "cert.pem", "key.pem")
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleServedEnvFile: true}})
	analyzertest.Run(t, dir, a, "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z")
}
