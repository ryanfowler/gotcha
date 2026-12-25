package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRequestInHTML(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestInHTML, `package p

import (
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
)

func Bad(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "<h1>Hello %s</h1>", r.FormValue("name")) // want "the page contains the text that FormValue gives"
	fmt.Fprintf(w, "<h1>Hello "+r.FormValue("fmtname")+"</h1>") // want "the page contains the text that FormValue gives"
	io.WriteString(w, "<p>"+r.FormValue("text")+"</p>")      // want "the page contains the text that FormValue gives"
	q := r.URL.Query().Get("q")
	w.Write([]byte("<!DOCTYPE html><body>" + q)) // want "the page contains the text that Get gives"
}

func BadHeader(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "Hello <b>%s</b>", r.FormValue("name")) // want "the page contains the text that FormValue gives"
}

func BadEarlyErrorHeader(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		return
	}
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprintf(w, "<h1>%s</h1>", r.FormValue("name")) // want "the page contains the text that FormValue gives"
}

func BadTemplate(r *http.Request) template.HTML {
	return template.HTML(r.FormValue("text")) // want "template.HTML turns off the escape of the text"
}

func BadExecute(w http.ResponseWriter, r *http.Request, t *template.Template) {
	t.Execute(w, template.HTML(r.FormValue("comment")))                                  // want "template.HTML turns off the escape of the text"
	t.Execute(w, map[string]any{"text": template.HTML(r.URL.Query().Get("description"))}) // want "template.HTML turns off the escape of the text"
}

type post struct {
	content  template.HTML
	sections map[string]template.HTML
}

func GoodAuthor(r *http.Request, p *post) {
	p.content = template.HTML(r.FormValue("content")) // the author of the page writes HTML
	p.sections["intro"] = template.HTML(r.FormValue("intro"))
}

func Good(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "Hello %s", r.FormValue("name1")) // plain text
	fmt.Fprintf(w, "<h1>%x</h1>", r.FormValue("hex1"))
	fmt.Fprintf(w, "<h1>%X</h1>", r.FormValue("hex2"))
	w.Write([]byte(r.FormValue("hub.challenge")))
	fmt.Fprintf(w, "<h1>Hello %s</h1>", html.EscapeString(r.FormValue("name2")))
	fmt.Fprintf(w, "<h1>Hello %q</h1>", template.HTMLEscapeString(r.FormValue("name3")))
	fmt.Printf("<h1>Hello %s</h1>", r.FormValue("name4"))
	kind := r.FormValue("kind")
	if kind != "a" && kind != "b" {
		return
	}
	fmt.Fprintf(w, "<h1>%s</h1>", kind)
}

func GoodOutgoingHeader(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("GET", "https://example.com", nil)
	req.Header.Set("Content-Type", "text/html")
	fmt.Fprintf(w, "usage: <name> got %s", r.FormValue("name"))
}

func GoodHeader(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintf(w, "<h1>Hello %s</h1>", r.FormValue("name"))
}

func GoodTemplate() template.HTML { return template.HTML("<b>text</b>") }
`)
}

func TestRequestInHTMLOfFrameworks(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) Query(key string) string                       { return "" }
func (c *Context) Data(code int, contentType string, data []byte) {}
`,
		"github.com/labstack/echo/v4/echo.go": `package echo

type Context interface {
	QueryParam(name string) string
	HTML(code int, html string) error
}
`,
		"github.com/labstack/echo/v5/echo.go": `package echo

type Context struct{}

func (c *Context) QueryParam(name string) string     { return "" }
func (c *Context) HTML(code int, html string) error  { return nil }
`,
		"p/p.go": `package p

import (
	"github.com/gin-gonic/gin"
	"github.com/labstack/echo/v4"
	echov5 "github.com/labstack/echo/v5"
)

func Gin(c *gin.Context) {
	c.Data(200, "Text/HTML; charset=utf-8", []byte("<b>"+c.Query("name")+"</b>")) // want "the page contains the text that Query gives"
	c.Data(200, "text/plain", []byte("<b>"+c.Query("other")+"</b>"))
}

func Echo(c echo.Context) error {
	return c.HTML(200, "<b>"+c.QueryParam("name")+"</b>") // want "the page contains the text that QueryParam gives"
}

func EchoV5(c *echov5.Context) error {
	return c.HTML(200, "<b>"+c.QueryParam("name")+"</b>") // want "the page contains the text that QueryParam gives"
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleRequestInHTML: true}})
	analyzertest.Run(t, dir, a, "p")
}

func TestEchoV5Rules(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/labstack/echo/v5/echo.go": `package echo

type Context struct{}

func (c *Context) JSON(code int, i any) error { return nil }
func (c *Context) Bind(i any) error           { return nil }
`,
		"p/p.go": `package p

import (
	"errors"
	"net/http"

	echo "github.com/labstack/echo/v5"
)

type hidden struct{ name string }

func BadErrorAsJSON(c *echo.Context) error {
	err := errors.New("boom")
	return c.JSON(http.StatusInternalServerError, map[string]any{"error": err}) // want "the code writes an error value as JSON"
}

func BadNoContentBody(c *echo.Context) error {
	return c.JSON(http.StatusNoContent, map[string]string{"ok": "true"}) // want "the status 204 permits no body"
}

func BadEmptyJSON(c *echo.Context) error {
	var h hidden
	return c.Bind(&h) // want "the call sets no field"
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{
		report.RuleErrorAsJSON:   true,
		report.RuleNoContentBody: true,
		report.RuleEmptyJSON:     true,
	}})
	analyzertest.Run(t, dir, a, "p")
}
