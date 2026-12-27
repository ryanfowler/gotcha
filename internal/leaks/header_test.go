package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestHeaderAfterReply checks a handler that sets a header after it sent the response.
func TestHeaderAfterReply(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleHeaderAfterReply, map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

import "net/http"

type ResponseWriter interface{ http.ResponseWriter }

type Context struct{ Writer ResponseWriter }

func (c *Context) JSON(code int, obj any)                    {}
func (c *Context) Redirect(code int, to string)              {}
func (c *Context) Header(key, value string)                  {}
func (c *Context) SetCookie(name, value string, maxAge int) {}
`,
		"github.com/labstack/echo/v4/echo.go": `package echo

import "net/http"

type Response struct{}

func (r *Response) Header() http.Header { return nil }

type Context interface {
	JSON(code int, obj any) error
	Response() *Response
	SetCookie(cookie *http.Cookie)
}
`,
		// One function announces the trailer, and a different one sets it.
		"trailer/trailer.go": `package trailer

import (
	"fmt"
	"net/http"
)

func Announce(w http.ResponseWriter) { w.Header().Set("Trailer", "X-Sum") }

func Reply(w http.ResponseWriter) {
	fmt.Fprintln(w, "hello")
	w.Header().Set("X-Sum", "1")
}
`,
		"p/p.go": `package p

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptrace"
	"net/textproto"

	"github.com/gin-gonic/gin"
	"github.com/labstack/echo/v4"
)

func BadHeader(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusCreated)
	w.Header().Set("Content-Type", "text/plain") // want "the client does not get this header: WriteHeader at p.go:17 sent the status code and the headers before"
	w.Header().Set("X-Other", "1")
}

func BadVariable(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	fmt.Fprintln(w, "hello")
	h["X-Name"] = []string{"a"} // want "the client does not get this header"
}

func BadStatus(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode("created")
	w.WriteHeader(http.StatusCreated) // want "the client does not get this status code: Encode"
}

func BadLateQuery(w http.ResponseWriter, load func() (string, error)) {
	fmt.Fprint(w, "<html>")
	name, err := load()
	if err != nil {
		w.WriteHeader(500) // want "this status code: Fprint"
		return
	}
	fmt.Fprint(w, name)
}

func BadProxy(w http.ResponseWriter, resp *http.Response) {
	w.WriteHeader(resp.StatusCode)
	for k, values := range resp.Header {
		for _, v := range values {
			w.Header().Add(k, v) // want "this header"
		}
	}
	io.Copy(w, resp.Body)
}

func BadCopy(w http.ResponseWriter, resp *http.Response) {
	w.WriteHeader(resp.StatusCode)
	maps.Copy(w.Header(), resp.Header) // want "these headers"
}

func BadRestored(w http.ResponseWriter) {
	saved := w.Header().Clone()
	w.WriteHeader(http.StatusCreated)
	maps.Copy(w.Header(), saved) // want "these headers"
}

// GoodRestored removes the headers of a status code of the class 1xx from the final response.
func GoodRestored(w http.ResponseWriter, code int, hints http.Header) {
	header := w.Header()
	saved := header.Clone()
	maps.Copy(header, hints)
	w.WriteHeader(code)
	clear(header)
	maps.Copy(header, saved)
}

func prepare(w http.ResponseWriter) error { return w.(interface{ Flush() error }).Flush() }

func BadEarlierFailure(w http.ResponseWriter) {
	err := prepare(w)
	w.WriteHeader(http.StatusOK)
	if err != nil {
		w.Header().Set("X-Error", "1") // want "the client does not get this header"
	}
}

func BadCookie(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/", http.StatusFound)
	http.SetCookie(w, &http.Cookie{Name: "a"}) // want "this cookie"
}

func reply(w http.ResponseWriter, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	_, err = w.Write(data)
	return err
}

func BadHelper(w http.ResponseWriter, r *http.Request) {
	reply(w, 1)
	w.Header().Set("Cache-Control", "no-store") // want "this header: reply at"
}

func BadGin(c *gin.Context) {
	c.JSON(200, nil)
	c.Header("X-Name", "a") // want "this header: JSON"
}

func BadGinWriter(c *gin.Context) {
	c.JSON(200, nil)
	c.Writer.Header().Set("X-Name", "a") // want "this header: JSON"
}

func BadEcho(c echo.Context) error {
	if err := c.JSON(200, nil); err != nil {
		return err
	}
	c.Response().Header().Set("X-Name", "a") // want "this header: JSON"
	c.SetCookie(nil)
	return nil
}

// GoodStatusOK sets the status that the client has.
func GoodStatusOK(w http.ResponseWriter, text []byte) {
	w.Write(text)
	w.WriteHeader(http.StatusOK)
}

func BadStatusOK(w http.ResponseWriter) {
	http.Error(w, "not found", http.StatusNotFound)
	w.WriteHeader(http.StatusOK) // want "the client does not get this status code"
}

func GoodOrder(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusCreated)
	fmt.Fprintln(w, "hello")
}

func GoodBranch(w http.ResponseWriter, r *http.Request) {
	if r.Method == "HEAD" {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintln(w, "hello")
}

func GoodFailure(w http.ResponseWriter, r *http.Request) {
	if err := reply(w, 1); err != nil {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(500)
	}
}

func GoodLateFailure(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(200)
	if err := json.NewEncoder(w).Encode(1); err != nil {
		w.WriteHeader(500)
	}
}

func GoodEarlyHints(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusEarlyHints)
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
}

func GoodForwardHints(w http.ResponseWriter) *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
			w.WriteHeader(code)
			w.Header().Set("Link", "")
			return nil
		},
	}
}

func copyTo(w http.ResponseWriter, r io.Reader) error {
	_, err := io.Copy(w, r)
	return err
}

func GoodCopyFailure(w http.ResponseWriter, r io.Reader) {
	w.WriteHeader(200)
	if err := copyTo(w, r); err != nil {
		w.WriteHeader(500)
	}
}

func GoodTrailerPrefix(w http.ResponseWriter, r *http.Request, name string) {
	fmt.Fprintln(w, "hello")
	w.Header().Set(http.TrailerPrefix+name, "1")
	w.Header().Set("Trailer:X-Sum", "1")
	w.Header().Set("Grpc-Status", "0")
}

func GoodNext(next http.Handler, w http.ResponseWriter, r *http.Request) {
	next.ServeHTTP(w, r)
	w.Header().Set("X-Name", "a") // next possibly sent nothing
}

func GoodEmpty(w http.ResponseWriter, resp *http.Response) {
	io.Copy(w, resp.Body)
	w.WriteHeader(204)
}

func Header() http.Header { return make(http.Header) }

func GoodFunction(w http.ResponseWriter) {
	w.WriteHeader(200)
	Header().Set("X-Name", "a")
}

func GoodOther(a, b http.ResponseWriter) {
	a.WriteHeader(200)
	b.Header().Set("X-Name", "a")
}

func copyAll(w http.ResponseWriter, next func() (string, error)) error {
	for {
		_, err := next()
		if err != nil {
			if err == io.EOF {
				break
			}
			w.WriteHeader(400)
			return err
		}
	}
	return nil
}

// GoodOnlyFailure replies in the helper only if the helper also gives an error.
func GoodOnlyFailure(w http.ResponseWriter, next func() (string, error)) {
	if err := copyAll(w, next); err != nil {
		return
	}
	w.Header().Set("X-Name", "a")
}

func replyAll(w http.ResponseWriter, next func() (string, error)) error {
	if _, err := next(); err != nil {
		w.WriteHeader(400)
		return err
	}
	w.WriteHeader(202)
	return nil
}

func BadBoth(w http.ResponseWriter, next func() (string, error)) {
	if err := replyAll(w, next); err != nil {
		return
	}
	w.Header().Set("X-Name", "a") // want "the client does not get this header: replyAll"
}

// Redirect of gin sends the header after the handler if the request is not a GET request.
func GoodGinRedirect(c *gin.Context) {
	c.Redirect(302, "/")
	c.SetCookie("a", "b", 1)
}
`,
	}, "p", "trailer")
}
