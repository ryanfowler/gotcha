package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestReplyAfterError checks a handler that continues after it sends an error.
func TestReplyAfterError(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) JSON(code int, obj any) {}
func (c *Context) Next()                  {}
`,
		"github.com/labstack/echo/v4/echo.go": `package echo

type Context interface {
	JSON(code int, obj any) error
	NoContent(code int) error
}
`,
		"p/p.go": `package p

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/labstack/echo/v4"
)

func allowed(r *http.Request) bool { return r.Header.Get("Token") == "a" }

func BadMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowed(r) {
			http.Error(w, "no", http.StatusForbidden) // want "Error does not stop the handler; it continues, and ServeHTTP at p.go:21 uses the same response again"
		}
		next.ServeHTTP(w, r)
	})
}

func fail(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(err.Error())
}

func badRequest(w http.ResponseWriter, err error) { fail(w, 400, err) }

func BadHelper(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		badRequest(w, err) // want "badRequest does not stop the handler"
	}
	name := r.Form.Get("name")
	if name == "" {
		http.Error(w, "no name", http.StatusBadRequest)
		return
	}
	fmt.Fprintln(w, name)
}

// The handler continues, if ReadAll does not fail.
func BadRead(w http.ResponseWriter, r *http.Request) {
	if !allowed(r) {
		http.Error(w, "no", 403) // want "Error does not stop the handler; it continues, and Write at p.go:55"
	}
	data, err := io.ReadAll(r.Body)
	if err != nil {
		log.Print(err)
		return
	}
	w.Write(data)
}

func respondJSON(w http.ResponseWriter, code int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		w.WriteHeader(500)
		return
	}
	w.WriteHeader(code)
	w.Write(data)
}

func respondError(w http.ResponseWriter, code int, text string) {
	respondJSON(w, code, map[string]string{"error": text})
}

func BadJSON(w http.ResponseWriter, r *http.Request) {
	if !allowed(r) {
		respondError(w, 401, "no") // want "respondError does not stop the handler"
	}
	respondJSON(w, 200, "ok")
}

// Correct: the function returns because of the same error.
func GoodSameError(w http.ResponseWriter, r *http.Request) {
	err := r.ParseForm()
	if err != nil {
		http.Error(w, "no", 400)
	}
	log.Print("done")
	if err != nil {
		return
	}
	w.Write(nil)
}

func BadLoop(w http.ResponseWriter, r *http.Request, in []string) {
	for _, s := range in {
		if s == "" {
			http.Error(w, "empty", http.StatusBadRequest) // want "Error does not stop the handler"
			break
		}
	}
	io.WriteString(w, "ok")
}

func BadRedirect(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" {
		http.Redirect(w, r, "/home", http.StatusFound) // want "Redirect does not stop the handler"
	}
	http.ServeFile(w, r, r.URL.Path)
}

func BadGin(c *gin.Context, err error) {
	if err != nil {
		c.JSON(500, err) // want "JSON does not stop the handler"
	}
	c.JSON(200, nil)
}

func BadEcho(c echo.Context, err error) error {
	if err != nil {
		c.JSON(500, err) // want "JSON does not stop the handler"
	}
	return c.NoContent(204)
}

func GoodEcho(c echo.Context, err error) error {
	if err != nil {
		return c.JSON(500, err)
	}
	return c.NoContent(204)
}

func GoodGin(c *gin.Context, err error) {
	if err != nil {
		c.JSON(500, err)
		return
	}
	c.JSON(200, nil)
}

// Correct: a flag stops the handler.
func GoodFlag(w http.ResponseWriter, r *http.Request) {
	failed := false
	if err := r.ParseForm(); err != nil {
		badRequest(w, err)
		failed = true
	}
	if failed {
		return
	}
	fmt.Fprintln(w, "ok")
}

// Correct: the code writes the text of the error page.
func GoodPage(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNotFound)
	fmt.Fprintln(w, "not found")
}

// Correct: the function sends only the header, and the caller sends the body.
func start(w http.ResponseWriter, code int) { w.WriteHeader(code) }

func GoodHeader(w http.ResponseWriter, r *http.Request) {
	if !allowed(r) {
		start(w, 403)
	}
	fmt.Fprintln(w, "text")
}

// Correct: the code of the error adds more text.
func GoodDetails(w http.ResponseWriter, r *http.Request, verbose bool) {
	if !allowed(r) {
		http.Error(w, "no", 403)
		if verbose {
			fmt.Fprintln(w, "no token")
		} else {
			fmt.Fprintln(w, "ask an administrator")
		}
		return
	}
	fmt.Fprintln(w, "ok")
}

// Correct: 103 is not the final status code.
func earlyHints(w http.ResponseWriter) { w.WriteHeader(103) }

func GoodHints(w http.ResponseWriter, r *http.Request) {
	earlyHints(w)
	http.Error(w, "failed", 500)
}

func loop(w http.ResponseWriter, n int) {
	if n > 0 {
		loop(w, n-1)
		return
	}
	http.NotFound(w, nil)
}

// The analysis does not know the response of a function that calls itself.
func MissedRecursion(w http.ResponseWriter, r *http.Request, mux *http.ServeMux) {
	if !allowed(r) {
		loop(w, 3)
	}
	mux.ServeHTTP(w, r)
}

func BadMux(w http.ResponseWriter, r *http.Request, mux *http.ServeMux) {
	if !allowed(r) {
		http.NotFound(w, r) // want "NotFound does not stop the handler"
	}
	mux.ServeHTTP(w, r)
}

func reply(code int, w http.ResponseWriter, text string) {
	if text == "" {
		w.WriteHeader(code)
		fmt.Fprint(w, "empty")
		return
	}
	w.WriteHeader(code)
	fmt.Fprint(w, text)
}

func BadCode(w http.ResponseWriter, r *http.Request) {
	if !allowed(r) {
		reply(403, w, "no") // want "reply does not stop the handler"
	}
	reply(200, w, "ok")
}

// Correct: the code adds more text to the error.
func GoodText(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "failed", 500)
	fmt.Fprintln(w, "try again")
}

// Correct: the first response is not an error.
func GoodStatus(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		fail(w, 200, err)
	}
	fmt.Fprintln(w, "text")
}

// Correct: the program stops, or the response is a different one.
func GoodOther(w, v http.ResponseWriter, r *http.Request) {
	if !allowed(r) {
		http.Error(w, "no", 403)
		http.Error(v, "no", 403)
		log.Fatal("no")
	}
	fmt.Fprintln(w, "text")
}

// Correct: the function sends an error only on some paths, and tells this to its caller.
func check(w http.ResponseWriter, r *http.Request) bool {
	if !allowed(r) {
		http.Error(w, "no", 403)
		return false
	}
	return true
}

func GoodCheck(w http.ResponseWriter, r *http.Request) {
	if !check(w, r) {
		return
	}
	fmt.Fprintln(w, "text")
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleReplyAfterError: true}})
	analyzertest.Run(t, dir, a, "p")
}
