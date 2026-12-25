package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestMiddlewareWithoutAbort checks a middleware of gin that answers a request, but does not stop the next handlers.
func TestMiddlewareWithoutAbort(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

import "net/http"

type Context struct{ Request *http.Request }

type HandlerFunc func(*Context)

func (c *Context) JSON(code int, obj any)                {}
func (c *Context) Redirect(code int, to string)          {}
func (c *Context) AbortWithStatusJSON(code int, obj any) {}
func (c *Context) Abort()                                {}
func (c *Context) Next()                                 {}
func (c *Context) BindJSON(obj any) error                { return nil }
func (c *Context) GetHeader(key string) string           { return "" }
`,
		"respond/respond.go": `package respond

import "github.com/gin-gonic/gin"

func Fail(c *gin.Context) { c.AbortWithStatusJSON(401, "no") }

func User(c *gin.Context) string { return c.GetHeader("User") }

func Abort(c *gin.Context) error { c.Abort(); return nil }
`,
		"p/p.go": `package p

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"respond"
)

func Bad() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader("Token") == "" {
			c.JSON(http.StatusUnauthorized, "no token") // want "JSON sends the answer, but does not stop gin, which then calls the next handlers"
			return
		}
		c.Next()
	}
}

func BadWithoutReturn(c *gin.Context) {
	if c.GetHeader("Token") == "" {
		c.JSON(http.StatusUnauthorized, "no token") // want "does not stop gin"
	}
	c.Next()
}

func BadRedirect(c *gin.Context) {
	if c.GetHeader("Token") == "" {
		c.Redirect(302, "/login") // want "Redirect sends the answer"
		return
	}
	c.Next()
}

func fail(c *gin.Context, code int) { c.JSON(code, "no") }

func BadHelper(c *gin.Context) {
	if c.GetHeader("Token") == "" {
		fail(c, 403) // want "fail sends the answer"
		return
	}
	if c.GetHeader("Token") == "b" {
		c.AbortWithStatusJSON(403, "no")
		return
	}
	c.Next()
}

func BadCached(c *gin.Context) {
	if c.GetHeader("Cached") != "" {
		c.JSON(200, "cached") // want "JSON sends the answer"
		return
	}
	c.Next()
}

func BadExternal(c *gin.Context) {
	if respond.User(c) == "" {
		c.JSON(403, "no") // want "JSON sends the answer"
		return
	}
	c.Next()
}

func GoodExternal(c *gin.Context) {
	if c.GetHeader("Token") == "" {
		respond.Abort(c)
		c.JSON(403, "no")
		return
	}
	c.Next()
}

func BadRecovery(c *gin.Context) {
	defer func() {
		if r := recover(); r != nil {
			c.AbortWithStatusJSON(500, "no")
		}
	}()
	if c.GetHeader("Token") == "" {
		c.JSON(401, "no") // want "JSON sends the answer"
		return
	}
	c.Next()
}

func BadGoroutine(c *gin.Context) {
	if c.GetHeader("Token") == "" {
		c.JSON(401, "no") // want "JSON sends the answer"
		go respond.Fail(c)
		return
	}
	c.Next()
}

func BadAfterBind(c *gin.Context) {
	var body struct{ Token string }
	if err := c.BindJSON(&body); err == nil {
		if body.Token == "" {
			c.JSON(401, "no") // want "JSON sends the answer"
			return
		}
	}
	c.Next()
}

func first(c *gin.Context, n int) {
	if n > 0 {
		second(c, n)
		second(c, n-1)
	}
}

func second(c *gin.Context, n int) { first(c, n-1); first(c, n-2) }

func BadRecursive(c *gin.Context) {
	if c.GetHeader("Token") == "" {
		c.JSON(401, "no") // want "JSON sends the answer"
		first(c, 9)
		return
	}
	c.Next()
}

func GoodMethodValue(c *gin.Context) {
	abort := c.Abort
	fail := func() { c.Abort() }
	switch c.GetHeader("Token") {
	case "":
		c.JSON(401, "no")
		abort()
		return
	case "a":
		c.JSON(401, "no")
		fail()
		return
	}
	c.Next()
}

func stop(c *gin.Context) {
	c.JSON(401, "no")
	c.Abort()
}

func Good(c *gin.Context) {
	if c.Request.Method == "OPTIONS" {
		c.JSON(200, "ok")
		return
	}
	switch c.GetHeader("Token") {
	case "a":
		c.JSON(401, "no")
		c.Abort()
		return
	case "b":
		c.Abort()
		c.JSON(401, "no")
		return
	case "c":
		stop(c)
		return
	case "d":
		c.JSON(401, "no")
		respond.Fail(c)
		return
	}
	var body struct{}
	if err := c.BindJSON(&body); err != nil {
		c.JSON(400, "no")
		return
	}
	c.Next()
	if c.GetHeader("Error") != "" {
		c.JSON(500, "error")
	}
}

func GoodDefer(c *gin.Context) {
	ok := false
	defer func() {
		if !ok {
			c.Abort()
		}
	}()
	if c.GetHeader("Token") == "" {
		c.JSON(401, "no")
		return
	}
	ok = true
	c.Next()
}

func GoodHandler(c *gin.Context) {
	c.JSON(401, "no")
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleMiddlewareWithoutAbort: true}})
	analyzertest.Run(t, dir, a, "p")
}
