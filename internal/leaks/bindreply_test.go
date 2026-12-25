package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestReplyAfterBind checks the replies after a Bind method of gin failed and sent the status 400.
func TestReplyAfterBind(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) JSON(code int, obj any)                  {}
func (c *Context) AbortWithStatusJSON(code int, obj any)   {}
func (c *Context) BindJSON(obj any) error                  { return nil }
func (c *Context) MustBindWith(obj any, binding any) error { return nil }
func (c *Context) ShouldBindJSON(obj any) error            { return nil }
`,
		"p/p.go": `package p

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

type user struct{ Name string }

func Bad(c *gin.Context) {
	var u user
	if err := c.BindJSON(&u); err != nil {
		c.JSON(http.StatusUnprocessableEntity, err.Error()) // want "BindJSON already sent the status 400 when it failed, so the client does not get the status 422; use ShouldBindJSON, which sends nothing"
		return
	}
	c.JSON(200, u)
}

func fail(c *gin.Context, code int, err error) { c.AbortWithStatusJSON(code, err.Error()) }

func success(c *gin.Context, data any) { c.JSON(200, data) }

func BadHelper(c *gin.Context) {
	var u user
	err := c.MustBindWith(&u, nil)
	if err != nil {
		fail(c, 500, err) // want "MustBindWith already sent the status 400 when it failed, so the client does not get the status 500; use ShouldBindWith"
		return
	}
	success(c, u)
}

func BadNilFirst(c *gin.Context) {
	var u user
	if nil != c.BindJSON(&u) {
		c.JSON(422, "no") // want "does not get the status 422"
	}
}

func BadElse(c *gin.Context) {
	var u user
	if c.BindJSON(&u) == nil {
		c.JSON(200, u)
	} else {
		success(c, "no") // want "does not get the status 200"
	}
}

func Good(c *gin.Context, other *gin.Context) {
	var u user
	if err := c.BindJSON(&u); err != nil {
		c.JSON(http.StatusBadRequest, err.Error())
		return
	}
	if err := c.BindJSON(&u); err != nil {
		fail(c, 400, err)
		return
	}
	if err := c.BindJSON(&u); err != nil {
		other.JSON(500, err.Error())
		return
	}
	if err := c.ShouldBindJSON(&u); err != nil {
		c.JSON(422, err.Error())
		return
	}
	c.JSON(200, u)
}

func GoodUnknown(c *gin.Context, code int) {
	var u user
	if err := c.BindJSON(&u); err != nil {
		c.JSON(code, err.Error())
	}
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleReplyAfterBind: true}})
	analyzertest.Run(t, dir, a, "p")
}
