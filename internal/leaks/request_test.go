package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRequestUse(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestUse, `package p

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

type server struct {
	mu sync.Mutex
	db *sql.DB
}

func (s *server) BadContext(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	go func() {
		s.db.ExecContext(ctx, "insert") // want "uses the context of the request, but the handler can return first"
	}()
	w.WriteHeader(http.StatusCreated)
}

func (s *server) BadChild(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	go func() {
		defer cancel()
		s.save(ctx)
	}()
}

func (s *server) save(ctx context.Context) {
	s.db.ExecContext(ctx, "insert") // want "the context of the request"
}

// goodAlive gives the handler a function that waits for the goroutine.
func goodAlive(w http.ResponseWriter, r *http.Request) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-time.After(time.Second):
			w.Write([]byte(" "))
		case <-stop:
		}
	}()
	return func() {
		close(stop)
		<-done
	}
}

// badCallback returns a function that does not wait for the goroutine.
func badCallback(w http.ResponseWriter, r *http.Request, done func()) func() {
	go func() {
		w.Write([]byte("late")) // want "uses the response"
	}()
	return func() { done() }
}

func (s *server) BadBody(w http.ResponseWriter, r *http.Request) {
	go func() {
		io.ReadAll(r.Body) // want "uses the body of the request"
	}()
}

func (s *server) BadResponse(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	go fmt.Println("start")
	go func() {
		time.Sleep(time.Second)
		fmt.Fprintln(w, "done") // want "uses the response"
	}()
}

func (s *server) BadDirect(w http.ResponseWriter, r *http.Request) {
	go s.db.PingContext(r.Context()) // want "the context of the request"
}

func (s *server) GoodDetached(w http.ResponseWriter, r *http.Request) {
	ctx := context.WithoutCancel(r.Context())
	go s.save2(ctx)
}

func (s *server) save2(ctx context.Context) { s.db.ExecContext(ctx, "insert") }

func (s *server) GoodWait(w http.ResponseWriter, r *http.Request) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.db.ExecContext(r.Context(), "insert")
	}()
	wg.Wait()
}

func (s *server) GoodResults(w http.ResponseWriter, r *http.Request) {
	names := r.URL.Query()["name"]
	results := make(chan error, len(names))
	for range names {
		go func() {
			_, err := s.db.ExecContext(r.Context(), "insert")
			results <- err
		}()
	}
	for range names {
		fmt.Fprintln(w, <-results)
	}
}

func (s *server) GoodStream(w http.ResponseWriter, r *http.Request) {
	go s.save2(r.Context())
	io.Copy(w, r.Body)
}

func (s *server) GoodWatch(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
				s.db.PingContext(ctx)
			}
		}
	}()
}

func (s *server) BadBodyWithCheck(w http.ResponseWriter, r *http.Request) {
	go func() {
		s.db.PingContext(r.Context())
		if r.Context().Err() == nil {
			io.ReadAll(r.Body) // want "uses the body of the request"
		}
	}()
}

func (s *server) GoodSelfReference(w http.ResponseWriter, r *http.Request) {
	var ctx context.Context
	set := func() { ctx = context.WithValue(ctx, "key", "value") }
	set()
	go s.db.PingContext(ctx)
}

func (s *server) GoodLog(w http.ResponseWriter, r *http.Request) {
	go func() { slog.InfoContext(r.Context(), "created", "path", r.URL.Path) }()
}

// GoodClient is not a handler.
func (s *server) GoodClient(r *http.Request) {
	go s.save2(r.Context())
}

type message struct{}

func (*message) ProtoMessage() {}

type UnimplementedStoreServer struct{}

type storeServer struct {
	UnimplementedStoreServer
	*server
}

func (s *storeServer) BadRPC(ctx context.Context, in *message) (*message, error) {
	go s.save3(ctx)
	return &message{}, nil
}

// GoodClientRPC does not end a request.
func (s *server) GoodClientRPC(ctx context.Context, in *message) (*message, error) {
	go s.save2(ctx)
	return &message{}, nil
}

func (s *server) save3(ctx context.Context) {
	s.db.ExecContext(ctx, "insert") // want "the context of the request"
}

// GoodCall is not known to end a request.
func (s *server) GoodCall(ctx context.Context, name string) (*message, error) {
	go s.save2(ctx)
	return &message{}, nil
}
`)
}

func TestPooledContext(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

import "net/http"

type Context struct {
	Request *http.Request
	Writer  http.ResponseWriter
}

func (c *Context) Copy() *Context                { return &Context{Request: c.Request} }
func (c *Context) JSON(code int, body any)       {}
func (c *Context) Query(key string) string       { return "" }
`,
		"github.com/labstack/echo/v5/echo.go": `package echo

type Context struct{}

func (c *Context) JSON(code int, body any) error { return nil }
func (c *Context) QueryParam(name string) string { return "" }
`,
		"github.com/gofiber/fiber/fiber.go": `package fiber

type Ctx struct{}

func (c *Ctx) JSON(data any) error       { return nil }
func (c *Ctx) Query(key string) string   { return "" }
`,
		"github.com/gofiber/fiber/v3/fiber.go": `package fiber

type Ctx interface {
	JSON(data any) error
	Query(key string) string
}
`,
		"p/p.go": `package p

import (
	"database/sql"

	"github.com/gin-gonic/gin"
	fiber1 "github.com/gofiber/fiber"
	fiber3 "github.com/gofiber/fiber/v3"
	echo5 "github.com/labstack/echo/v5"
)

func BadQuery(c *gin.Context) {
	go func() {
		println(c.Query("name")) // want "uses the context of the web framework"
	}()
	c.JSON(200, nil)
}

func BadContext(db *sql.DB) func(c *gin.Context) {
	return func(c *gin.Context) {
		ctx := c.Request.Context()
		go db.PingContext(ctx) // want "uses the context of the request"
		c.JSON(200, nil)
	}
}

func GoodCopy(c *gin.Context) {
	cc := c.Copy()
	go func() { println(cc.Query("name")) }()
	c.JSON(200, nil)
}

func GoodValue(c *gin.Context) {
	name := c.Query("name")
	go func() { println(name) }()
}

func BadNestedDefer(db *sql.DB) func(c *gin.Context) {
	return func(c *gin.Context) {
		ctx := c.Request.Context()
		go func() {
			defer func() {
				db.PingContext(ctx) // want "uses the context of the request"
			}()
		}()
		c.JSON(200, nil)
	}
}

func BadNestedClosure(c *gin.Context) {
	go func() {
		run := func() {
			println(c.Query("name")) // want "uses the context of the web framework"
		}
		run()
	}()
	c.JSON(200, nil)
}

func GoodNestedDeferDone(db *sql.DB) func(c *gin.Context) {
	return func(c *gin.Context) {
		ctx := c.Request.Context()
		go func() {
			defer func() {
				if ctx.Err() == nil {
					db.PingContext(ctx)
				}
			}()
		}()
		c.JSON(200, nil)
	}
}

func BadNestedGo(db *sql.DB) func(c *gin.Context) {
	return func(c *gin.Context) {
		ctx := c.Request.Context()
		go func() {
			go func() {
				db.PingContext(ctx) // want "uses the context of the request"
			}()
		}()
		c.JSON(200, nil)
	}
}

func GoodNestedDeferCopy(c *gin.Context) {
	cc := c.Copy()
	go func() {
		defer func() {
			println(cc.Query("name"))
		}()
	}()
	c.JSON(200, nil)
}

func BadEcho5(c *echo5.Context) error {
	go func() {
		println(c.QueryParam("name")) // want "uses the context of the web framework"
	}()
	return c.JSON(200, nil)
}

func BadFiber1(c *fiber1.Ctx) error {
	go func() {
		println(c.Query("name")) // want "uses the context of the web framework"
	}()
	return c.JSON(nil)
}

func BadFiber3(c fiber3.Ctx) error {
	go func() {
		println(c.Query("name")) // want "uses the context of the web framework"
	}()
	return c.JSON(nil)
}

func GoodFiber3Value(c fiber3.Ctx) error {
	name := c.Query("name")
	go func() { println(name) }()
	return c.JSON(nil)
}
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleRequestUse: true}})
	analyzertest.Run(t, dir, a, "p")
}
