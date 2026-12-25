package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestMethodValues runs all rules on calls of method values. Such a call has no argument for the receiver, so a rule that
// expects one stops with a panic.
func TestMethodValues(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gin-gonic/gin/gin.go": `package gin

type Context struct{}

func (c *Context) JSON(code int, obj any)                {}
func (c *Context) AbortWithStatusJSON(code int, obj any) {}
func (c *Context) BindJSON(obj any) error                { return nil }
func (c *Context) Next()                                 {}
`,
		"p/p.go": `package p

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

func A(w http.ResponseWriter, r *http.Request, db *sql.DB, mu *sync.RWMutex, wg *sync.WaitGroup, once *sync.Once, pool *sync.Pool, t *template.Template) {
	a := w.Write
	a(nil)
	b := w.WriteHeader
	b(400)
	c := w.Header().Set
	c("Content-Type", "x")
	d := json.NewEncoder(w).Encode
	d(1)
	e := json.NewDecoder(r.Body).Decode
	e(nil)
	f := db.QueryContext
	f(r.Context(), "select 1")
	g := db.BeginTx
	tx, _ := g(r.Context(), nil)
	h := tx.Commit
	h()
	i := tx.Rollback
	defer i()
	j := mu.Lock
	j()
	k := mu.Unlock
	k()
	l := wg.Add
	l(1)
	m := wg.Done
	m()
	n := wg.Wait
	n()
	o := once.Do
	o(func() {})
	p := pool.Put
	p(nil)
	q := pool.Get
	q()
	s := t.Execute
	s(w, nil)
	u := r.URL.Query().Set
	u("a", "b")
	v := r.Header.Get
	v("a")
	x := r.Body.Close
	defer x()
	y := http.DefaultClient.Do
	y(r)
	z := http.DefaultClient.Get
	z("x")
}

func B(ctx context.Context, f *os.File, rows *sql.Rows, u *url.URL, srv *http.Server) {
	a := f.Close
	a()
	b := f.Read
	b(nil)
	c := f.Write
	c(nil)
	d := f.Seek
	d(0, 0)
	e := f.Truncate
	e(0)
	g := rows.Next
	for g() {
		h := rows.Scan
		h(1)
	}
	i := rows.Close
	i()
	j := srv.Shutdown
	j(ctx)
	k := srv.ListenAndServe
	go k()
	cmd := exec.Command("ls", "-a")
	l := cmd.Start
	l()
	m := cmd.Wait
	m()
	n := cmd.Output
	n()
	o := cmd.Run
	o()
	var bb bytes.Buffer
	p := bb.WriteString
	p("a")
	q := bb.ReadFrom
	q(f)
	bw := bufio.NewWriter(f)
	r := bw.Flush
	r()
	s := bw.WriteString
	s("x")
	br := bufio.NewReader(f)
	t := br.ReadString
	t('\n')
	sc := bufio.NewScanner(f)
	v := sc.Scan
	for v() {
		w := sc.Text
		w()
	}
	x := time.NewTimer(1).Stop
	x()
	y := time.NewTicker(1).Stop
	defer y()
	z := u.Query
	z()
	lg := log.Default()
	aa := lg.Fatal
	aa("x")
	ab := flag.NewFlagSet("a", 0).String
	ab("a", "b", "c")
	ac := ctx.Done
	<-ac()
	ad := ctx.Err
	ad()
	ae := (io.Reader)(f).Read
	ae(nil)
	af := strings.NewReader("a").Read
	af(nil)
	ag := (*os.File).Close
	ag(f)
	ah := errors.New("a").Error
	ah()
	ai := http.HandlerFunc(nil).ServeHTTP
	ai(nil, nil)
}

func C(c *gin.Context) {
	a := c.JSON
	a(400, "no")
	b := c.Next
	b()
	d := c.BindJSON
	if err := d(nil); err != nil {
		e := c.AbortWithStatusJSON
		e(422, "no")
	}
}

type config struct{ dir string }

func (c *config) open() (*os.File, error)     { return os.Open(c.dir) }
func (c *config) get() (*http.Response, error) { return http.Get(c.dir) }

func (c *config) find(name string) (*config, error) {
	if len(c.dir) == 0 {
		return nil, nil
	}
	if _, err := os.Stat(name); err != nil {
		return nil, err
	}
	return &config{name}, nil
}

// D uses a result after an error, and does not release the resources.
func D(c *config) (string, error) {
	open, get, find := c.open, c.get, c.find
	f, err := open()
	if err != nil {
		log.Print(f.Name())
	}
	resp, err := get() // want "is not closed"
	if err != nil {
		log.Print(resp.Status)
	}
	next, err := find("a")
	if err != nil {
		log.Print(next.dir)
	}
	other, err := find("b")
	if err != nil {
		return "", err
	}
	last, _ := find("c")
	return other.dir + last.dir, nil
}

// E calls function literals, which also have no name.
func E() (string, error) {
	open := func() (*os.File, error) { return os.Open("a") }
	find := func(name string) (*config, error) {
		if _, err := os.Stat(name); err != nil {
			return nil, err
		}
		return &config{name}, nil
	}
	f, err := open()
	if err != nil {
		log.Print(f.Name())
	}
	c, err := find("b")
	if err != nil {
		log.Print(c.dir)
	}
	return c.dir, nil
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	rules := map[string]bool{}
	for _, rule := range report.Rules {
		if rule.Module == report.ModuleLeaks {
			rules[rule.ID] = true
		}
	}
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: rules}), "p")
}
