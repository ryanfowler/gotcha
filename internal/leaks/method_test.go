package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestResourceMethods checks the methods of a resource in the package that declares it.
// The body of such a method shows if the method keeps or releases its receiver.
func TestResourceMethods(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/jackc/pgx/v5/pgxpool/pool.go": `package pgxpool

import "sync"

type Pool struct{}

type Conn struct {
	mu   sync.Mutex
	name string
	uses int
	res  *connResource
}

type connResource struct{ rows []poolRows }

type poolRows struct{ c *Conn }

func (r *poolRows) Close() { r.c.Release() }

func (p *Pool) Acquire() (*Conn, error) { return &Conn{}, nil }

func (c *Conn) Release() {}

func (c *Conn) Exec(query string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.uses++
	return nil
}

func (c *Conn) Name() string { return c.name }

func (c *Conn) finish() { c.Release() }

func (c *Conn) finishIf(ok bool) {
	if ok {
		c.Release()
	}
}

func (c *Conn) self() *Conn { return c }

func (c *Conn) wrap() *poolRows { return &poolRows{c: c} }

func (c *Conn) getRows() *poolRows { return c.res.getRows(c) }

func (cr *connResource) getRows(c *Conn) *poolRows {
	r := &cr.rows[len(cr.rows)-1]
	r.c = c
	return r
}

func (c *Conn) SetName(name string) *Conn {
	c.name = name
	return c
}

func (c *Conn) Count() {
	c.mu.Lock()
	defer func() { c.mu.Unlock() }()
	c.uses++
}

var last *Conn

func (c *Conn) keepAtReturn() {
	defer func() { last = c }()
	c.uses++
}

func (c *Conn) finishAtReturn() {
	defer func() { c.Release() }()
	c.uses++
}

func (c *Conn) wrap1() *poolRows { return c.wrap2() }
func (c *Conn) wrap2() *poolRows { return c.wrap3() }
func (c *Conn) wrap3() *poolRows { return c.wrap4() }
func (c *Conn) wrap4() *poolRows { return c.wrap5() }
func (c *Conn) wrap5() *poolRows { return c.wrap() }

func wrapFunc(c *Conn) *poolRows { return c.wrap4() }

func (c *Conn) resource() *connResource { return c.res }
func (c *Conn) size() int               { return len(c.resource().rows) }
func (c *Conn) Empty() bool             { return c.size() == 0 }

func (c *Conn) retry(n int) {
	if n > 0 {
		c.retry(n - 1)
	}
}

func BadIgnoredResult(p *Pool) error {
	c, err := p.Acquire() // want "the pooled database connection from Acquire is not closed"
	if err != nil {
		return err
	}
	c.SetName("x")
	return nil
}

func BadDeferredUnlock(p *Pool) error {
	c, err := p.Acquire() // want "the pooled database connection from Acquire is not closed"
	if err != nil {
		return err
	}
	c.Count()
	return nil
}

func BadNested(p *Pool) (bool, error) {
	c, err := p.Acquire() // want "the pooled database connection from Acquire is not closed"
	if err != nil {
		return false, err
	}
	return c.Empty(), nil
}

func BadRecursive(p *Pool) error {
	c, err := p.Acquire() // want "the pooled database connection from Acquire is not closed"
	if err != nil {
		return err
	}
	c.retry(3)
	return nil
}

func GoodKeptAtReturn(p *Pool) error {
	c, err := p.Acquire()
	if err != nil {
		return err
	}
	c.keepAtReturn()
	return nil
}

func GoodFinishAtReturn(p *Pool) error {
	c, err := p.Acquire()
	if err != nil {
		return err
	}
	c.finishAtReturn()
	return nil
}

func GoodDeferredFinish(p *Pool) error {
	c, err := p.Acquire()
	if err != nil {
		return err
	}
	defer func() { c.finish() }()
	return c.Exec("delete")
}

func GoodDeepWrap(p *Pool) (*poolRows, error) {
	c, err := p.Acquire()
	if err != nil {
		return nil, err
	}
	return c.wrap3(), nil
}

// The analysis does not follow all these calls.
func GoodDeeperWrap(p *Pool) (*poolRows, error) {
	c, err := p.Acquire()
	if err != nil {
		return nil, err
	}
	return c.wrap1(), nil
}

func GoodFuncWrap(p *Pool) (*poolRows, error) {
	c, err := p.Acquire()
	if err != nil {
		return nil, err
	}
	return wrapFunc(c), nil
}

func BadExec(p *Pool) error {
	c, err := p.Acquire() // want "the pooled database connection from Acquire is not closed"
	if err != nil {
		return err
	}
	return c.Exec("delete")
}

func BadName(p *Pool) (string, error) {
	c, err := p.Acquire() // want "the pooled database connection from Acquire is not closed"
	if err != nil {
		return "", err
	}
	return c.Name(), nil
}

func BadBeforeWrap(p *Pool) (*poolRows, error) {
	c, err := p.Acquire() // want "the pooled database connection from Acquire is not closed"
	if err != nil {
		return nil, err
	}
	if err := c.Exec("select"); err != nil {
		return nil, err
	}
	return c.getRows(), nil
}

func GoodRows(p *Pool) (*poolRows, error) {
	c, err := p.Acquire()
	if err != nil {
		return nil, err
	}
	if err := c.Exec("select"); err != nil {
		c.Release()
		return nil, err
	}
	return c.getRows(), nil
}

func GoodWrap(p *Pool) (*poolRows, error) {
	c, err := p.Acquire()
	if err != nil {
		return nil, err
	}
	return c.wrap(), nil
}

func GoodSelf(p *Pool) (*Conn, error) {
	c, err := p.Acquire()
	if err != nil {
		return nil, err
	}
	return c.self(), nil
}

func GoodFinish(p *Pool) error {
	c, err := p.Acquire()
	if err != nil {
		return err
	}
	err = c.Exec("delete")
	c.finish()
	return err
}

func GoodFinishIf(p *Pool) error {
	c, err := p.Acquire()
	if err != nil {
		return err
	}
	c.finishIf(true)
	return nil
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleResourceLeak: true}}), "github.com/jackc/pgx/v5/pgxpool")
}
