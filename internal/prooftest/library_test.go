package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// libraryCases close a resource with a call that does not have the name of a release.
var libraryCases = []pathCase{
	{name: "librarysmtp", code: `
func demo() { check("127.0.0.1:1", "a@b") }

func check(addr, from string) error {
	c, err := smtp.Dial(addr)
	if err != nil {
		return err
	}
	defer c.Text.Close()
	return c.Mail(from)
}
`},
	// database/sql closes the connection if the function gives this error.
	{name: "librarybadconn", rule: report.RuleResourceLeak, code: `
func demo() {
	db := sql.OpenDB(connector{})
	defer db.Close()
	if discard(context.Background(), db) != nil || db.Stats().OpenConnections != 0 {
		panic("a connection stays open")
	}
}

type connector struct{}

func (connector) Connect(context.Context) (driver.Conn, error) { return conn{}, nil }
func (connector) Driver() driver.Driver                        { return nil }

type conn struct{}

func (conn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("no statement") }
func (conn) Close() error                        { return nil }
func (conn) Begin() (driver.Tx, error)           { return nil, errors.New("no transaction") }

func discard(ctx context.Context, db *sql.DB) error {
	c, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	if err := raw(c); !errors.Is(err, driver.ErrBadConn) {
		return err
	}
	return nil
}

func raw(c *sql.Conn) error { return c.Raw(func(any) error { return driver.ErrBadConn }) }
`},
}

func TestLibraryPaths(t *testing.T) {
	t.Parallel()
	checkPaths(t, libraryCases)
}
