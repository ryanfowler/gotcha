package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestRequiresError tests an assertion of package testify that stops the test if a call
// gave no error.
func TestRequiresError(t *testing.T) {
	t.Parallel()
	dir := analyzertest.WriteFiles(t, map[string]string{
		"github.com/stretchr/testify/require/require.go": `package require

type TestingT interface{ FailNow() }

type Assertions struct{ t TestingT }

func New(t TestingT) *Assertions { return &Assertions{t} }

func Error(t TestingT, err error, msg ...any)                       {}
func NoError(t TestingT, err error, msg ...any)                     {}
func ErrorContainsf(t TestingT, err error, s, msg string, args ...any) {}
func (a *Assertions) ErrorIs(err, target error, msg ...any)         {}
`,
		"github.com/stretchr/testify/assert/assert.go": `package assert

func ErrorContains(t any, err error, s string, msg ...any) bool { return err != nil }
`,
		"p/p.go": `package p

import (
	"io/fs"
	"net/http"
	"os"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Refused(t require.TestingT, url string) {
	resp, err := http.Get(url)
	require.Error(t, err)
	println(resp)
}

func RefusedLater(t require.TestingT, url string) {
	_, err := http.Get(url)
	assert.ErrorContains(t, err, "refused")
}

func Missing(t require.TestingT, name string) {
	_, err := os.Open(name)
	require.New(t).ErrorIs(err, fs.ErrNotExist)
}

func Denied(t require.TestingT, name string) {
	_, err := os.Open(name)
	require.ErrorContainsf(t, err, "denied", "name %s", name)
}

func Found(t require.TestingT, url string) {
	resp, err := http.Get(url) // want "is not closed"
	if err != nil {
		return
	}
	require.NoError(t, err)
	println(resp.StatusCode)
}

// If the two errors are nil, the assertion does not stop the test.
func Target(t require.TestingT, name string, other error) {
	f, err := os.Open(name) // want "is not closed"
	if err != nil {
		return
	}
	require.New(t).ErrorIs(other, err)
	println(f.Name())
}

// The assertion is about another error.
func Other(t require.TestingT, name string, other error) {
	f, err := os.Open(name) // want "is not closed"
	if err != nil {
		return
	}
	require.Error(t, other)
	println(f.Name())
}
`,
	})
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{
		report.RuleResourceLeak: true,
		report.RuleHTTPBodyLeak: true,
	}}), "p")
}

// TestChecksError is TestRequiresError for the package check.
func TestChecksError(t *testing.T) {
	t.Parallel()
	dir := analyzertest.WriteFiles(t, map[string]string{
		"gopkg.in/check.v1/check.go": `package check

type C struct{}

type Checker interface{ Check() bool }

var Equals, IsNil, NotNil, ErrorMatches Checker

func (c *C) Assert(obtained any, checker Checker, args ...any)     {}
func (c *C) Check(obtained any, checker Checker, args ...any) bool { return true }
`,
		"p/p.go": `package p

import (
	"os"

	. "gopkg.in/check.v1"
)

func Missing(c *C, name string) {
	_, err := os.Open(name)
	c.Assert(err, Equals, os.ErrNotExist)
	_, err = os.Open(name + "2")
	c.Check(err, NotNil)
	_, err = os.Open(name + "3")
	c.Assert(err, ErrorMatches, ".*missing")
}

func Found(c *C, name string) {
	_, err := os.Open(name) // want "is not closed"
	c.Assert(err, IsNil)
}

func FoundEqual(c *C, name string) {
	_, err := os.Open(name) // want "is not closed"
	c.Assert(err, Equals, nil)
}

// The assertion is about another error.
func Other(c *C, name string, other error) {
	_, err := os.Open(name) // want "is not closed"
	c.Assert(err, IsNil)
	c.Assert(other, NotNil)
}
`,
	})
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleResourceLeak: true}}), "p")
}
