package leaks_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestDoubledValues has functions that use each value two times for the next one. Each test is for one search of package outcome or engine.
func TestDoubledValues(t *testing.T) {
	t.Parallel()
	for name, code := range map[string]string{
		"terms of numbers": `
import "os"

func Close(name string, n int) error {
	f, err := os.Open(name) // want "is not closed"
	if err != nil {
		return err
	}
	n += n // 30 times
	if n == 5 {
		return nil
	}
	return f.Close()
}`,
		"call that can succeed": `
import (
	"errors"
	"os"
)

func Close(name string) error {
	f, err := os.Open(name) // want "is not closed"
	if err != nil {
		return err
	}
	err = os.Remove(name)
	err = errors.Join(err, err) // 30 times
	if err != nil {
		return err
	}
	return f.Close()
}`,
		"call of a function that can succeed": `
import "os"

func first(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

func Close(name string) error {
	f, err := os.Open(name) // want "is not closed"
	if err != nil {
		return err
	}
	err = os.Remove(name)
	err = first(err, err) // 30 times
	if err != nil {
		return err
	}
	return f.Close()
}`,
		"text with a constant part": `
import (
	"os"
	"strconv"
)

func Close(name, text string) error {
	text = "x" + text
	text += text // 30 times
	f, err := os.Open(name) // want "is not closed"
	if err != nil {
		return err
	}
	if n, err := strconv.Atoi(text); err == nil {
		println(n)
		return nil
	}
	return f.Close()
}`,
		"condition with many parts": `
import "os"

func Close(name string, n int) error {
	f, err := os.Open(name) // want "is not closed"
	if err != nil {
		return err
	}
	if (n > 1 || name == "a") &&
		(n > 1 || name == "a") && // 40 times
		name != "b" {
		return nil
	}
	return f.Close()
}`,
		"text without a constant part": `
import "os"

func Close(name, text string) error {
	text += text // 30 times
	f, err := os.Open(name) // want "is not closed"
	if err != nil {
		return err
	}
	if text == "a" {
		println(1)
	}
	if text == "" {
		return nil
	}
	return f.Close()
}`,
		"equal expressions": `
import (
	"os"
	"strings"
)

func Close(name, text string) error {
	f, err := os.Open(name) // want "is not closed"
	if err != nil {
		return err
	}
	a, b := text, text
	a = strings.TrimPrefix(a, a) // 30 times
	b = strings.TrimPrefix(b, b) // 30 times
	if a == "" {
		println(1)
	}
	if b == "" {
		return nil
	}
	return f.Close()
}`,
		"condition between two values of a field": `
import (
	"errors"
	"os"
)

type step struct{ run func() error }

func bad() error  { return errors.New("bad") }
func good() error { return os.Chdir("/") }

func Close(name string) error {
	f, err := os.Open(name) // want "is not closed"
	if err != nil {
		return err
	}
	s := &step{}
	s.run = bad
	n := len(name)
	n += n // 30 times
	if n > 5 {
		println(n)
	}
	s.run = good
	if err := s.run(); err != nil {
		return err
	}
	return f.Close()
}`,
		"function of a field in a loop": `
import "os"

type step struct{ run func() error }

func good() error { return nil }

func Close(name string) error {
	f, err := os.Open(name) // want "is not closed"
	if err != nil {
		return err
	}
	for i := range 9 {
		var s step
		if i == 1 {
			s.run = good
		}
		if err := s.run(); err == nil {
			return nil
		}
	}
	return f.Close()
}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runRule(t, report.RuleResourceLeak, analyzertest.RepeatLines("package p\n"+code+"\n"))
		})
	}
}

// TestManyEqualConditions has a function with many conditions that read the same state, and many fields with a function. The search for the
// values of the fields is the subject, and not the result.
func TestManyEqualConditions(t *testing.T) {
	t.Parallel()
	var fields, stores, calls strings.Builder
	for i := range 30 {
		fmt.Fprintf(&fields, "\tf%d func() error\n", i)
		fmt.Fprintf(&stores, "\tif o.on {\n\t\th.f%d = good\n\t}\n", i)
		fmt.Fprintf(&calls, "\tif o.on {\n\t\tif err := h.f%d(); err == nil {\n\t\t\treturn nil\n\t\t}\n\t}\n", i)
	}
	guards := strings.Repeat("\tif !o.on {\n\t\treturn f.Close()\n\t}\n", 150)
	runRule(t, report.RuleResourceLeak, `package p

import "os"

type options struct{ on bool }

type holder struct {
`+fields.String()+`}

func good() error { return nil }

func Close(name string, o *options) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	var h holder
`+guards+stores.String()+calls.String()+`	return f.Close()
}
`)
}

// TestDoubledValuesOfRules is TestDoubledValues for the searches of single rules.
func TestDoubledValuesOfRules(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ rule, code string }{
		"text of a body": {report.RuleDrainedReader, `
import (
	"io"
	"net/http"
)

func Handle(w http.ResponseWriter, r *http.Request) {
	first, _ := io.ReadAll(r.Body)
	println(len(first))
	again, _ := io.ReadAll(r.Body) // want "already read the body"
	s := string(again)
	s += s // 30 times
	if s == "" {
		println(1)
	}
}`},
		"parts of an error": {report.RuleDeferredError, `
import (
	"errors"
	"os"
)

func Save(name string, data []byte) error {
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	defer func() {
		closed := f.Close()
		closed = errors.Join(closed, closed) // 30 times
		if err == nil {
			err = closed // want "assigns err after"
		}
	}()
	_, err = f.Write(data)
	return err
}`},
		"objects of a call": {report.RuleDeferredError, `
import "os"

func either(f, g *os.File) *os.File {
	if f == nil {
		return g
	}
	return f
}

func Save(name string, data []byte) error {
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	f = either(f, f) // 30 times
	out := f
	defer func() {
		if closed := out.Close(); closed != nil && err == nil {
			err = closed // want "assigns err after"
		}
	}()
	_, err = f.Write(data)
	return err
}`},
		"writers of a download": {report.RuleUncheckedDownload, `
import (
	"io"
	"net/http"
	"os"
)

func Save(url, name string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var w io.Writer = os.Stdout
	w = io.MultiWriter(w, w) // 30 times
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(io.MultiWriter(w, f), resp.Body) // want "does not examine its status"
	return err
}`},
		"condition after a step": {report.RuleNilResultUse, `
import (
	"database/sql"
	"errors"
)

type user struct{ name string }

func find(db *sql.DB, id string) (*user, error) {
	var u user
	err := db.QueryRow("select", id).Scan(&u.name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func Name(db *sql.DB, id string, n int) (string, error) {
	u, err := find(db, id)
	if err != nil {
		return "", err
	}
	if n > 3 {
		println(n)
	}
	m := 1
	m += m // 30 times
	if m == 5 {
		return "", nil
	}
	return u.name, nil // want "."
}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runRule(t, tc.rule, analyzertest.RepeatLines("package p\n"+tc.code+"\n"))
		})
	}
}
