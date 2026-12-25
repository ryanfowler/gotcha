package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestFreshErrorCompare checks the comparisons with a new error.
func TestFreshErrorCompare(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleFreshErrorCompare, `package p

import (
	"errors"
	"fmt"
)

var errGone = errors.New("gone")

func load(err error) error { return err }

func Bad(err error) bool {
	return err == errors.New("not found") // want "New makes a new error"
}

func BadIs(err error, name string) bool {
	return errors.Is(err, fmt.Errorf("no file %s", name)) // want "Errorf makes a new error"
}

func Good(err error) bool { return err == errGone || errors.Is(err, errGone) }

type textError string

func (e textError) Error() string        { return string(e) }
func (e textError) Is(target error) bool { return e.Error() == target.Error() }

func GoodIsMethod(err textError) bool { return errors.Is(err, errors.New("a")) }

func GoodSame() bool {
	want := errors.New("a")
	return load(want) == want
}

func BadValue(err error) map[string]any {
	return map[string]any{"gone": err == errors.New("not found")} // want "New makes a new error"
}

func GoodPrint(err error) { fmt.Println(err == errors.New("a")) }

func GoodText(err error) bool { return err.Error() == errors.New("a").Error() }
`)
}

// TestRangeVariableChange checks the changes of a range variable that no code reads.
func TestRangeVariableChange(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRangeVariableChange, `package p

import "strings"

func BadSkip(args []string) (output string) {
	for i := range args {
		if args[i] == "-o" {
			output = args[i+1]
			i++ // want "no code reads this new value of i"
		}
	}
	return output
}

func BadContinue(args []string) (output string, files []string) {
	for i, arg := range args {
		if arg == "-o" {
			output = args[i+1]
			i++ // want "no code reads this new value of i"
			continue
		}
		files = append(files, args[i])
	}
	return output, files
}

func GoodLater(args []string) (files []string) {
	for i, arg := range args {
		if arg == "-" {
			i++
		}
		files = append(files, args[i])
	}
	return files
}

func GoodInnerContinue(args []string) (n int) {
	for i := range args {
		for i < len(args) {
			if args[i] == "" {
				i++
				continue
			}
			n++
			break
		}
	}
	return n
}

func BadElement(names []string) {
	for _, name := range names {
		name = strings.TrimSpace(name) // want "no code reads this new value of name"
	}
}

type cert struct{ secret string }

func mask(c *cert) *cert {
	c.secret = "***"
	return c
}

func GoodPointer(certs []*cert) {
	for _, c := range certs {
		c = mask(c)
	}
}

type row struct{ tags []string }

func reset(r row) row {
	clear(r.tags)
	return r
}

func GoodStruct(rows []row) {
	for _, r := range rows {
		r = reset(r)
	}
}

func GoodNil(certs []*cert) {
	for _, c := range certs {
		mask(c)
		c = nil
	}
}

func BadCase(args []string) (n int) {
	for i, arg := range args {
		switch arg {
		case "-a":
			n++
			i += 2 // want "no code reads this new value of i"
		}
	}
	return n
}

func GoodRead(names []string) (out []string) {
	for i, name := range names {
		name = strings.TrimSpace(name)
		i++
		out = append(out, name[i:])
	}
	return out
}

func GoodInner(names []string) (n int) {
	for i := range names {
		for i < 10 {
			n++
			i++
		}
	}
	return n
}

func GoodCount(names []string) (out string) {
	for i, name := range names {
		if i > 0 {
			out += ","
		}
		out += name
		i++
	}
	return out
}

func GoodBreak(names []string) {
	for i := range names {
		if names[i] == "" {
			i++
			break
		}
	}
}

func GoodCounter(args []string) (n int) {
	for i := 0; i < len(args); i++ {
		if args[i] == "-o" {
			i++
		}
	}
	return n
}

func GoodOuter(args []string) int {
	var i int
	for i = range args {
		if args[i] == "" {
			i++
			break
		}
	}
	return i
}

func GoodClosure(args []string) (fs []func() int) {
	for i := range args {
		fs = append(fs, func() int { return i })
		i++
	}
	return fs
}
`)
}
