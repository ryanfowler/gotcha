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
