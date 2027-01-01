package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestHelperExaminesNil has helper functions whose result tells if an argument is nil. A return that only a nil file can reach is no leak.
func TestHelperExaminesNil(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"errors"
	"os"
)

func missing(f *os.File) bool { return f == nil }

func present(f *os.File) bool { return f != nil }

func presentIf(f *os.File, needed bool) bool { return !needed || f != nil }

func presentAndNamed(f *os.File) bool { return f != nil && f.Name() != "" }

func require(f *os.File) error {
	if f == nil {
		return errors.New("no file")
	}
	return nil
}

func requireNamed(f *os.File) error {
	if f == nil {
		return errors.New("no file")
	}
	if f.Name() == "" {
		return errors.New("no name")
	}
	return nil
}

// The deferred function can change the result.
func presentOrLater(f *os.File, later func() bool) (ok bool) {
	defer func() { ok = later() }()
	return f != nil
}

// --- A bool ---

func GoodMissing(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if missing(f) {
		return nil
	}
	return f.Close()
}

func BadNotMissing(name string) error {
	f, err := os.Open(name) // want "is not closed if the function returns"
	if err != nil {
		return err
	}
	if !missing(f) {
		return nil
	}
	return f.Close()
}

func GoodPresent(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if !present(f) {
		return nil
	}
	return f.Close()
}

// The result false has a different reason.
func BadNamed(name string) error {
	f, err := os.Open(name) // want "is not closed if the function returns"
	if err != nil {
		return err
	}
	if !presentAndNamed(f) {
		return nil
	}
	return f.Close()
}

func BadLater(name string, later func() bool) error {
	f, err := os.Open(name) // want "is not closed if the function returns"
	if err != nil {
		return err
	}
	if !presentOrLater(f, later) {
		return nil
	}
	return f.Close()
}

// --- A different argument ---

func GoodNeeded(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if !presentIf(f, true) {
		return nil
	}
	return f.Close()
}

func BadOtherFile(name string, other *os.File) error {
	f, err := os.Open(name) // want "is not closed if the function returns"
	if err != nil {
		return err
	}
	if !present(other) {
		return nil
	}
	return f.Close()
}

// The helper examines the file of the previous iteration.
func BadPrevious(names []string) error {
	var last *os.File
	for _, name := range names {
		ok := present(last)
		f, err := os.Open(name) // want "is not closed if the function returns"
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		f.Close()
		last = f
	}
	return nil
}

// --- An error ---

func GoodRequire(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if err := require(f); err != nil {
		return err
	}
	return f.Close()
}

func BadRequire(name string) error {
	f, err := os.Open(name) // want "is not closed if the function returns"
	if err != nil {
		return err
	}
	if err := require(f); err == nil {
		return nil
	}
	return f.Close()
}

func BadRequireNamed(name string) error {
	f, err := os.Open(name) // want "is not closed if the function returns"
	if err != nil {
		return err
	}
	if err := requireNamed(f); err != nil {
		return err
	}
	return f.Close()
}

// --- A later condition ---

// The result of the helper tells that other is not nil, so no run gets to the second return.
func GoodLaterCheck(name string, other *os.File) error {
	if !present(other) {
		return nil
	}
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if other == nil {
		return nil
	}
	return f.Close()
}

func BadLaterCheck(name string, other *os.File) error {
	if presentAndNamed(other) {
		return nil
	}
	f, err := os.Open(name) // want "is not closed if the function returns"
	if err != nil {
		return err
	}
	if other == nil {
		return nil
	}
	return f.Close()
}
`)
}
