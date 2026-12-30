package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestDeferredError(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleDeferredError, `package p

import (
	"embed"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"syscall"
)

func work() error { return nil }

func BadRecover() error {
	var err error
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r) // want "this deferred function assigns err after a panic, and the function then returns a nil error; err is not a named result"
		}
	}()
	err = work()
	return err
}

func BadClose(name string) (*os.File, error) {
	f, err := os.Create(name)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr // want "assigns err after the function has set its results"
		}
	}()
	_, err = f.WriteString("a")
	return f, err
}

func BadJoin(name string) error {
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, f.Close()) // want "assigns err after"
	}()
	return work()
}

// BadShadow assigns an inner variable, not the result.
func BadShadow() (err error) {
	if f, err := os.Create("a"); err == nil {
		defer func() {
			if cerr := f.Close(); cerr != nil {
				err = cerr // want "this err is an inner variable that hides the result with the same name"
			}
		}()
	}
	return nil
}

// The functions already have the data when Close fails.
func GoodReads(name string, resp *http.Response, files embed.FS) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			err = fmt.Errorf("cannot close %s: %w", name, cerr)
		}
	}()
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			err = cerr
		}
	}()
	g, err := files.Open(name)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := g.Close(); cerr != nil {
			err = cerr
		}
	}()
	return work()
}

func BadErrno(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			err = errors.Join(syscall.EIO, cerr) // want "assigns err after"
		}
	}()
	return work()
}

func BadCopy(name string, from io.ReadCloser) error {
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := errors.Join(from.Close(), f.Close()); cerr != nil {
			err = cerr // want "assigns err after"
		}
	}()
	_, err = io.Copy(f, from)
	return err
}

func BadRemove(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := errors.Join(f.Close(), os.Remove(name)); cerr != nil {
			err = cerr // want "assigns err after"
		}
	}()
	return work()
}

func GoodNamed() (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return work()
}

func GoodLogged(name string) error {
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	defer func() {
		if err = f.Close(); err != nil {
			log.Println(err)
		}
	}()
	return work()
}

// GoodIgnored has no use for the error of Close.
func GoodIgnored(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer func() { err = f.Close() }()
	return work()
}

func GoodOtherDefer() error {
	var err error
	defer func() {
		if err != nil {
			log.Println(err)
		}
	}()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	err = work()
	return err
}

// GoodNoError has no result for the error.
func GoodNoError() {
	var err error
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	err = work()
	_ = err
}

// GoodOuter assigns the result of the outer function.
func GoodOuter() (err error) {
	run := func() error {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("panic: %v", r)
			}
		}()
		return work()
	}
	if e := run(); e != nil {
		return e
	}
	return err
}

// GoodLoop reads the error of the deferred call that ran before.
func GoodLoop(files []*os.File) error {
	var err error
	for _, f := range files {
		defer func() {
			if err != nil {
				log.Println(err)
			}
			if cerr := f.Close(); cerr != nil {
				err = cerr
			}
		}()
	}
	return nil
}

func BadAfterRecover(f *os.File) error {
	var err error
	defer func() {
		if r := recover(); r != nil {
			log.Println(r)
		}
		if cerr := f.Close(); cerr != nil {
			err = cerr // want "assigns err after the function has set its results"
		}
	}()
	err = work()
	return err
}

func GoodPointer() error {
	var err error
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	keep(&err)
	return err
}

func keep(*error) {}
`)
}

// TestDeferredMultiError checks an error to which the deferred function adds an error.
func TestDeferredMultiError(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleDeferredError, map[string]string{
		"github.com/hashicorp/go-multierror/append.go": `package multierror

type Error struct{ Errors []error }

func (e *Error) Error() string { return "" }

func Append(err error, errs ...error) *Error { return nil }
`,
		"p/p.go": `package p

import (
	"os"

	"github.com/hashicorp/go-multierror"
)

func Good(f *os.File) error {
	var errs error
	defer func() {
		if err := f.Close(); err != nil {
			errs = multierror.Append(errs, err)
		}
	}()
	if _, err := f.WriteString("a"); err != nil {
		errs = multierror.Append(errs, err)
		return errs
	}
	return nil
}

func Bad(f *os.File) error {
	var errs error
	defer func() {
		if err := f.Close(); err != nil {
			errs = multierror.Append(errs, err) // want "the caller does not get this error"
		}
	}()
	return nil
}
`,
	}, "p")
}
