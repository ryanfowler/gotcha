package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestNeverFails checks that a path that needs the error of a function that never fails gives no finding.
func TestNeverFails(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleResourceLeak, map[string]string{
		"keys/keys.go": `package keys

import "crypto/rand"

func New() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}
`,
		"p/p.go": `package p

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"os"

	"keys"
)

func use(...any) {}

func GoodRand() (net.Listener, error) {
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		return nil, err
	}
	if _, err := rand.Read(make([]byte, 8)); err != nil {
		return nil, err
	}
	return ln, nil
}

func GoodOtherPackage() (net.Listener, []byte, error) {
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		return nil, nil, err
	}
	key, err := keys.New()
	if err != nil {
		return nil, nil, err
	}
	return ln, key, nil
}

func GoodBuffer(buf *bytes.Buffer) (*os.File, error) {
	f, err := os.Open("name")
	if err != nil {
		return nil, err
	}
	if _, err := buf.WriteString("x"); err != nil {
		return nil, err
	}
	return f, nil
}

const strict = false

func excluded(n int) error {
	if strict {
		return errors.New("strict")
	}
	use(n)
	return nil
}

func GoodExcluded() (*os.File, error) {
	f, err := os.Open("name")
	if err != nil {
		return nil, err
	}
	if err := excluded(1); err != nil {
		return nil, err
	}
	return f, nil
}

// A deferred call reads the result.
func logged(n int) (err error) {
	defer func() { use(err) }()
	use(n)
	return nil
}

// The function gives the error of a recovered panic.
func recovered(f func()) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("panic")
		}
	}()
	f()
	return nil
}

func BadRecovered(f func()) (*os.File, error) {
	file, err := os.Open("name") // want "is not closed"
	if err != nil {
		return nil, err
	}
	if err := recovered(f); err != nil {
		return nil, err
	}
	return file, nil
}

func remove(err *error) { *err = os.Remove("name") }

// The deferred call gets the address of the result.
func deferred(n int) (err error) {
	defer remove(&err)
	use(n)
	return nil
}

func BadDeferred() (*os.File, error) {
	file, err := os.Open("name") // want "is not closed"
	if err != nil {
		return nil, err
	}
	if err := deferred(1); err != nil {
		return nil, err
	}
	return file, nil
}

func GoodLogged() (*os.File, error) {
	file, err := os.Open("name")
	if err != nil {
		return nil, err
	}
	if err := logged(1); err != nil {
		return nil, err
	}
	return file, nil
}

// A panic of f skips the last store.
func partial(f func()) (err error) {
	defer func() { recover() }()
	err = errors.New("not complete")
	f()
	err = nil
	return err
}

func BadPartial(f func()) (*os.File, error) {
	file, err := os.Open("name") // want "is not closed"
	if err != nil {
		return nil, err
	}
	if err := partial(f); err != nil {
		return nil, err
	}
	return file, nil
}

type typedError struct{}

func (*typedError) Error() string { return "" }

// The error is not nil: it holds a nil pointer.
func typed() error {
	var err *typedError
	return err
}

func BadTyped() (*os.File, error) {
	f, err := os.Open("name") // want "is not closed"
	if err != nil {
		return nil, err
	}
	if err := typed(); err != nil {
		return nil, err
	}
	return f, nil
}

type writer interface{ Write([]byte) (int, error) }

// The dynamic type of w can fail.
func BadInterface(w writer) (*os.File, error) {
	f, err := os.Open("name") // want "is not closed"
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(nil); err != nil {
		return nil, err
	}
	return f, nil
}

func first(n int) error { return second(n - 1) }

func second(n int) error {
	if n < 0 {
		return errors.New("negative")
	}
	return first(n)
}

func BadRecursive() (*os.File, error) {
	f, err := os.Open("name") // want "is not closed"
	if err != nil {
		return nil, err
	}
	if err := first(1); err != nil {
		return nil, err
	}
	return f, nil
}

// The variable err gets the error of a second call.
func BadSecond(buf *bytes.Buffer) (*os.File, error) {
	f, err := os.Open("name") // want "is not closed"
	if err != nil {
		return nil, err
	}
	_, err = buf.WriteString("x")
	if err == nil {
		err = os.Remove("name")
	}
	if err != nil {
		return nil, err
	}
	return f, nil
}
`,
	}, "p")
}
