package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestClosedResult checks the functions that return an object that they close.
func TestClosedResult(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleClosedResult, `package p

import (
	"bufio"
	"compress/gzip"
	"io"
	"net"
	"net/http"
	"os"
)

func BadFile(name string) (*os.File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close() // want "closes the object that the function returns at p.go:18"
	return f, nil
}

func BadReader(name string) (io.Reader, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // want "the caller can only get errors from it"
	return bufio.NewReader(f), nil
}

func BadGzip(name string) (io.Reader, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { // want "the caller can only get errors from it"
		if f != nil {
			f.Close()
		}
	}()
	return gzip.NewReader(f)
}

func BadBody(url string) (io.ReadCloser, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() // want "the caller can only get errors from it"
	return resp.Body, nil
}

func BadDial(addr string) (conn net.Conn, err error) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close() // want "the caller can only get errors from it"
	return c, nil
}

func GoodOnError(name string) (f *os.File, err error) {
	f, err = os.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			f.Close()
		}
	}()
	_, err = f.Seek(1, 0)
	return f, err
}

func GoodWithError(addr string) (net.Listener, error) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	defer l.Close()
	for {
		conn, err := l.Accept()
		if err != nil {
			return l, err
		}
		conn.Close()
	}
}

func GoodTwoErrors(name string, err1, err2 error) (*os.File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err1 != nil || err2 != nil {
			f.Close()
		}
	}()
	return f, nil
}

func GoodNil(name string) (*os.File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() {
		if f == nil {
			f.Close()
		}
	}()
	return f, nil
}

func GoodOther(name string) (*os.File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	g, err := os.CreateTemp("", "a")
	if err != nil {
		return nil, err
	}
	_, err = io.Copy(g, f)
	return g, err
}

func temp() (*os.File, error) {
	f, err := os.CreateTemp("", "a")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f, nil
}

func GoodCreate(name string) (*os.File, error) { // the caller can need only the name
	f, err := os.Create(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	_, err = f.WriteString("a")
	return f, err
}

func openLog(name string) (*os.File, error) {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close() // want "the caller can only get errors from it"
	return f, nil
}

func log(name, text string) error {
	f, err := openLog(name)
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	return err
}

func nameOf(f *os.File) string { return f.Name() }

func forName(name string) (*os.File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f, nil
}

func GoodNameHelper(name string) (string, error) {
	f, err := forName(name)
	if err != nil {
		return "", err
	}
	return nameOf(f), nil
}

func GoodName() (string, error) {
	f, err := temp()
	if err != nil {
		return "", err
	}
	return f.Name(), nil
}

func GoodDirect(name string) (io.Reader, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	if name == "a" {
		return f, nil
	}
	defer f.Close()
	return nil, nil
}
`)
}
