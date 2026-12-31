package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestNilErrorUse checks the text of a failure that comes from a nil error.
func TestNilErrorUse(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleNilUse, `package p

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
)

func BadPanic(w http.ResponseWriter, url string) {
	resp, err := http.Get(url)
	if err != nil || resp.StatusCode != http.StatusOK {
		http.Error(w, err.Error(), http.StatusBadGateway) // want "this error is nil if only the condition at p.go:14 is true; this call of Error panics"
		return
	}
	resp.Body.Close()
}

func BadAlways(url string) (string, error) {
	resp, err := http.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return err.Error(), nil // want "this error is always nil here, because the code already examined it at p.go:23; this call of Error panics"
	}
	return "", nil
}

func BadWrap(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d: %w", resp.StatusCode, err) // want "the text of the new error then contains"
	}
	return nil
}

func BadLog(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	if _, readErr := io.ReadAll(f); readErr != nil {
		log.Printf("read %s: %v", path, err) // want "the message then contains no cause"
	}
}

func BadBoth(path string) error {
	f, err := os.Open(path)
	_, err2 := os.Stat(path)
	if err != nil || err2 != nil {
		return fmt.Errorf("open: %v", err) // want "this error is nil if only the condition"
	}
	return f.Close()
}

func GoodBoth(path string) error {
	f, err := os.Open(path)
	_, err2 := os.Stat(path)
	if err != nil || err2 != nil {
		return fmt.Errorf("open: %v %v", err, err2)
	}
	return f.Close()
}

func GoodThree(path string) error {
	err1 := os.Remove(path)
	err2 := os.Remove(path + "~")
	err3 := os.Remove(path + ".bak")
	if err1 != nil || err2 != nil || err3 != nil {
		return fmt.Errorf("remove: %v, %v, %v", err1, err2, err3)
	}
	return nil
}

func GoodText(path string) error {
	_, err := os.Open(path)
	if err != nil {
		return err
	}
	if _, err2 := os.Stat(path); err2 != nil {
		return fmt.Errorf("stat: %s (open: %v)", err2.Error(), err)
	}
	return nil
}

func GoodArray(path string) error {
	_, err := os.Open(path)
	if err != nil {
		return err
	}
	if path == "a" {
		var a [2]any
		a[1] = err
		a[0] = errors.New("a")
		return fmt.Errorf("%w: %v", a[:]...)
	}
	var b [2]any
	b[0] = err
	b[1] = errors.New("b")
	return fmt.Errorf("%w", b[1:]...)
}

func BadSecond(path string) error {
	_, err := os.Open(path)
	if err != nil {
		return err
	}
	if _, err2 := os.Stat(path); err2 != nil {
		return fmt.Errorf("%w: %w", err2, err) // want "the text of the new error then contains"
	}
	return nil
}

type entry struct{}

func (entry) WithError(err error) entry { return entry{} }
func (entry) Info(args ...any)          {}

func BadField(e entry, path string) {
	_, err := os.Open(path)
	if err != nil {
		return
	}
	if _, err2 := os.Stat(path); err2 != nil {
		e.WithError(err).Info("stat") // want "the message then contains no cause"
	}
}

// GoodCaptured can have an error from the closure.
func GoodCaptured(path string) error {
	_, err := os.Open(path)
	run := func() { err = os.Remove(path) }
	if err != nil {
		return err
	}
	run()
	return fmt.Errorf("remove: %w", err)
}

// GoodValue tells the reader that there is no error.
func GoodValue(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d, error %v", resp.StatusCode, err)
	}
	return nil
}

type token struct{ Valid bool }

func parse(s string) (*token, error) { return nil, errors.New(s) }

// GoodToken has a second condition that is not a clear failure.
func GoodToken(w http.ResponseWriter, s string) {
	t, err := parse(s)
	if err != nil || !t.Valid {
		http.Error(w, err.Error(), http.StatusUnauthorized)
	}
}

// GoodNil has a second check for the same failure.
func GoodNil(s string) string {
	t, err := parse(s)
	if err != nil || t == nil {
		return err.Error()
	}
	return ""
}

func BadNotFound(w http.ResponseWriter, url string) {
	resp, err := http.Get(url)
	if err != nil || resp.StatusCode == http.StatusNotFound {
		http.Error(w, err.Error(), http.StatusNotFound) // want "this call of Error panics"
		return
	}
	resp.Body.Close()
}

func BadEmpty(path string) string {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return err.Error() // want "this call of Error panics"
	}
	return string(data)
}

// response is a type of this package. It does not show that the client examines the status.
type response struct {
	*http.Response
}

func get(url string) (*response, error) {
	resp, err := http.Get(url)
	return &response{resp}, err
}

func BadEmbedded(url string) string {
	resp, err := get(url)
	if err != nil || resp.StatusCode != http.StatusOK {
		return err.Error() // want "this call of Error panics"
	}
	return ""
}

// GoodRange has a second condition that is not a clear failure.
func GoodRange(s string) error {
	n, err := fmt.Sscan(s)
	if err != nil || n < 0 {
		return fmt.Errorf("scan: %w", err)
	}
	return nil
}

func GoodOrder(url string, n int) error {
	resp, err := http.Get(url)
	if err != nil {
		return fmt.Errorf("get %d: %w", n, err)
	}
	if err = resp.Body.Close(); err != nil {
		return errors.New(err.Error())
	}
	return nil
}

func GoodGuard(url string) string {
	resp, err := http.Get(url)
	if err != nil || resp.StatusCode != http.StatusOK {
		if err != nil {
			return err.Error()
		}
		return "bad status"
	}
	return ""
}

func GoodNew(url string) error {
	resp, err := http.Get(url)
	if err != nil || resp.StatusCode != http.StatusOK {
		if err == nil {
			err = errors.New("bad status")
		}
		return fmt.Errorf("get: %w", err)
	}
	return nil
}

// GoodDead has a check that is always false.
func GoodDead(path string) string {
	err := os.Remove(path)
	if err != nil {
		return ""
	}
	if err != nil {
		return err.Error()
	}
	return path
}

func GoodLoop(paths []string) error {
	var err error
	for _, path := range paths {
		if err = os.Remove(path); err == nil {
			return nil
		}
	}
	return fmt.Errorf("remove: %w", err)
}
`)
}

// TestNilErrorUseLibrary checks libraries that give an error for each token that is not valid, and
// for each wrong status.
func TestNilErrorUseLibrary(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleNilUse, map[string]string{
		"jwt/jwt.go": `package jwt

type Token struct{ Valid bool }

func Parse(s string) (*Token, error) { return nil, nil }
`,
		"client/client.go": `package client

import "net/http"

type Response struct{ *http.Response }

func Get(url string) (*Response, error) { return nil, nil }
`,
		"p/p.go": `package p

import (
	"client"
	"fmt"
	"jwt"
	"net/http"
)

// GoodClient uses a client that returns an error for a wrong status.
func GoodClient(url string) string {
	resp, err := client.Get(url)
	if err != nil || resp.StatusCode != http.StatusOK {
		return err.Error()
	}
	return ""
}

func GoodToken(s string) error {
	t, err := jwt.Parse(s)
	if err != nil {
		return err
	}
	if !t.Valid {
		return fmt.Errorf("invalid token: %w", err)
	}
	return nil
}

func BadValid(s string) error {
	t, err := jwt.Parse(s)
	if err != nil {
		return err
	}
	if t.Valid {
		return fmt.Errorf("unexpected token: %w", err) // want "the text of the new error then contains"
	}
	return nil
}

func BadOtherCall(s string) error {
	t, err := jwt.Parse(s)
	if err != nil {
		return err
	}
	_, err = fmt.Sscan(s)
	if err != nil {
		return err
	}
	if !t.Valid {
		return fmt.Errorf("invalid token: %w", err) // want "the text of the new error then contains"
	}
	return nil
}

func Bad(s string) error {
	_, err := jwt.Parse(s)
	if err != nil {
		return err
	}
	if s == "" {
		return fmt.Errorf("invalid token: %w", err) // want "the text of the new error then contains"
	}
	return nil
}
`}, "p")
}

// TestNilErrorUseCount checks a count that tells nothing new, because the call gives an error if it is too small.
func TestNilErrorUseCount(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleNilUse, `package p

import (
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
)

func GoodReadAt(f *os.File) error {
	var key [4]byte
	n, err := f.ReadAt(key[:], 16)
	if err != nil {
		return err
	}
	if n != 4 {
		return fmt.Errorf("read the key: %w", err)
	}
	return nil
}

func GoodLess(r io.ReaderAt, buf []byte) error {
	n, err := r.ReadAt(buf, 16)
	if err != nil {
		return err
	}
	if n < len(buf) {
		return fmt.Errorf("read %d bytes: %w", n, err)
	}
	return nil
}

func GoodWrite(conn net.Conn, data []byte) error {
	n, err := conn.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return fmt.Errorf("wrote %d bytes: %w", n, err)
	}
	return nil
}

func GoodFull(r io.Reader) error {
	head := make([]byte, 8)
	if n, err := io.ReadFull(r, head); err != nil {
		return err
	} else if n < 8 {
		return fmt.Errorf("read %d bytes: %w", n, err)
	}
	return nil
}

// BadRead reads one time. Read can give fewer bytes without an error.
func BadRead(f *os.File) error {
	var key [4]byte
	n, err := f.Read(key[:])
	if err != nil {
		return err
	}
	if n != 4 {
		return fmt.Errorf("read the key: %w", err) // want "this error is always nil here"
	}
	return nil
}

// BadLonger needs more bytes than it asks for.
func BadLonger(f *os.File) error {
	var key [4]byte
	n, err := f.ReadAt(key[:], 16)
	if err != nil {
		return err
	}
	if n < 8 {
		return fmt.Errorf("read the key: %w", err) // want "this error is always nil here"
	}
	return nil
}

func BadSystem(fd int, data []byte) error {
	n, err := syscall.Write(fd, data)
	if err != nil {
		return err
	}
	if n < len(data) {
		return fmt.Errorf("wrote %d bytes: %w", n, err) // want "this error is always nil here"
	}
	return nil
}

type device interface {
	ReadAt(p []byte, offset int64) (int, error)
}

// BadOwn uses an interface that promises nothing.
func BadOwn(d device, data []byte) error {
	n, err := d.ReadAt(data, 0)
	if err != nil {
		return err
	}
	if n < len(data) {
		return fmt.Errorf("read %d bytes: %w", n, err) // want "this error is always nil here"
	}
	return nil
}
`)
}

// TestNilUseAfterCompleteRead checks that Close of a gzip.Reader gives no error after the code read all data.
func TestNilUseAfterCompleteRead(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleNilUse, `package p

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
)

func GoodCopy(gz *gzip.Reader) ([]byte, error) {
	var buf bytes.Buffer
	_, err := io.Copy(&buf, gz)
	closeErr := gz.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close: %w", err)
	}
	return buf.Bytes(), nil
}

func GoodLaterClose(gz *gzip.Reader) ([]byte, error) {
	data, err := io.ReadAll(gz)
	if err != nil {
		return nil, err
	}
	if closeErr := gz.Close(); closeErr != nil {
		return nil, fmt.Errorf("close: %w", err)
	}
	return data, nil
}

func BadPart(gz *gzip.Reader, data []byte) error {
	_, err := gz.Read(data)
	closeErr := gz.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return fmt.Errorf("close: %w", err) // want "this error is always nil here"
	}
	return nil
}

func BadReset(gz *gzip.Reader, next io.Reader, last []byte) ([]byte, error) {
	data, err := io.ReadAll(gz)
	if err != nil {
		return nil, err
	}
	if gz.Reset(next) != nil {
		return data, nil
	}
	gz.Read(last)
	if closeErr := gz.Close(); closeErr != nil {
		return nil, fmt.Errorf("close: %w", err) // want "this error is always nil here"
	}
	return data, nil
}

func BadFile(f io.ReadCloser) ([]byte, error) {
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	if closeErr := f.Close(); closeErr != nil {
		return nil, fmt.Errorf("close: %w", err) // want "this error is always nil here"
	}
	return data, nil
}
`)
}
