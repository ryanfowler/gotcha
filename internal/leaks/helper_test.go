package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestHelperOpensResource(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"bufio"
	"database/sql"
	"io"
	"os"
	"path/filepath"
)

type store struct {
	db   *sql.DB
	last *os.File
}

func open(dir string) (*os.File, error) {
	return os.Open(filepath.Join(dir, "config"))
}

func openEither(dir string) (io.ReadCloser, error) {
	if dir == "" {
		return nil, os.ErrNotExist
	}
	f, err := open(dir)
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(8, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (s *store) begin() (*sql.Tx, error) {
	return s.db.Begin()
}

// --- Positives ---

func Read(dir string) ([]byte, error) {
	f, err := open(dir) // want "the file from open is not closed"
	if err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

func ReadEither(dir string) ([]byte, error) {
	r, err := openEither(dir) // want "the file from openEither is not closed"
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return b, r.Close()
}

func (s *store) Add(name string) error {
	tx, err := s.begin() // want "the transaction from begin is not closed"
	if err != nil {
		return err
	}
	if _, err := tx.Exec("insert", name); err != nil {
		return err
	}
	return tx.Commit()
}

// --- Traps (must stay silent) ---

func ReadAndClose(dir string) ([]byte, error) {
	f, err := open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// The store keeps the file.
func (s *store) current(dir string) (*os.File, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	s.last = f
	return f, nil
}

func (s *store) ReadCurrent(dir string) ([]byte, error) {
	f, err := s.current(dir)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

// The file is closed before the return.
func check(dir string) (*os.File, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f, nil
}

func Name(dir string) (string, error) {
	f, err := check(dir)
	if err != nil {
		return "", err
	}
	return f.Name(), nil
}

// The function can also return a file that it does not open.
func input(dir string) (*os.File, error) {
	if dir == "-" {
		return os.Stdin, nil
	}
	return os.Open(dir)
}

func ReadInput(dir string) ([]byte, error) {
	f, err := input(dir)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

// The caller gets a type without the method Close.
func lines(dir string) (io.Reader, error) {
	return os.Open(dir)
}

func First(dir string) (string, error) {
	r, err := lines(dir)
	if err != nil {
		return "", err
	}
	return bufio.NewReader(r).ReadString('\n')
}

type sender struct {
	names  chan string
	events chan int
	done   chan struct{}
}

// No code closes the channel, so the function does not return.
func (s *sender) loop() {
	var f *os.File
	for name := range s.names {
		if f == nil {
			var err error
			if f, err = open(name); err != nil {
				f = nil
				continue
			}
		}
		f.WriteString(name)
	}
}

func (s *sender) count() {
	f, err := open("count") // want "the file from open is not closed"
	if err != nil {
		return
	}
	for range s.events {
		f.WriteString("event")
	}
}

// Other code can close the channel.
func (s *sender) Done() chan struct{} { return s.done }

func (s *sender) wait() {
	f, err := open("wait") // want "the file from open is not closed"
	if err != nil {
		return
	}
	for range s.done {
		f.WriteString("done")
	}
}

func (s *sender) Close() {
	close(s.events)
}

func Literal(dir string) ([]byte, error) {
	find := func(name string) (*os.File, error) { return os.Open(name) }
	f, err := find(dir)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

func again(dir string, n int) (*os.File, error) {
	if n > 0 {
		return again(dir, n-1)
	}
	return nil, os.ErrNotExist
}

func Again(dir string) (string, error) {
	f, err := again(dir, 3)
	if err != nil {
		return "", err
	}
	return f.Name(), nil
}
`)
}

func TestHelperSendsRequest(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleHTTPBodyLeak, `package p

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

type client struct {
	http *http.Client
}

func (c *client) do(method, url string) (*http.Response, error) {
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 500 {
		resp.Body.Close()
		return nil, errors.New("fail")
	}
	return resp, nil
}

// --- Positives ---

func (c *client) Delete(url string) error {
	resp, err := c.do("DELETE", url) // want "HTTP response body from .* is not closed"
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return errors.New(resp.Status)
	}
	return nil
}

// The two tests of the status are not the same.
func (c *client) Create(url string) error {
	resp, err := c.do("POST", url) // want "HTTP response body from .* is not closed"
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
	}
	if resp.StatusCode != http.StatusCreated {
		return errors.New(resp.Status)
	}
	return resp.Body.Close()
}

// The loop does not close a response with another status.
func (c *client) RetryLeak(url string) ([]byte, error) {
	var resp *http.Response
	var err error
	for range 3 {
		resp, err = c.do("GET", url) // want "HTTP response body from .* is not closed"
		if err == nil && resp.StatusCode == http.StatusOK {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("fail")
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

// --- Traps (must stay silent) ---

func (c *client) Exists(url string) (bool, error) {
	resp, err := c.do("HEAD", url)
	if err != nil {
		return false, err
	}
	return resp.StatusCode == 200, nil
}

func (c *client) Get(url string) ([]byte, error) {
	resp, err := c.do("GET", url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

// After the loop, a response with another status is closed.
func (c *client) Retry(url string) ([]byte, error) {
	var resp *http.Response
	var err error
	for range 3 {
		resp, err = c.do("GET", url)
		if err != nil {
			continue
		}
		if resp.StatusCode == http.StatusOK {
			break
		}
		resp.Body.Close()
	}
	if resp == nil || resp.StatusCode != http.StatusOK {
		return nil, errors.New("fail")
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func (c *client) RetryReversed(url string) ([]byte, error) {
	var resp *http.Response
	var err error
	for range 3 {
		if resp, err = c.do("GET", url); err != nil {
			continue
		}
		if http.StatusOK == resp.StatusCode {
			break
		}
		resp.Body.Close()
	}
	if resp == nil || resp.StatusCode != http.StatusOK {
		return nil, errors.New("fail")
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func (c *client) RetryClass(url string) ([]byte, error) {
	var resp *http.Response
	var err error
	for range 3 {
		if resp, err = c.do("GET", url); err != nil {
			continue
		}
		if resp.StatusCode/100 == 2 {
			break
		}
		resp.Body.Close()
	}
	if resp == nil || resp.StatusCode/100 != 2 {
		return nil, errors.New("fail")
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func (c *client) RetryBelow(url string) ([]byte, error) {
	var resp *http.Response
	var err error
	for range 3 {
		if resp, err = c.do("GET", url); err != nil {
			continue
		}
		if resp.StatusCode <= 299 {
			break
		}
		resp.Body.Close()
	}
	if resp == nil || resp.StatusCode > 299 {
		return nil, errors.New("fail")
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

// The function reads all of the body.
func (c *client) buffered(url string) (*http.Response, error) {
	resp, err := c.http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return resp, nil
}

func (c *client) Buffered(url string) (int, error) {
	resp, err := c.buffered(url)
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}

// The end of the context closes the connection.
func (c *client) short(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(req.Context(), time.Second)
	defer cancel()
	return c.http.Do(req.WithContext(ctx))
}

func (c *client) Short(req *http.Request) (int, error) {
	resp, err := c.short(req)
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}
`)
}

// TestNestedMerges checks a variable that gets its value through more than one merge.
func TestNestedMerges(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"io"
	"os"
)

func Bad(name, other string, first, again bool) error {
	var f *os.File
	var err error
	if first {
		if again {
			if f, err = os.Open(name); err != nil { // want "the file from Open is not closed"
				return err
			}
		} else {
			if f, err = os.Open(other); err != nil { // want "the file from Open is not closed"
				return err
			}
		}
		println(name)
	}
	if f == nil {
		return nil
	}
	if _, err := f.Seek(8, io.SeekStart); err != nil {
		return err
	}
	return f.Close()
}

func Good(name, other string, first, again bool) error {
	var f *os.File
	var err error
	if first {
		if again {
			if f, err = os.Open(name); err != nil {
				return err
			}
		} else {
			if f, err = os.Open(other); err != nil {
				return err
			}
		}
		println(name)
	}
	if f == nil {
		return nil
	}
	defer f.Close()
	_, err = f.Seek(8, io.SeekStart)
	return err
}
`)
}
