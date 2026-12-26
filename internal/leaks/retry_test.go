package leaks_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestFailedRetry(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleFailedRetry, `package p

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

func BadCommand(ctx context.Context) (err error) {
	cmd := exec.CommandContext(ctx, "ls")
	for range 3 {
		if err = cmd.Run(); err == nil { // want "an exec.Cmd can start only one time"
			return nil
		}
		time.Sleep(time.Second)
	}
	return err
}

func BadSecond() ([]byte, error) {
	cmd := exec.Command("ls")
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return cmd.Output() // want "each later try fails"
}

func GoodCommand(ctx context.Context) (err error) {
	for range 3 {
		cmd := exec.CommandContext(ctx, "ls")
		if err = cmd.Run(); err == nil {
			return nil
		}
	}
	return err
}

func GoodStart() (err error) {
	cmd := exec.Command("ls")
	for range 3 {
		if err = cmd.Start(); err != nil {
			time.Sleep(time.Second) // the file was busy
			continue
		}
		return cmd.Wait()
	}
	return err
}

func GoodBranches(quiet bool) error {
	cmd := exec.Command("ls")
	if quiet {
		return cmd.Run()
	}
	_, err := cmd.CombinedOutput()
	return err
}

func BadRequest(c *http.Client, data []byte) (resp *http.Response, err error) {
	req, err := http.NewRequest("POST", "http://x", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("A", "b")
	for range 3 {
		resp, err = c.Do(req) // want "each later try sends no body and fails"
		if err == nil && resp.StatusCode < 500 {
			return resp, nil
		}
	}
	return nil, err
}

func GoodGet(c *http.Client) (resp *http.Response, err error) {
	req, err := http.NewRequest("GET", "http://x", nil)
	if err != nil {
		return nil, err
	}
	for range 3 {
		if resp, err = c.Do(req); err == nil {
			return resp, nil
		}
	}
	return nil, err
}

func GoodNewBody(c *http.Client, data []byte) (resp *http.Response, err error) {
	req, err := http.NewRequest("POST", "http://x", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	for range 3 {
		req.Body = io.NopCloser(bytes.NewReader(data))
		if resp, err = c.Do(req); err == nil {
			return resp, nil
		}
	}
	return nil, err
}

func rewind(req *http.Request) {
	if req.GetBody != nil {
		req.Body, _ = req.GetBody()
	}
}

func GoodRewind(c *http.Client, data []byte) (resp *http.Response, err error) {
	req, err := http.NewRequest("POST", "http://x", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	for range 3 {
		if resp, err = c.Do(req); err == nil {
			return resp, nil
		}
		rewind(req)
	}
	return nil, err
}

func GoodSeek(c *http.Client, data string) (resp *http.Response, err error) {
	body := strings.NewReader(data)
	req, err := http.NewRequest("POST", "http://x", body)
	if err != nil {
		return nil, err
	}
	for range 3 {
		if resp, err = c.Do(req); err == nil {
			return resp, nil
		}
		body.Seek(0, io.SeekStart)
	}
	return nil, err
}

func retry(n int, f func() error) (err error) {
	for range n {
		if err = f(); err == nil {
			return nil
		}
	}
	return err
}

func once(f func() error) error { return f() }

func retryOnce(f func() error) error { return f() }

func GoodOnce(c *http.Client, data string) error {
	req, err := http.NewRequest("POST", "http://x", strings.NewReader(data))
	if err != nil {
		return err
	}
	return retryOnce(func() error {
		_, err := c.Do(req)
		return err
	})
}

func BadLiteral(c *http.Client, data string) error {
	req, err := http.NewRequest("POST", "http://x", strings.NewReader(data))
	if err != nil {
		return err
	}
	return retry(3, func() error {
		resp, err := c.Do(req) // want "each later try sends no body"
		if err != nil {
			return err
		}
		return resp.Body.Close()
	})
}

func GoodLiteral(c *http.Client, data string) error {
	req, err := http.NewRequest("POST", "http://x", strings.NewReader(data))
	if err != nil {
		return err
	}
	return once(func() error {
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		return resp.Body.Close()
	})
}

func BadBuffer(c *http.Client, data any) (err error) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(data); err != nil {
		return err
	}
	req, err := http.NewRequest("POST", "http://x", &buf)
	if err != nil {
		return err
	}
	for range 3 {
		if _, err = c.Do(req); err == nil { // want "each later try sends no body"
			return nil
		}
	}
	return err
}

func GoodEmptyBuffer(c *http.Client) (err error) {
	req, err := http.NewRequest("GET", "http://x", &bytes.Buffer{})
	if err != nil {
		return err
	}
	for range 3 {
		if _, err = c.Do(req); err == nil {
			return nil
		}
	}
	return err
}

func GoodLength(c *http.Client) (err error) {
	var buf bytes.Buffer
	req, err := http.NewRequest("POST", "http://x", &buf)
	if err != nil {
		return err
	}
	req.ContentLength = int64(buf.Len())
	for range 3 {
		if _, err = c.Do(req); err == nil {
			return nil
		}
	}
	return err
}

func GoodRefill(c *http.Client, items []string) {
	var buf bytes.Buffer
	for _, item := range items {
		buf.Reset()
		buf.WriteString(item)
		req, err := http.NewRequest("POST", "http://x", &buf)
		if err != nil {
			return
		}
		c.Do(req)
	}
}

func send(c *http.Client, req *http.Request) (resp *http.Response, err error) {
	req = req.WithContext(context.Background())
	for range 3 {
		if resp, err = c.Do(req); err == nil { // want "each later try sends no body"
			return resp, nil
		}
	}
	return nil, err
}

func Post(c *http.Client, data []byte) (*http.Response, error) {
	req, err := http.NewRequest("POST", "http://x", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return send(c, req)
}

func sendRead(c *http.Client, req *http.Request) (resp *http.Response, err error) {
	if req.Method != http.MethodGet {
		return c.Do(req)
	}
	for range 3 {
		if resp, err = c.Do(req); err == nil {
			return resp, nil
		}
	}
	return nil, err
}

func GoodMethod(c *http.Client, data []byte) (*http.Response, error) {
	req, err := http.NewRequest("POST", "http://x", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return sendRead(c, req)
}

func GoodRefused(c *http.Client, data []byte) (resp *http.Response, err error) {
	req, err := http.NewRequest("POST", "http://x", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	for range 3 {
		if resp, err = c.Do(req); !errors.Is(err, syscall.ECONNREFUSED) {
			break
		}
	}
	return resp, err
}

func GoodEmpty(c *http.Client) (*http.Response, error) {
	req, err := http.NewRequest("POST", "http://x", strings.NewReader(""))
	if err != nil {
		return nil, err
	}
	return fetch(c, req)
}

func fetch(c *http.Client, req *http.Request) (resp *http.Response, err error) {
	for range 3 {
		if resp, err = c.Do(req); err == nil {
			return resp, nil
		}
	}
	return nil, err
}

func Get(c *http.Client) (*http.Response, error) {
	req, err := http.NewRequest("GET", "http://x", nil)
	if err != nil {
		return nil, err
	}
	return fetch(c, req)
}

func request(c *http.Client, method string, body io.Reader) (err error) {
	req, err := http.NewRequest(method, "http://x", body)
	if err != nil {
		return err
	}
	for range 3 {
		if _, err = c.Do(req); err == nil { // want "each later try sends no body"
			return nil
		}
	}
	return err
}

func Put(c *http.Client, data string) error { return request(c, "PUT", strings.NewReader(data)) }

func Delete(c *http.Client) error { return request(c, "DELETE", nil) }

func rewound(c *http.Client, body io.Reader) (err error) {
	req, err := http.NewRequest("POST", "http://x", body)
	if err != nil {
		return err
	}
	for range 3 {
		if _, err = c.Do(req); err == nil {
			return nil
		}
		if s, ok := body.(io.Seeker); ok {
			s.Seek(0, io.SeekStart)
		}
	}
	return err
}

func Patch(c *http.Client, data string) error { return rewound(c, strings.NewReader(data)) }
`)
}

func TestUncheckedWalkError(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUncheckedWalkError, `package p

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

func Bad(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if info.IsDir() { // want "Walk gives an error and no file information if it cannot examine the file"
			return nil
		}
		return err
	})
}

func external(path string, d fs.DirEntry, err error) error // in assembly

func GoodExternal(dir string) error { return filepath.WalkDir(dir, external) }

func visit(path string, d fs.DirEntry, _ error) error {
	if filepath.Ext(path) != ".go" {
		return nil
	}
	fmt.Println(d.Name()) // want "WalkDir gives an error"
	return nil
}

func BadNamed(dir string) error { return filepath.WalkDir(dir, visit) }

func BadLate(dir string) (names []string) {
	filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if !info.IsDir() && err == nil { // want "return the error before"
			names = append(names, path)
		}
		return nil
	})
	return names
}

func Good(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		return nil
	})
}

func GoodKind(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if _, ok := err.(*fs.PathError); ok {
			return nil
		}
		fmt.Println(info.Name())
		return nil
	})
}

func GoodBoth(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() || info != nil && info.Size() > 0 {
			fmt.Println(path)
		}
		return nil
	})
}

func GoodExamined(dir string) error {
	if _, err := os.Stat(dir); err != nil {
		return err
	}
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		fmt.Println(d.Name())
		return nil
	})
}

func GoodHere() error {
	return filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		fmt.Println(d.Name())
		return nil
	})
}
`)
}

func TestNilMapWrite(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleNilMapWrite, `package p

import "encoding/json"

type item struct{ ID string }

type cache struct {
	items map[string]item // never made
	names map[string]bool
	lazy  map[string]int
	data  map[string]int
	Open  map[string]int
	hook  map[string]int // only for tests
}

var (
	registry map[string]item
	known    = map[string]item{}
)

type list[T any] struct{ items map[string]T }

func newList[T any]() *list[T] { return &list[T]{items: map[string]T{}} }

func (l *list[T]) add(k string, v T) { l.items[k] = v }

var filled map[string]int

func init() { filled = map[string]int{} }

func fill() { filled["a"] = 1 }

func newCache() *cache { return &cache{names: map[string]bool{}} }

func (c *cache) add(i item) {
	c.items[i.ID] = i // want "no code makes the map items, so it is nil and this write panics"
	c.names[i.ID] = true
	if c.lazy == nil {
		c.lazy = make(map[string]int)
	}
	c.lazy[i.ID]++
	c.data[i.ID]++
	c.Open[i.ID]++
	if c.hook != nil {
		c.hook[i.ID]++
	}
}

func (c *cache) load(b []byte) error { return json.Unmarshal(b, &c.data) }

func register(i item) {
	registry[i.ID] = i // want "no code makes the map registry"
	known[i.ID] = i
}

func localNil() {
	var m map[string]int
	m["k"] = 1 // want "the map is nil, so this write panics"
}

func localNilGuarded() {
	var m map[string]int
	if m != nil {
		m["k"] = 1
	}
	const debug = false
	if debug {
		m["k"] = 1
	}
	if m == nil {
		return
	}
	m["k"] = 1
}

func localNilInNilBranch() {
	var m map[string]int
	if m == nil {
		m["k"] = 1 // want "the map is nil, so this write panics"
	}
}

func (l list[T]) addValue(k string, v T) { l.items[k] = v }

func (c cache) addValue(i item) {
	c.items[i.ID] = i // want "no code makes the map items, so it is nil and this write panics"
	c.names[i.ID] = true
}

type valHook struct{ hook map[string]int }

func (v valHook) add(k string) {
	if v.hook != nil {
		v.hook[k] = 1
	}
}
`)
}

// TestRetryOfOtherPackage checks that the code of a function in a different package of the module tells that it calls its
// parameter again.
func TestRetryOfOtherPackage(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for name, text := range map[string]string{
		"go.mod": "module m\n\ngo 1.24\n",
		"again/again.go": `package again

func Do(f func() error) (err error) {
	for range 3 {
		if err = f(); err == nil {
			return nil
		}
	}
	return err
}

func Give(f func() error) error { return Do(f) }

func Retry(f func() error) error { return f() }

func Fallback(f, other func() error) error {
	if err := f(); err != nil {
		for range 3 {
			if other() == nil {
				return nil
			}
		}
		return err
	}
	return nil
}

func failed(err error) bool { return err != nil }

func While(f func() error, more func() bool) error {
	for more() {
		if err := f(); failed(err) {
			return err
		}
	}
	return nil
}
`,
		"p/p.go": `package p

import (
	"os/exec"

	"m/again"
)

func Bad() error {
	cmd := exec.Command("ls")
	return again.Do(func() error { return cmd.Run() }) // want "each later try fails"
}

func BadGiven() error {
	cmd := exec.Command("ls")
	return again.Give(func() error { return cmd.Run() }) // want "each later try fails"
}

func Good() error {
	cmd := exec.Command("ls")
	return again.Retry(func() error { return cmd.Run() })
}

func GoodFirst() error {
	cmd := exec.Command("ls")
	return again.Fallback(func() error { return cmd.Run() }, func() error { return nil })
}

func BadSecond() error {
	cmd := exec.Command("ls")
	return again.Fallback(func() error { return nil }, func() error { return cmd.Run() }) // want "each later try fails"
}

func GoodWhile() error {
	cmd := exec.Command("ls")
	done := false
	return again.While(func() error { done = true; return cmd.Run() }, func() bool { return !done })
}
`} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleFailedRetry: true}}), "./p")
}
