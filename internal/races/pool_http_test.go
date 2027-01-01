package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestPoolAfterFailedRequest(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"bufs/bufs.go": `package bufs

import "sync"

type Buffer struct{ B []byte }

func (b *Buffer) Reset() { b.B = b.B[:0] }

type Pool struct{ p sync.Pool }

func (p *Pool) Get() *Buffer {
	if v := p.p.Get(); v != nil {
		return v.(*Buffer)
	}
	return &Buffer{}
}

func (p *Pool) Put(b *Buffer) {
	b.Reset()
	p.p.Put(b)
}
`,
		"poolhttp/poolhttp.go": `package poolhttp

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"sync"

	"bufs"
)

var bufPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func Deferred(client *http.Client, url string) error {
	buf := bufPool.Get().(*bytes.Buffer)
	defer bufPool.Put(buf) // want "pooled object goes back to the pool after the request at line 23 failed"
	buf.WriteString("hello")
	req, err := http.NewRequest(http.MethodPost, url, buf)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func InClosure(rt http.RoundTripper, req *http.Request) error {
	buf := bufPool.Get().(*bytes.Buffer)
	defer func() { // want "goes back to the pool after the request at line 37 failed"
		buf.Reset()
		bufPool.Put(buf)
	}()
	next, _ := http.NewRequest(http.MethodPost, req.URL.String(), bytes.NewReader(buf.Bytes()))
	resp, err := rt.RoundTrip(next)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func OnErrorPath(client *http.Client, url string) error {
	buf := bufPool.Get().(*bytes.Buffer)
	resp, err := client.Post(url, "text/plain", buf)
	bufPool.Put(buf) // want "pooled object goes back to the pool after the request at line 46 failed"
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func InSuccessBranch(client *http.Client, url string) error {
	buf := bufPool.Get().(*bytes.Buffer)
	req, err := http.NewRequest(http.MethodPost, url, buf)
	if err == nil {
		resp, err := client.Do(req)
		bufPool.Put(buf) // want "pooled object goes back to the pool after the request at line 58 failed"
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}
	return err
}

type Client struct {
	c    *http.Client
	pool bufs.Pool
}

func encode(dst, src []byte) []byte { return append(dst, src...) }

// Flush sends the buffer again if a request fails.
func (c *Client) Flush(data []byte) error {
	b := c.pool.Get()
	defer c.pool.Put(b) // want "pooled object goes back to the pool after the request at line 81 failed"
	b.B = encode(b.B[:0], data)
	for range 3 {
		err := c.send(b.B)
		if err == nil {
			return nil
		}
	}
	return io.ErrUnexpectedEOF
}

func (c *Client) send(data []byte) error {
	r := bytes.NewReader(data)
	req, err := http.NewRequest(http.MethodPost, "http://localhost", r)
	if err != nil {
		return err
	}
	resp, err := c.c.Do(req)
	if err != nil {
		return fmt.Errorf("send %d bytes: %w", len(data), err)
	}
	return resp.Body.Close()
}

// The buffer goes back only after a request that succeeded.
func OnlyIfSent(client *http.Client, url string) error {
	buf := bufPool.Get().(*bytes.Buffer)
	resp, err := client.Post(url, "text/plain", buf)
	if err != nil {
		return err
	}
	defer bufPool.Put(buf)
	return resp.Body.Close()
}

func OnlyIfNoError(client *http.Client, url string) error {
	buf := bufPool.Get().(*bytes.Buffer)
	resp, err := client.Post(url, "text/plain", buf)
	if err == nil {
		resp.Body.Close()
		bufPool.Put(buf)
	}
	return err
}

func (c *Client) FlushSafe(data []byte) {
	b := c.pool.Get()
	failed := false
	defer func() {
		if !failed {
			c.pool.Put(b)
		}
	}()
	b.B = encode(b.B[:0], data)
	if err := c.send(b.B); err != nil {
		failed = true
	}
}

// The request has a copy.
func SendsCopy(client *http.Client, url string) error {
	buf := bufPool.Get().(*bytes.Buffer)
	defer bufPool.Put(buf)
	resp, err := client.Post(url, "text/plain", bytes.NewReader(bytes.Clone(buf.Bytes())))
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// The buffer gets the response.
func ReadsInto(client *http.Client, url string) error {
	buf := bufPool.Get().(*bytes.Buffer)
	defer bufPool.Put(buf)
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = buf.ReadFrom(resp.Body)
	return err
}

// The field gets memory of the caller, not of the pool.
func (c *Client) OfCaller(data []byte) error {
	b := c.pool.Get()
	defer c.pool.Put(b)
	b.B = data
	return c.send(b.B)
}

// The field gets a copy.
func (c *Client) SendsClone() error {
	b := c.pool.Get()
	defer c.pool.Put(b)
	b.B = bytes.Clone(b.B)
	return c.send(b.B)
}

// The buffer gives its memory to the request.
func GivesMemory(client *http.Client, url string) error {
	buf := bufPool.Get().(*bytes.Buffer)
	defer bufPool.Put(buf)
	body := bytes.NewReader(buf.Bytes())
	*buf = bytes.Buffer{}
	resp, err := client.Post(url, "text/plain", body)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// The error comes before the buffer is in a request.
func FailsEarly(client *http.Client, url string) error {
	buf := bufPool.Get().(*bytes.Buffer)
	req, err := http.NewRequest(http.MethodPost, url, buf)
	if err != nil {
		bufPool.Put(buf)
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	bufPool.Put(buf)
	return resp.Body.Close()
}
`})
	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RulePoolAfterFailure: true}})
	analyzertest.Run(t, dir, a, "poolhttp")
}
