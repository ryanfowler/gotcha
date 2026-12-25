package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestAfterCancel tests the use of a value after the end of the context that it needs.
func TestAfterCancel(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleAfterCancel, `package p

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"time"
)

type client struct {
	http *http.Client
	db   *sql.DB
}

func (c *client) BadReturn(ctx context.Context, url string) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	return c.http.Do(req) // want "the function returns the response from Do, but it cancels the context when it returns, at p.go:21; after that, a read of its body fails"
}

func (c *client) BadWithContext(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	req = req.WithContext(ctx)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, errors.New(resp.Status)
	}
	return resp, nil // want "the function returns the response"
}

func (c *client) newRequest(ctx context.Context, url string) (*http.Request, error) {
	return http.NewRequestWithContext(ctx, "GET", url, nil)
}

func (c *client) BadBody(url string, short bool) (io.ReadCloser, error) {
	ctx := context.Background()
	if short {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer func() { cancel() }()
	req, err := c.newRequest(ctx, url)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil // want "the function returns the response"
}

type lines struct{ scanner *bufio.Scanner }

func (c *client) BadObject(url string) (*lines, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, _ := c.newRequest(ctx, url)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	return &lines{scanner: bufio.NewScanner(resp.Body)}, nil // want "the function returns the response"
}

func (c *client) BadRead(url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	req, _ := c.newRequest(ctx, url)
	resp, err := c.http.Do(req)
	cancel()
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body) // want "the function uses the response from Do, but it cancels the context at p.go:"
}

func (c *client) BadRows(ctx context.Context) (*sql.Rows, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	return c.db.QueryContext(ctx, "select 1") // want "after that, a call of Next can return false before the last row"
}

func (c *client) BadTx(ctx context.Context) (*sql.Tx, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	return c.db.BeginTx(ctx, nil) // want "after that, the database rolls it back"
}

func (c *client) GoodConn(ctx context.Context) (*sql.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	return c.db.Conn(ctx)
}

// The caller cancels the context.
func (c *client) GoodCancel(url string) (*http.Response, context.CancelFunc, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	req, _ := c.newRequest(ctx, url)
	resp, err := c.http.Do(req)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	return resp, cancel, nil
}

func (c *client) GoodCancelOnError(url string) (resp *http.Response, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer func() {
		if err != nil {
			cancel()
		}
	}()
	req, _ := c.newRequest(ctx, url)
	resp, err = c.http.Do(req)
	return resp, err
}

// The body is in memory before the return.
func (c *client) GoodBuffer(url string) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, _ := c.newRequest(ctx, url)
	resp, err := c.http.Do(req)
	if err != nil {
		return resp, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	return resp, nil
}

// The body is closed directly before returning the response.
func (c *client) GoodDirectClose(url string) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, _ := c.newRequest(ctx, url)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	return resp, nil
}

// The body is only closed on one branch before returning the response.
func (c *client) BadConditionalClose(url string, discard bool) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, _ := c.newRequest(ctx, url)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if discard {
		resp.Body.Close()
	}
	return resp, nil // want "the function returns the response"
}

func (c *client) GoodDirectCloseRows(ctx context.Context) (*sql.Rows, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	rows, err := c.db.QueryContext(ctx, "select 1")
	if err != nil {
		return nil, err
	}
	rows.Close()
	return rows, nil
}

func (c *client) GoodHead(url string) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return nil, err
	}
	return c.http.Do(req)
}

func (c *client) GoodOtherContext(ctx context.Context, url string) (*http.Response, error) {
	short, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := c.db.PingContext(short); err != nil {
		return nil, err
	}
	req, err := c.newRequest(context.WithoutCancel(short), url)
	if err != nil {
		return nil, err
	}
	return c.http.Do(req)
}

// The only caller needs the status.
func (c *client) ping(url string) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, _ := c.newRequest(ctx, url)
	return c.http.Do(req)
}

func (c *client) GoodPing(url string) bool {
	resp, err := c.ping(url)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200
}

type logger interface{ LogStatus(resp *http.Response) }

func (c *client) GoodLog(log logger, url string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	req, _ := c.newRequest(ctx, url)
	resp, err := c.http.Do(req)
	if err != nil {
		cancel()
		return err
	}
	resp.Body.Close()
	cancel()
	log.LogStatus(resp)
	return nil
}

// The caller cannot read the body, because it is closed.
func (c *client) GoodClosed(url string) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, _ := c.newRequest(ctx, url)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return resp, nil
}

func (c *client) BadWrite(w io.Writer, url string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	req, _ := c.newRequest(ctx, url)
	resp, err := c.http.Do(req)
	cancel()
	if err != nil {
		return err
	}
	return resp.Write(w) // want "the function uses the response"
}

func (c *client) BadBranch(ctx context.Context, url string, fast bool) (resp *http.Response, err error) {
	req, _ := c.newRequest(ctx, url)
	if fast {
		short, cancel := context.WithTimeout(ctx, time.Second)
		defer func() {
			if err != nil {
				println(url)
			}
			cancel()
		}()
		req, _ = c.newRequest(short, url)
	}
	return c.http.Do(req) // want "the function returns the response"
}

// GoodExpected examines the effect of the call of cancel.
func (c *client) GoodExpected(url string) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := c.newRequest(ctx, url)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	cancel()
	if _, err := io.ReadAll(resp.Body); !errors.Is(err, context.Canceled) {
		return errors.New("the read did not stop")
	}
	return nil
}

// BadOtherCheck compares the error of a different call.
func (c *client) BadOtherCheck(url string, other func() error) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := c.newRequest(ctx, url)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	cancel()
	if _, err := io.ReadAll(resp.Body); err != nil { // want "the function uses the response"
		return err
	}
	if err := other(); !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

// Each attempt has its own context.
func (c *client) GoodRetry(url string) (data []byte, err error) {
	for range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		req, _ := c.newRequest(ctx, url)
		resp, err := c.http.Do(req)
		if err != nil {
			cancel()
			continue
		}
		data, err = io.ReadAll(resp.Body)
		resp.Body.Close()
		cancel()
		if err == nil {
			return data, nil
		}
	}
	return nil, errors.New("no answer")
}
`)
}
