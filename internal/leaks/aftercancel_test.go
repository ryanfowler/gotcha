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

// GoodExpectedFailure ends the run if the read does not fail.
func (c *client) GoodExpectedFailure(url string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := c.newRequest(ctx, url)
	resp, err := c.http.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	cancel()
	if _, err := io.ReadAll(resp.Body); err == nil {
		panic("the read did not stop")
	}
}

func wantError(err error) {
	if nil != err {
		return
	}
	panic("no error")
}

// GoodExpectedByHelper gives the error to a helper that wants one.
func (c *client) GoodExpectedByHelper(url string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := c.newRequest(ctx, url)
	resp, err := c.http.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	cancel()
	_, err = io.ReadAll(resp.Body)
	wantError(err)
}

// BadUnexpectedFailure ends the run if the read fails.
func (c *client) BadUnexpectedFailure(url string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := c.newRequest(ctx, url)
	resp, err := c.http.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	cancel()
	if _, err := io.ReadAll(resp.Body); err != nil { // want "the function uses the response"
		panic(err)
	}
}

// BadEarlyReturn only returns if the read does not fail.
func (c *client) BadEarlyReturn(url string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := c.newRequest(ctx, url)
	resp, err := c.http.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	cancel()
	if _, err := io.ReadAll(resp.Body); err == nil { // want "the function uses the response"
		return
	}
	println("failed")
}

// BadDifferentFailure examines a different error.
func (c *client) BadDifferentFailure(url string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := c.newRequest(ctx, url)
	resp, err := c.http.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	cancel()
	_, err = io.ReadAll(resp.Body) // want "the function uses the response"
	wantError(ctx.Err())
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

// TestReplacedBody tests a body that the code replaces before it reads the response again.
func TestReplacedBody(t *testing.T) {
	t.Parallel()
	head := `package p

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
)

type logged struct {
	io.ReadCloser
	n int
}

func keep(resp *http.Response) {
	data, _ := io.ReadAll(resp.Body)
	resp.Body = io.NopCloser(bytes.NewReader(data))
}

func status(resp *http.Response) int { return resp.StatusCode }

var saved io.ReadCloser

func getSaved() io.ReadCloser { return saved }

func reader(c io.Closer) io.ReadCloser { return c.(io.ReadCloser) }

func swap(resp *http.Response, body io.ReadCloser) { resp.Body = body }
`
	const want = ` // want "the function uses the response"`
	for _, tc := range []struct{ name, code string }{
		{"Good", `
	data, err := io.ReadAll(resp.Body)
	cancel()
	resp.Body = io.NopCloser(bytes.NewReader(data))
	io.ReadAll(resp.Body)`},
		{"GoodBuffer", `
	var buf bytes.Buffer
	io.Copy(&buf, resp.Body)
	resp.Body = io.NopCloser(io.LimitReader(&buf, 100))
	cancel()
	body := resp.Body
	io.ReadAll(body)`},
		{"GoodOldCloser", `
	data, err := io.ReadAll(resp.Body)
	resp.Body = struct {
		io.Reader
		io.Closer
	}{bytes.NewReader(data), resp.Body}
	resp.Body = io.NopCloser(resp.Body)
	cancel()
	io.ReadAll(resp.Body)`},
		{"GoodEachPath", `
	if resp.StatusCode == 200 {
		resp.Body = http.NoBody
	} else {
		resp.Body = io.NopCloser(bytes.NewReader(nil))
	}
	cancel()
	io.ReadAll(resp.Body)`},
		{"GoodWrite", `
	resp.Body = http.NoBody
	cancel()
	resp.Write(io.Discard)`},
		{"BadWrite", `
	cancel()
	resp.Write(io.Discard)` + want + `
	resp.Body = http.NoBody`},
		{"BadBefore", `
	cancel()
	data, err := io.ReadAll(resp.Body)` + want + `
	resp.Body = io.NopCloser(bytes.NewReader(data))
	io.ReadAll(resp.Body)`},
		{"BadOldReader", `
	old := resp.Body
	resp.Body = http.NoBody
	cancel()
	io.ReadAll(old)` + want},
		{"BadWrapper", `
	resp.Body = io.NopCloser(resp.Body)
	cancel()
	io.ReadAll(resp.Body)` + want},
		{"BadStruct", `
	resp.Body = &logged{ReadCloser: resp.Body}
	cancel()
	io.ReadAll(resp.Body)` + want},
		{"BadHead", `
	first := make([]byte, 10)
	io.ReadFull(resp.Body, first)
	resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(first), resp.Body))
	cancel()
	io.ReadAll(resp.Body)` + want},
		{"BadSomePaths", `
	if resp.StatusCode == 200 {
		resp.Body = http.NoBody
	}
	cancel()
	io.ReadAll(resp.Body)` + want},
		{"BadRestored", `
	old := resp.Body
	resp.Body = http.NoBody
	log.Println(status(resp))
	resp.Body = old
	cancel()
	io.ReadAll(resp.Body)` + want},
		{"BadSwapped", `
	old := resp.Body
	resp.Body = http.NoBody
	swap(resp, old)
	cancel()
	io.ReadAll(resp.Body)` + want},
		{"BadRestoredInLiteral", `
	old := resp.Body
	restore := func() { resp.Body = old }
	resp.Body = http.NoBody
	restore()
	cancel()
	io.ReadAll(resp.Body)` + want},
		{"BadSaved", `
	saved = resp.Body
	resp.Body = getSaved()
	cancel()
	io.ReadAll(resp.Body)` + want},
		{"BadCloserArgument", `
	resp.Body = reader(resp.Body)
	cancel()
	io.ReadAll(resp.Body)` + want},
		{"BadOther", `
	other, err := http.Get("http://localhost")
	if err != nil {
		return err
	}
	other.Body = http.NoBody
	cancel()
	io.ReadAll(resp.Body)` + want},
		// The code possibly replaced the body, so these findings have an assumption; see TestPathsOccur.
		{"PossiblyKept", `
	keep(resp)
	cancel()
	io.ReadAll(resp.Body)` + want},
		{"PossiblyDumped", `
	httputil.DumpResponse(resp, true)
	cancel()
	io.ReadAll(resp.Body)` + want},
	} {
		head += `
func ` + tc.name + `(ctx context.Context, url string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()` + tc.code + `
	return err
}
`
	}
	runRule(t, report.RuleAfterCancel, head)
}
