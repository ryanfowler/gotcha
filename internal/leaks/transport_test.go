package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestTransportPerCall checks the functions that make a transport for their own requests.
func TestTransportPerCall(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleTransportPerCall, `package p

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

func Bad(url string) (*http.Response, error) {
	client := &http.Client{Transport: &http.Transport{ // want "each call makes a new http.Transport"
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
	return client.Get(url)
}

func BadVariable(req *http.Request) (*http.Response, error) {
	tr := &http.Transport{} // want "stays open after the request at p.go:25"
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	client := http.Client{Timeout: time.Second}
	client.Transport = tr
	return client.Do(req)
}

func all(urls []string, reqs []*http.Request) {
	for i, url := range urls {
		Bad(url)
		BadVariable(reqs[i])
		BadDial(url)
		GoodCloseField(reqs[i])
		GoodTimeout(url)
		GoodDisabled(url)
		GoodClose(url)
		GoodCloseTransport(url)
		GoodOpen(url, nil)
		GoodUnread(url)
		GoodCookies(url)
		GoodArgument(url)
		new(api).GoodField(url)
	}
}

// The whole program decides whether Unknown runs many times; see TestTransportRepeats.
func Unknown(url string) (*http.Response, error) {
	client := &http.Client{Transport: &http.Transport{}} // want "each call makes a new http.Transport"
	return client.Get(url)
}

func handle(w http.ResponseWriter, r *http.Request) { proxy(w, "http://localhost") }

func proxy(w http.ResponseWriter, url string) {
	client := &http.Client{Transport: &http.Transport{}} // want "each call makes a new http.Transport"
	resp, err := client.Get(url)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	io.Copy(w, resp.Body)
}

// The transport closes a connection if the code does not read the body.
func GoodUnread(url string) (int, error) {
	client := &http.Client{Transport: &http.Transport{}}
	resp, err := client.Get(url)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

// The cookies are in the header.
func GoodCookies(url string) ([]*http.Cookie, error) {
	client := &http.Client{Transport: &http.Transport{}}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return resp.Cookies(), nil
}

// The transport closes the connection after each response.
func GoodCloseField(req *http.Request) (*http.Response, error) {
	req.Close = true
	client := &http.Client{Transport: &http.Transport{}}
	return client.Do(req)
}

// The package shows only two runs, so the whole program decides.
func UnknownFew() {
	for _, path := range []string{"/a", "/b"} {
		few("http://localhost" + path)
	}
}

func few(url string) (*http.Response, error) {
	client := &http.Client{Transport: &http.Transport{}} // want "each call makes a new http.Transport"
	return client.Get(url)
}

// The loop makes many transports, but the function sends only one request.
func UnknownOptions(req *http.Request, options []string) (*http.Response, error) {
	client := &http.Client{}
	for _, option := range options {
		if option == "proxy" {
			client.Transport = &http.Transport{} // want "each call makes a new http.Transport"
		}
	}
	return client.Do(req)
}

func GoodTimeout(url string) (*http.Response, error) {
	client := &http.Client{Transport: &http.Transport{IdleConnTimeout: time.Minute}}
	return client.Get(url)
}

func GoodDisabled(url string) (*http.Response, error) {
	tr := &http.Transport{}
	tr.DisableKeepAlives = true
	client := &http.Client{Transport: tr}
	return client.Get(url)
}

func GoodClose(url string) (*http.Response, error) {
	client := &http.Client{Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	return client.Get(url)
}

func GoodCloseTransport(url string) (*http.Response, error) {
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}
	return client.Get(url)
}

func GoodOpen(url string, conn chan net.Conn) (*http.Response, error) {
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			select {
			case c := <-conn:
				return c, nil
			default:
				return nil, errors.Join(ctx.Err(), errors.New("only one"))
			}
		},
	}}
	return client.Get(url)
}

func BadDial(url string) (*http.Response, error) {
	client := &http.Client{Transport: &http.Transport{ // want "each call makes a new http.Transport"
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", "/run/a")
		},
	}}
	return client.Get(url)
}

func GoodNew() *http.Client {
	return &http.Client{Transport: &http.Transport{}}
}

type api struct{ client *http.Client }

func (a *api) GoodField(url string) (*http.Response, error) {
	client := &http.Client{Transport: &http.Transport{}}
	a.client = client
	return client.Get(url)
}

func use(*http.Client) {}

func GoodArgument(url string) (*http.Response, error) {
	client := &http.Client{Transport: &http.Transport{}}
	use(client)
	return client.Get(url)
}

func GoodClosure() func(url string) (*http.Response, error) {
	client := &http.Client{Transport: &http.Transport{}}
	return func(url string) (*http.Response, error) { return client.Get(url) }
}

var version = fetch()

func fetch() string {
	client := &http.Client{Transport: &http.Transport{}}
	resp, err := client.Get("http://localhost")
	if err != nil {
		return ""
	}
	resp.Body.Close()
	return resp.Status
}

func CapturedRequestCycle() (*http.Response, error) {
	var a, b *http.Request
	defer func() { _, _ = a, b }()
	a = b
	b = a
	client := &http.Client{Transport: &http.Transport{}} // want "each call makes a new http.Transport"
	return client.Do(a)
}
`)
}

func TestUsesOfObjectStoreCycleNoContent(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleNoContentBody, `package p

import "net/http"

func CapturedWriterCycle() {
	var a, b http.ResponseWriter
	defer func() { _, _ = a, b }()
	a = b
	b = a
	a.WriteHeader(http.StatusNoContent)
}
`)
}
