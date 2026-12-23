package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestTransportPerCall checks the functions that make a transport for their own requests.
func TestTransportPerCall(t *testing.T) {
	runRule(t, report.RuleTransportPerCall, `package p

import (
	"context"
	"crypto/tls"
	"errors"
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
	tr := &http.Transport{} // want "stays open after the request at p.go:24"
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	client := http.Client{Timeout: time.Second}
	client.Transport = tr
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
`)
}

// TestTransportOneCall checks that a function that the program calls one time is correct.
func TestTransportOneCall(t *testing.T) {
	runRule(t, report.RuleTransportPerCall, `package main

import "net/http"

func main() {
	run("http://localhost")
	for {
		poll("http://localhost")
	}
}

func run(url string) {
	client := &http.Client{Transport: &http.Transport{}}
	client.Get(url)
}

func poll(url string) {
	client := &http.Client{Transport: &http.Transport{}} // want "each call makes a new http.Transport"
	client.Get(url)
}
`)
}
