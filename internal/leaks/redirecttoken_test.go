package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestTokenFollowsRedirect(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleTokenFollowsRedirect, `package p

import (
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
)

type client struct {
	token   string
	forward bool
	http    *http.Client
}

func first() *http.Client {
	return &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		if auth := via[0].Header.Get("Authorization"); auth != "" && req.Header.Get("Authorization") == "" {
			req.Header.Set("Authorization", auth) // want "adds the token to the request of each redirect"
		}
		return nil
	}}
}

func (c *client) token2() {
	c.http.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		req.Header.Set("Authorization", "Bearer "+c.token) // want "adds the token to the request of each redirect"
		return nil
	}
}

func (c *client) password(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return errors.New("not secure")
	}
	req.SetBasicAuth("user", c.token) // want "adds the token to the request of each redirect"
	return nil
}

func all(req *http.Request, via []*http.Request) error {
	for key, values := range via[0].Header {
		if _, ok := req.Header[key]; !ok && key != "Referer" {
			req.Header[key] = values // want "copies all headers to the request of each redirect"
		}
	}
	return nil
}

func added(req *http.Request, via []*http.Request) error {
	for key, values := range via[len(via)-1].Header {
		for _, value := range values {
			req.Header.Add(key, value) // want "copies all headers to the request of each redirect"
		}
	}
	return nil
}

func same(req *http.Request, via []*http.Request) error {
	req.Header = via[0].Header // want "copies all headers to the request of each redirect"
	return nil
}

func cloned(req *http.Request, via []*http.Request) error {
	req.Header = via[0].Header.Clone() // want "copies all headers to the request of each redirect"
	return nil
}

func clonedWithout(req *http.Request, via []*http.Request) error {
	req.Header = via[0].Header.Clone()
	req.Header.Del("Authorization")
	return nil
}

func most(req *http.Request, via []*http.Request) error {
	for key, values := range via[0].Header {
		if key != "Authorization" {
			req.Header[key] = values
		}
	}
	return nil
}

func some(req *http.Request, via []*http.Request) error {
	for key, values := range via[0].Header {
		if strings.HasPrefix(key, "X-") {
			req.Header[key] = values
		}
	}
	return nil
}

func agent(req *http.Request, via []*http.Request) error {
	req.Header.Set("User-Agent", via[0].Header.Get("User-Agent"))
	return nil
}

func sameHost(req *http.Request, via []*http.Request) error {
	if req.URL.Host == via[0].URL.Host {
		req.Header.Set("Authorization", via[0].Header.Get("Authorization"))
	}
	return nil
}

func trusted(u *url.URL) bool { return u.Hostname() == "example.com" }

func helper(req *http.Request, via []*http.Request) error {
	if trusted(req.URL) {
		req.Header.Set("Authorization", via[0].Header.Get("Authorization"))
	}
	return nil
}

func check(req *http.Request) error { return nil }

func checked(req *http.Request, via []*http.Request) error {
	if err := check(req); err != nil {
		return err
	}
	req.Header.Set("Authorization", via[0].Header.Get("Authorization"))
	return nil
}

func (c *client) setting(req *http.Request, via []*http.Request) error {
	if c.forward && len(via) > 0 {
		req.Header.Set("Authorization", via[0].Header.Get("Authorization"))
	}
	return nil
}

func stops(req *http.Request, via []*http.Request) error {
	req.Header.Set("Authorization", via[0].Header.Get("Authorization"))
	return http.ErrUseLastResponse
}

func logged(req *http.Request, via []*http.Request) error {
	log.Println("redirect", len(via))
	req.Header.Set("Authorization", via[0].Header.Get("Authorization")) // want "adds the token"
	return nil
}

var errA, errB = errors.New("a"), errors.New("b")

func changing(req *http.Request, via []*http.Request) error {
	req.Header.Set("Authorization", via[0].Header.Get("Authorization"))
	a, b := errA, errB
	for range via {
		a, b = b, a
	}
	return a
}

func language(lang string) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		req.Header.Set("Cookie", "lang="+lang)
		return nil
	}
}

func copyToken(req *http.Request, chain []*http.Request) error {
	req.Header.Set("Authorization", chain[0].Header.Get("Authorization"))
	return nil
}

func Use(req *http.Request, chain []*http.Request) error { return copyToken(req, chain) }

func socket(path, password string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{Dial: func(_, _ string) (net.Conn, error) { return net.Dial("unix", path) }},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			req.SetBasicAuth("root", password)
			return nil
		},
	}
}

func (c *client) get(link string) {
	req, _ := http.NewRequest("GET", link, nil)
	req.Header.Set("Authorization", c.token)
	c.http.Do(req)
}
`)
}

func TestTokenFollowsRedirectWithoutSecret(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleTokenFollowsRedirect, `package p

import "net/http"

func all(req *http.Request, via []*http.Request) error {
	for key, values := range via[0].Header {
		req.Header[key] = values
	}
	return nil
}

func get(link string) {
	req, _ := http.NewRequest("GET", link, nil)
	req.Header.Set("User-Agent", "p")
	req.Header.Set("Cookie", "license=accepted")
	client := &http.Client{CheckRedirect: all}
	client.Do(req)
}
`)
}

func TestTokenFollowsRedirectOfUpload(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleTokenFollowsRedirect, `package p

import "net/http"

func load(host, password string) {
	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		req.SetBasicAuth("root", password)
		return nil
	}}
	req, _ := http.NewRequest("PUT", "http://"+host+"/api/db/table/_stream_load", nil)
	client.Do(req)
}
`)
}
