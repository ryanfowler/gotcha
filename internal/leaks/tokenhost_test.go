package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestTokenForWrongHost(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleTokenForWrongHost, `package p

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type client struct{ token string }

func (c *client) Get(url string) (*http.Response, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	if c.token != "" && strings.Contains(url, "github.com") { // want "Contains with .github.com. accepts the address https://github.com.evil.example/"
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	return http.DefaultClient.Do(req)
}

func Prefix(url string) (*http.Response, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	if token := os.Getenv("GITHUB_TOKEN"); token != "" && strings.HasPrefix(url, "https://api.github.com") { // want "accepts the address https://api.github.com.evil.example/"
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return http.DefaultClient.Do(req)
}

func PrefixWithSlash(url string) (*http.Response, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(url, "https://api.github.com/") {
		req.Header.Set("Authorization", "Bearer "+os.Getenv("GITHUB_TOKEN"))
	}
	return http.DefaultClient.Do(req)
}

type transport struct{ token string }

func (t transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.URL.Host, "github.com") { // want "accepts the address https://evilgithub.com/"
		req.SetBasicAuth("x-access-token", t.token)
	}
	return http.DefaultTransport.RoundTrip(req)
}

type correct struct{ token string }

func (t correct) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host == "github.com" || strings.HasSuffix(req.URL.Host, ".github.com") {
		req.Header.Set("Authorization", t.token)
	}
	return http.DefaultTransport.RoundTrip(req)
}

type kinds struct{ token string }

func (t kinds) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.Contains(req.URL.Host, "github.com") {
		req.SetBasicAuth("x-access-token", t.token)
	} else {
		req.Header.Set("Authorization", "Bearer "+t.token)
	}
	return http.DefaultTransport.RoundTrip(req)
}

func fetch(url string) (*http.Response, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	if strings.Contains(url, "github.com") {
		req.Header.Set("Authorization", os.Getenv("GITHUB_TOKEN"))
	}
	return http.DefaultClient.Do(req)
}

func Release(name string) { fetch("https://api.github.com/repos/" + name) }

func Other(name string) { fetch("https://example.com/" + name) }

func OtherRequest(target string) {
	if !strings.Contains(target, "github.com") {
		return
	}
	req, _ := http.NewRequest("GET", "https://api.github.com/user", nil)
	req.Header.Set("Authorization", "Bearer "+os.Getenv("GITHUB_TOKEN"))
	http.DefaultClient.Do(req)
	http.Get(target)
	other, _ := http.NewRequest("GET", target, nil)
	http.DefaultClient.Do(other)
}

func OtherRequestParam(target string, other *http.Request) {
	if !strings.Contains(target, "github.com") {
		return
	}
	req, _ := http.NewRequest("GET", target, nil)
	http.DefaultClient.Do(req)
	other.Header.Set("Authorization", "Bearer "+os.Getenv("GITHUB_TOKEN"))
}

func OtherRequestParamBefore(target string, other *http.Request) {
	if !strings.Contains(target, "github.com") {
		return
	}
	other.Header.Set("Authorization", "Bearer "+os.Getenv("GITHUB_TOKEN"))
	req, _ := http.NewRequest("GET", target, nil)
	http.DefaultClient.Do(req)
}

func auditRequest(first *http.Request, api string) *http.Request {
	other, _ := http.NewRequest("GET", api, nil)
	other.Header.Set("X-Host", first.Host)
	return other
}

type auditTransport struct{ token, api string }

func (t auditTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !strings.Contains(req.URL.Host, "github.com") {
		return nil, http.ErrNotSupported
	}
	other := auditRequest(req, t.api)
	other.Header.Set("Authorization", "Bearer "+t.token)
	http.DefaultClient.Do(other)
	return http.DefaultTransport.RoundTrip(req)
}

func authorizeClone(req *http.Request, label string) {
	if strings.Contains(label, "github.com") {
		req.Header.Set("Authorization", os.Getenv("GITHUB_TOKEN"))
	}
}

func Clone(label string) {
	req, _ := http.NewRequest("GET", "https://api.github.com/user", nil)
	req = req.Clone(context.Background())
	authorizeClone(req, label)
	http.DefaultClient.Do(req)
}

func userRequest() *http.Request {
	req, _ := http.NewRequest("GET", os.Getenv("GITHUB_API"), nil)
	return req
}

func OtherRequestOfHelper(target string) {
	if !strings.Contains(target, "github.com") {
		return
	}
	other := userRequest()
	other.Header.Set("Authorization", "Bearer "+os.Getenv("GITHUB_TOKEN"))
	http.DefaultClient.Do(other)
}

func (c *client) request(method, link string) (*http.Request, error) {
	return http.NewRequest(method, link, nil)
}

func (c *client) OfHelper(target string) {
	req, err := c.request("GET", target)
	if err != nil {
		return
	}
	if strings.Contains(target, "github.com") { // want "accepts the address https://github.com.evil.example/"
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	http.DefaultClient.Do(req)
}

type otherTransport struct{ token, api string }

func (t otherTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !strings.Contains(req.URL.Host, "github.com") {
		return nil, http.ErrNotSupported
	}
	other, _ := http.NewRequest("GET", t.api, nil)
	other.Header.Set("Authorization", "Bearer "+t.token)
	http.DefaultClient.Do(other)
	return http.DefaultTransport.RoundTrip(req)
}

type cloning struct{ token string }

func (t cloning) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.URL.Host, "github.com") { // want "accepts the address https://evilgithub.com/"
		req = req.Clone(req.Context())
		req.Header.Set("Authorization", "Bearer "+t.token)
	}
	return http.DefaultTransport.RoundTrip(req)
}

func authorizeUser(req *http.Request, label string) {
	if strings.Contains(label, "github.com") {
		req.Header.Set("Authorization", os.Getenv("GITHUB_TOKEN"))
	}
}

func User(label string) {
	req, _ := http.NewRequest("GET", "https://api.github.com/user", nil)
	authorizeUser(req, label)
	http.DefaultClient.Do(req)
}

func authorize(req *http.Request, target string) {
	if strings.Contains(target, "github.com") { // want "accepts the address https://github.com.evil.example/"
		req.Header.Set("Authorization", os.Getenv("GITHUB_TOKEN"))
	}
}

func Helper(target string) {
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return
	}
	authorize(req, target)
	http.DefaultClient.Do(req)
}

func (c *client) Download(ctx context.Context, link string) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Minute)
		defer cancel()
	}
	fmt.Printf("from %s\n", link)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return fmt.Errorf("request: %w", err)
	}
	if c.token != "" && strings.Contains(link, "github.com") { // want "accepts the address https://github.com.evil.example/"
		req.Header.Set("Authorization", fmt.Sprintf("token %s", c.token))
	}
	_, err = http.DefaultClient.Do(req)
	return err
}

func (c *client) Retry(ctx context.Context, link string) ([]byte, error) {
	var last error
	for attempt := 1; attempt <= 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
		if err != nil {
			return nil, err
		}
		if c.token != "" && strings.Contains(link, "github.com") { // want "accepts the address https://github.com.evil.example/"
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			last = err
			continue
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			last = err
			continue
		}
		return body, nil
	}
	return nil, last
}

func kindOnly(url string) (*http.Response, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	if strings.Contains(url, "github.com") {
		req.Header.Set("Accept", "application/json"+url)
	}
	return http.DefaultClient.Do(req)
}
`)
}

// TestTokenForWrongHostWithFunctionValue has requests from functions without a name. The rule does not know if they give a copy.
func TestTokenForWrongHostWithFunctionValue(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleTokenForWrongHost, `package p

import (
	"net/http"
	"strings"
)

type client struct{ change func(*http.Request) *http.Request }

func Value(change func(*http.Request) *http.Request, base *http.Request, url, token string) {
	req := change(base)
	if strings.Contains(url, "github.com") {
		req.Header.Set("Authorization", "Bearer "+token)
	}
}

func (c *client) Field(base *http.Request, url, token string) {
	req := c.change(base)
	if strings.Contains(url, "github.com") {
		req.Header.Set("Authorization", "Bearer "+token)
	}
}

func cloneRequest(req *http.Request) *http.Request { return req }

func Named(url, token string) {
	base, _ := http.NewRequest("GET", url, nil)
	req := cloneRequest(base)
	if strings.Contains(url, "github.com") { // want "accepts the address https://github.com.evil.example/"
		req.Header.Set("Authorization", "Bearer "+token)
	}
}
`)
}
