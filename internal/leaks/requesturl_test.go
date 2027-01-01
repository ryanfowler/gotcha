package leaks_test

import (
	"net/url"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRequestInURL(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestInURL, `package p

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
)

func Bad(w http.ResponseWriter, r *http.Request, client *http.Client) {
	target := r.URL.Query().Get("url")
	if target == "" {
		return
	}
	log.Printf("get %s", target)
	http.Get(target)                                                // want "the address contains the text that Get gives"
	client.Head("http://" + r.FormValue("host") + "/status")        // want "the address contains the text that FormValue gives"
	http.Get(fmt.Sprintf("https://%s:8080/", r.FormValue("name")))  // want "the address contains the text that FormValue gives"
	http.NewRequest("GET", strings.TrimSpace(r.FormValue("a")), nil) // want "the address contains the text that FormValue gives"
	http.NewRequestWithContext(context.Background(), "GET", r.FormValue("b"), nil) // want "the address contains the text that FormValue gives"
}

func Good(w http.ResponseWriter, r *http.Request, base string) {
	http.Get("https://example.com/search?q=" + r.FormValue("q"))
	http.Get("http://https://" + r.FormValue("host"))
	http.Get(base + r.FormValue("path"))
	http.NewRequest(r.FormValue("method"), "https://example.com/", nil)

	target := r.FormValue("url")
	u, err := url.Parse(target)
	if err != nil || u.Host != "example.com" {
		return
	}
	http.Get(target)

	other := r.FormValue("other")
	if !strings.HasPrefix(other, "https://example.com/") {
		return
	}
	http.Get(other)
}
`)
}

func TestRequestInURLThroughFunctions(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleRequestInURL, map[string]string{
		"example.com/app/safe/safe.go": `package safe

import (
	"net"
	"net/http"
	"net/url"
	"syscall"
	"time"
)

func check(_, address string, _ syscall.RawConn) error { return nil }

func NewClient() *http.Client {
	dialer := &net.Dialer{Timeout: time.Second, Control: check}
	return &http.Client{Transport: &http.Transport{DialContext: dialer.DialContext}}
}

func Fetch(client *http.Client, address string) error {
	_, err := client.Get(address)
	return err
}

func FetchURL(u *url.URL) error {
	_, err := http.Get(u.String())
	return err
}
`,
		"p/p.go": `package p

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"example.com/app/safe"
)

type input struct {
	URL, Host string
	Port      int
}

type api struct {
	base   string
	client *http.Client
}

func newAPI(base string) *api {
	return &api{base: strings.TrimRight(base, "/"), client: &http.Client{Timeout: time.Second}}
}

func (a *api) get(path string) {
	req, _ := http.NewRequest("GET", a.base+path, nil)
	a.client.Do(req)
}

func fetch(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" || !u.IsAbs() {
		return errors.New("bad address")
	}
	_, err = http.Get(u.String())
	return err
}

func Bad(w http.ResponseWriter, r *http.Request, secure bool) {
	var in input
	json.NewDecoder(r.Body).Decode(&in)
	fetch(in.URL)                                              // want "fetch sends a request at p.go:44 to the field URL of the request"
	newAPI(in.URL).get("/status")                              // want "get sends a request at p.go:32 to the field URL"
	safe.Fetch(http.DefaultClient, in.URL)                     // want "Fetch sends a request at safe.go:19 to the field URL"
	http.Get(fmt.Sprintf("http://%s:%d/status", in.Host, in.Port)) // want "the address contains the field Host"
	scheme := "http"
	if secure {
		scheme = "https"
	}
	http.Get(scheme + "://" + in.Host)                         // want "the address contains the field Host"
	http.Get(fmt.Sprintf("%s://%s/", scheme, in.Host))         // want "the address contains the field Host"
	u, _ := url.Parse(in.URL)
	safe.FetchURL(u)                                           // want "FetchURL sends a request at safe.go:24"
	http.Get("https://" + in.Host + ".example.com/")           // want "the address contains the field Host"
}

func Loop(r *http.Request, n int) {
	prefix, other := "http://", ""
	for i := range n {
		if i > 2 {
			prefix = other
		}
		other = prefix
	}
	http.Get(prefix + r.FormValue("host"))
}

func Schemes(r *http.Request, scheme string, secure bool) {
	host := r.FormValue("host")
	http.Get(scheme + "://" + host)              // want "the address contains the text"
	http.Get(fmt.Sprintf("%s://%s", scheme, host)) // want "the address contains the text"
	http.Get(fmt.Sprintf("%s%s", "https://", host)) // want "the address contains the text"
	http.Get(fmt.Sprint("https://", host))       // want "the address contains the text"
	name := "http"
	if secure {
		name = "https"
	}
	http.Get(name + "://" + host) // want "the address contains the text"
	base := "https://example.com/?next=http"
	http.Get(base + "://" + host)
	http.Get(fmt.Sprintf("%s://%s", base, host))
	http.Get(fmt.Sprintf("%[2]s://%[1]s", host, "https://example.com/api"))
	http.Get(fmt.Sprint("https://example.com/", host))
	http.Get(scheme + "https://" + host)
}

func Doubled(r *http.Request, s string) {
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	s = s + s
	http.Get(s + "://" + r.FormValue("host"))
}

func Long(r *http.Request, a, b string) {
	http.Get("https://example.com/" + a + b + a + b + a + b + a + b + "https://" + r.FormValue("host"))
	http.Get("http" + "://" + r.FormValue("host") + a + b + a + b + a + b + a + b + a + b) // want "the address contains the text"
}

func Slash(r *http.Request) {
	link := r.FormValue("link")
	if strings.HasPrefix(link, "/") {
		http.Get(link) // fails, because the address has no scheme
	}
}

func OtherParts(r *http.Request, base string) {
	text := r.FormValue("text")
	http.Get("https://example.com/" + text)
	http.Get("https://example.com/?url=https://" + text)
	http.Get(fmt.Sprintf("https://example.com/%s?q=%s", text, text))
	http.Get(fmt.Sprintf("%s/%s", base, text))
	http.Get(strings.Join([]string{base, text}, "/"))
	http.Get("http://" + r.Host + "/status")
	http.Get("http://localhost" + r.URL.Path)
	u, _ := url.Parse(base)
	u.Path = text
	http.Get(u.String())
	v := &url.URL{Scheme: "https", Host: text + ".example.com"}
	http.Get(v.String())
	x, _ := url.Parse(text)
	x.Host = "example.com"
	http.Get(x.String())
}

func Prefix(r *http.Request) {
	link := r.FormValue("link")
	if !strings.HasPrefix(link, "http://") && !strings.HasPrefix(link, "https://") {
		return
	}
	http.Get(link) // want "the address contains the text that FormValue gives"
}

var hosts = []string{"example.com"}

func List(r *http.Request) {
	u, err := url.Parse(r.FormValue("link"))
	if err != nil || !slices.Contains(hosts, u.Host) {
		return
	}
	http.Get(u.String())
}

func Suffix(r *http.Request) {
	u, err := url.Parse(r.FormValue("link"))
	if err != nil || !strings.HasSuffix(u.Hostname(), ".example.com") {
		return
	}
	http.Get(u.String())
}

func SuffixOfText(r *http.Request) {
	link, host := strings.ToLower(r.FormValue("link")), r.FormValue("host")
	if strings.HasSuffix(link, ".example.com") {
		http.Get(link) // want "the address contains the text"
	}
	if strings.HasSuffix(host, ".example.com") { // evil.example/.example.com
		http.Get("https://" + host) // want "the address contains the text"
	}
	if u, err := url.Parse(link); err == nil && strings.HasSuffix(strings.ToLower(u.Host), ".example.com") {
		http.Get(link)
	}
	if name, _, err := net.SplitHostPort(host); err == nil && strings.HasSuffix(name, ".example.com") {
		http.Get("https://" + host)
	}
}

func DomainWithoutEnd(r *http.Request) {
	link := r.FormValue("link")
	if strings.HasPrefix(link, "https://example.com") { // https://example.com.evil.example
		http.Get(link) // want "the address contains the text"
	}
}

func OneOfTwo(r *http.Request, next bool) {
	scheme := "http"
	if next {
		scheme = "https://example.com/?next=http"
	}
	http.Get(scheme + "://" + r.FormValue("host")) // want "the address contains the text"
}

func Domain(r *http.Request) {
	link := r.FormValue("link")
	if !strings.HasPrefix(link, "https://example.com/") {
		return
	}
	http.Get(link)
}

func Part(r *http.Request) {
	link := r.FormValue("link")
	if strings.Contains(link, "example.com") { // also in the path
		http.Get(link) // want "the address contains the text that FormValue gives"
	}
}

func Address(r *http.Request) {
	u, err := url.Parse(r.FormValue("link"))
	if err != nil {
		return
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsPrivate() {
		return
	}
	http.Get(u.String())
}

func Forward(client *http.Client, sent *http.Request) {
	req, _ := http.NewRequest("DELETE", sent.URL.String(), nil)
	client.Do(req)
}
`,
		"q/q.go": `package q

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"example.com/app/safe"
)

func dial(ctx context.Context, network, address string) (net.Conn, error) { return nil, errors.New("refused") }

func ownDial(ctx context.Context, network, address string) (net.Conn, error) { return dial(ctx, network, address) }

type server struct{ client, plain *http.Client }

func newServer() *server {
	return &server{client: &http.Client{Transport: &http.Transport{DialContext: ownDial}}}
}

func (s *server) Field(r *http.Request) {
	req, _ := http.NewRequest("GET", r.FormValue("url"), nil)
	s.client.Do(req)
}

func (s *server) Plain(r *http.Request) {
	req, _ := http.NewRequest("GET", r.FormValue("url"), nil) // want "the address contains the text"
	s.plain.Do(req)
}

func transport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) { return dial(ctx, network, address) }
	return t
}

func Local(r *http.Request, remote bool) {
	client := &http.Client{Timeout: time.Second}
	if remote {
		client.Transport = transport()
	}
	client.Get(r.FormValue("url"))
}

func get(address string) error {
	client := &http.Client{Transport: transport()}
	_, err := client.Get(address)
	return err
}

func Called(r *http.Request) { get(r.FormValue("url")) }

func Proxy(r *http.Request, proxy *url.URL) {
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
	client.Get(r.FormValue("url"))
}

var shared = &http.Client{Transport: transport()}

func Shared(r *http.Request) { shared.Get(r.FormValue("url")) }

func Given(r *http.Request) { safe.Fetch(shared, r.FormValue("url")) }

func OtherPackage(r *http.Request) { safe.NewClient().Get(r.FormValue("url")) }

func Usual(r *http.Request) {
	client := &http.Client{Transport: &http.Transport{
		Proxy:       http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{Timeout: time.Second}).DialContext,
	}}
	client.Get(r.FormValue("url")) // want "the address contains the text"
}
`,
	}, "p", "q")
}

// TestEndOfHost shows that a constant text after a text of a client does not limit the host: the client sends the end of the host.
func TestEndOfHost(t *testing.T) {
	t.Parallel()
	for _, text := range []string{"evil.example/", "evil.example#", "evil.example?"} {
		if u, err := url.Parse("https://" + text + ".example.com/"); err != nil || u.Host != "evil.example" {
			t.Errorf("the host for %q is %v, with the error %v", text, u, err)
		}
	}
}

// TestCutURL has the functions that cut a constant part from a URL. They limit the host as HasPrefix and TrimPrefix do.
func TestCutURL(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestInURL, `package p

import (
	"net/http"
	"strings"
)

func Good(w http.ResponseWriter, r *http.Request) {
	target := r.FormValue("url")
	rest, ok := strings.CutPrefix(target, "https://example.com/")
	if !ok {
		return
	}
	http.Get(target)
	http.Get("https://example.com/" + rest)
}

func GoodName(w http.ResponseWriter, r *http.Request) {
	host, _ := strings.CutPrefix(r.FormValue("url"), "https://")
	if host != "example.com" {
		return
	}
	http.Get("https://" + host)
}

func BadOpenHost(w http.ResponseWriter, r *http.Request) {
	target := r.FormValue("url")
	if _, ok := strings.CutPrefix(target, "https://example.com"); !ok {
		return
	}
	http.Get(target) // want "the address contains the text that FormValue gives"
}

func BadScheme(w http.ResponseWriter, r *http.Request) {
	host, ok := strings.CutPrefix(r.FormValue("url"), "https://")
	if !ok {
		return
	}
	http.Get("https://" + host) // want "the address contains the text that FormValue gives"
}

func BadSuffix(w http.ResponseWriter, r *http.Request) {
	target, _ := strings.CutSuffix(r.FormValue("url"), "/")
	http.Get(target + "/status") // want "the address contains the text that FormValue gives"
}

func BadOtherPrefix(w http.ResponseWriter, r *http.Request) {
	target := r.FormValue("url")
	if _, ok := strings.CutPrefix(target, "https://example.com/"); ok {
		return
	}
	http.Get(target) // want "the address contains the text that FormValue gives"
}
`)
}
