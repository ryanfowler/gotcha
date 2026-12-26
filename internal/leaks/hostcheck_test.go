package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

const hostChecks = `package p

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

func contains(w http.ResponseWriter, r *http.Request) {
	link := r.FormValue("url")
	if !strings.Contains(link, "youtube.com") { // want "Contains with .youtube.com. accepts the address https://youtube.com.evil.example/"
		return
	}
	http.Get(link)
}

func prefix(w http.ResponseWriter, r *http.Request) {
	link := r.FormValue("url")
	if strings.HasPrefix(link, "https://example.com") { // want "accepts the address https://example.com.evil.example/"
		http.Get(link)
	}
}

func prefixWithSlash(w http.ResponseWriter, r *http.Request) {
	link := r.FormValue("url")
	if strings.HasPrefix(link, "https://example.com/") {
		http.Get(link)
	}
}

func path(w http.ResponseWriter, r *http.Request) {
	link := r.FormValue("url")
	if strings.HasPrefix(link, "https://") && strings.Contains(link, "example.com/videos/") { // want "accepts the address https://evil.example/example.com/videos/, and the text is not in the host"
		http.Get(link)
	}
}

func host(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(r.URL.Query().Get("url"))
	if err != nil || !strings.HasSuffix(u.Hostname(), "example.com") { // want "accepts the address https://evilexample.com/"
		return
	}
	req, _ := http.NewRequest("GET", u.String(), nil)
	http.DefaultClient.Do(req)
}

func subdomain(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(r.URL.Query().Get("url"))
	if err != nil || u.Host != "example.com" && !strings.HasSuffix(u.Host, ".example.com") {
		return
	}
	http.Get(u.String())
}

func body(w http.ResponseWriter, r *http.Request) {
	var in struct{ URL string }
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		return
	}
	if in.URL == "" || !strings.Contains(in.URL, "github.com") { // want "accepts the address https://github.com.evil.example/"
		return
	}
	http.Get(in.URL)
}

var hosts = []string{"img.example.com", "cdn.example.com"}

func list(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(r.FormValue("url"))
	if err != nil {
		return
	}
	allowed := false
	for _, host := range hosts {
		if strings.Contains(u.Host, host) { // want "with .img.example.com. accepts the address https://img.example.com.evil.example/"
			allowed = true
			break
		}
	}
	if allowed {
		http.Get(u.String())
	}
}

func fullList(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(r.FormValue("url"))
	if err != nil {
		return
	}
	for _, host := range []string{"example.com", "example.org"} {
		if u.Host == host || strings.HasSuffix(u.Host, "."+host) {
			http.Get(u.String())
			return
		}
	}
}

func suffixList(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(r.FormValue("url"))
	if err != nil {
		return
	}
	for _, host := range []string{"example.com", "example.org"} {
		if strings.HasSuffix(u.Host, host) { // want "accepts the address https://evilexample.com/"
			http.Get(u.String())
			return
		}
	}
}

var changing = []string{"example.com"}

func setHosts(list []string) { changing = list }

func changingList(w http.ResponseWriter, r *http.Request) {
	link := r.FormValue("url")
	for _, host := range changing {
		if strings.Contains(link, host) {
			http.Get(link)
		}
	}
}

var mutated = []string{"example.com"}

func init() { mutated[0] = "example.com/" }

func changedLocalList(w http.ResponseWriter, r *http.Request) {
	link := r.FormValue("url")
	hosts := []string{"example.com"}
	hosts[0] = "example.com/"
	for _, host := range hosts {
		if strings.HasPrefix(link, "https://"+host) {
			http.Get(link)
		}
	}
}

func localList(w http.ResponseWriter, r *http.Request) {
	link := r.FormValue("url")
	hosts := []string{"example.com"}
	for _, host := range hosts {
		if strings.HasPrefix(link, "https://"+host) { // want "accepts the address https://example.com.evil.example/"
			http.Get(link)
		}
	}
}

func mutatedList(w http.ResponseWriter, r *http.Request) {
	link := r.FormValue("url")
	for _, host := range mutated {
		if strings.HasPrefix(link, "https://"+host) {
			http.Get(link)
		}
	}
}

func wrongPort(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(strings.TrimSuffix(r.FormValue("url"), "/"), "example.com:abc") {
		http.NewRequest("GET", "https://safe.example.com/", nil)
	}
}

func kind(w http.ResponseWriter, r *http.Request) {
	link := r.FormValue("url")
	if strings.Contains(link, "youtube.com") {
		w.Write([]byte("video"))
	}
	http.Get(link)
}

func extension(w http.ResponseWriter, r *http.Request) {
	if link := r.FormValue("url"); strings.Contains(link, "index.html") || strings.Contains(link, ".jpg") {
		http.Get(link)
	}
}

func ownHost(w http.ResponseWriter, r *http.Request) {
	if link := r.FormValue("url"); strings.Contains(link, "example.com") {
		http.Get("https://proxy.example.com/?url=" + url.QueryEscape(link))
	}
}
`

func TestWeakHostCheck(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleWeakHostCheck, hostChecks)
}

func TestWeakRedirectCheckOfHost(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleWeakRedirectCheck, `package p

import (
	"net/http"
	"strings"
)

func login(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "https://example.com") { // want "accepts the address https://example.com.evil.example/"
		next = "https://example.com/"
	}
	http.Redirect(w, r, next, http.StatusFound)
}
`)
}
