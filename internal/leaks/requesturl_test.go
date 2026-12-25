package leaks_test

import (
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
