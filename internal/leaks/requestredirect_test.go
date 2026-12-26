package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRequestInRedirect(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestInRedirect, `package p

import (
	"net/http"
	"net/url"
	"strings"
)

func Bad(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if next != "" {
		http.Redirect(w, r, next, http.StatusFound) // want "the address of the redirect is the text that Get gives"
		return
	}
	http.Redirect(w, r, r.FormValue("url"), http.StatusFound) // want "the address of the redirect is the text that FormValue gives"
	http.Redirect(w, r, strings.TrimSpace(r.FormValue("trimmed")), http.StatusFound) // want "the address of the redirect is the text that FormValue gives"
}

func SaveGET(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" {
		http.Redirect(w, r, r.FormValue("next5"), http.StatusFound) // the text comes from a form
		return
	}
	if r.Method != http.MethodPost {
		http.Redirect(w, r, r.FormValue("next6"), http.StatusFound) // want "the text that FormValue gives"
		return
	}
	http.Redirect(w, r, r.FormValue("next7"), http.StatusFound)
}

func SavePOST(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.FormValue("next8"), http.StatusFound)
	http.Redirect(w, r, r.PostFormValue("next9"), http.StatusFound)
	http.Redirect(w, r, r.URL.Query().Get("next10"), http.StatusFound) // want "the text that Get gives"
}

func VulnerableRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.URL.Query().Get("next11"), http.StatusFound) // an example of a mistake
}

func viewPost(w http.ResponseWriter, r *http.Request) {
	if r.Host == "POST" {
		http.Redirect(w, r, r.FormValue("next12"), http.StatusFound) // want "the text that FormValue gives"
	}
	http.Redirect(w, r, r.FormValue("next13"), http.StatusFound) // want "the text that FormValue gives"
}

func safe(next string) string { return "/" }

func Good(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/login?next="+r.FormValue("next1"), http.StatusFound)
	http.Redirect(w, r, strings.TrimSpace("/users/"+r.FormValue("id")), http.StatusFound)
	http.Redirect(w, r, strings.TrimSpace("https://example.com/"+r.FormValue("path")), http.StatusFound)
	http.Redirect(w, r, safe(r.FormValue("next2")), http.StatusFound)
	target := "/home"
	if r.FormValue("page") != "" {
		target = "/pages/" + r.FormValue("next4")
	}
	http.Redirect(w, r, target, http.StatusFound)
	next := r.FormValue("next3")
	if !strings.HasPrefix(next, "/") {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusFound)

	next = r.FormValue("next4")
	u, err := url.Parse(next)
	if err != nil || u.Host != "" {
		return
	}
	http.Redirect(w, r, next, http.StatusFound)
}
`)
}
