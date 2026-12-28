package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// A loop that makes a text two times as long in each step must not use all the memory.
func TestLongText(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleWeakRedirectCheck, `package p

import (
	"net/http"
	"strings"
)

func Doubled(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		next = "/"
	}
	for len(next) < int(r.ContentLength) {
		next = next + next
	}
	http.Redirect(w, r, next, http.StatusFound)
}

func isLocal(next string, steps int) bool {
	path := next
	for i := 0; i < steps; i++ {
		path += path
	}
	return strings.HasSuffix(path, "/home")
}

func DoubledInput(w http.ResponseWriter, r *http.Request) {
	if next := r.FormValue("next"); isLocal(next, int(r.ContentLength)) {
		http.Redirect(w, r, next, http.StatusFound)
	}
}

func Line(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		next = "/"
	}
	line := "-"
	for len(line) < int(r.ContentLength) {
		line = strings.ReplaceAll(line, "-", "----")
	}
	println(line)
	http.Redirect(w, r, next, http.StatusFound) // want "accepts /.evil.example"
}
`)
}
