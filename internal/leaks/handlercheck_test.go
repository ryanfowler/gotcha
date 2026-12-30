package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestTextExaminedAroundTheHandler(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleRequestInPath, map[string]string{"p/p.go": `package p

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
)

const root = "/srv/files"

func around(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if name := r.PathValue("known"); !slices.Contains(os.Args, name) {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}
func GoodAround(w http.ResponseWriter, r *http.Request) { os.Open(filepath.Join(root, r.PathValue("known"))) }
func BadSecond(w http.ResponseWriter, r *http.Request) {
	os.Remove(filepath.Join(root, r.PathValue("known"), r.FormValue("name")+".txt")) // want "the path contains the text that FormValue gives"
}
func BadAround(w http.ResponseWriter, r *http.Request) {
	os.Open(filepath.Join(root, r.PathValue("other"))) // want "the path contains the text that PathValue gives"
}

// These functions do not decide with the text whether the next handler runs.
func logs(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if os.Getenv("DEBUG") != "" {
			fmt.Println(r.PathValue("logged"))
		}
		if len(r.PathValue("large")) > 20 && !slices.Contains(os.Args, r.PathValue("large")) {
			next(w, r)
		} else {
			next(w, r)
		}
	}
}
func BadLogged(w http.ResponseWriter, r *http.Request) {
	os.Open(filepath.Join(root, r.PathValue("logged"))) // want "the path contains the text that PathValue gives"
	os.Open(filepath.Join(root, r.PathValue("large"))) // want "the path contains the text that PathValue gives"
}
func rows(w http.ResponseWriter, r *http.Request, found *sql.Rows) {
	if !slices.Contains(os.Args, r.PathValue("row")) {
		return
	}
	for found.Next() {
	}
}
func BadRow(w http.ResponseWriter, r *http.Request) {
	os.Open(filepath.Join(root, r.PathValue("row"))) // want "the path contains the text that PathValue gives"
}
func knownKey(key string, next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !slices.Contains(os.Args, r.PathValue(key)) {
			return
		}
		next.ServeHTTP(w, r)
	}
}
func BadKey(w http.ResponseWriter, r *http.Request, key string) {
	os.Open(filepath.Join(root, r.PathValue(key))) // want "the path contains the text that PathValue gives"
}

type checked struct{ next, missing http.HandlerFunc }

func (c checked) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !slices.Contains(os.Args, r.PathValue("found")) {
		c.missing(w, r)
		return
	}
	c.next.ServeHTTP(w, r)
}
func GoodFoundAround(w http.ResponseWriter, r *http.Request) { os.Open(filepath.Join(root, r.PathValue("found"))) }
`}, "p")
}
