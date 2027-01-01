package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestRequestSizedMemory(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestSizedMemory, `package p

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

type item struct{ ID int }

func direct(r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	_ = make([]item, 0, limit) // want "the number that Atoi gives is the size of new memory, and no code limits it"
}

func withDefault(db *sql.DB, r *http.Request) {
	limit := 20
	if text := r.URL.Query().Get("limit"); text != "" {
		if n, err := strconv.Atoi(text); err == nil && n > 0 {
			limit = n
		}
	}
	if limit <= 0 {
		limit = 1
	}
	rows, err := db.Query("SELECT id FROM items LIMIT $1", limit+1)
	if err != nil {
		return
	}
	defer rows.Close()
	_ = make([]item, 0, limit+1) // want "the number that Atoi gives is the size of new memory"
}

func permitted(w http.ResponseWriter, r *http.Request) {
	days, err := strconv.Atoi(r.FormValue("days"))
	if err != nil || days != 7 && days != 30 {
		return
	}
	_ = make([]item, days)
	other, _ := strconv.Atoi(r.FormValue("other"))
	if other != 7 && other != 90 {
		other = 30
	}
	_ = make([]item, other)
	zero, _ := strconv.Atoi(r.FormValue("zero"))
	if zero == 0 {
		zero = 10
	}
	_ = make([]item, zero) // want "the number that Atoi gives is the size of new memory"
}

var allowed = map[int]bool{10: true, 25: true}

func inList(r *http.Request, validate func(int) bool) {
	a, _ := strconv.Atoi(r.FormValue("a"))
	if !slices.Contains([]int{10, 25}, a) {
		return
	}
	_ = make([]item, a)
	b, _ := strconv.Atoi(r.FormValue("b"))
	if !allowed[b] {
		return
	}
	_ = make([]item, b)
	c, _ := strconv.Atoi(r.FormValue("c"))
	if !validate(c) {
		return
	}
	_ = make([]item, c)
}

func parseText(text string) int {
	n, _ := strconv.Atoi(text)
	return n
}

func examinedText(r *http.Request) {
	a := r.FormValue("a")
	if a != "10" && a != "20" {
		return
	}
	_ = make([]item, parseText(a))
	b := r.FormValue("b")
	if len(b) > 3 {
		return
	}
	n, _ := strconv.Atoi(b)
	_ = make([]item, n)
	_ = make([]item, parseText(b))
	c := r.FormValue("c")
	if len(c) == 0 {
		return
	}
	_ = make([]item, parseText(c)) // want "the number that parseText gives is the size of new memory"
}

func ofDatabase(dsn string) {
	params, _ := url.ParseQuery(dsn)
	size, _ := strconv.Atoi(params.Get("cache"))
	_ = make([]item, size)
	u, _ := url.Parse(dsn)
	other, _ := strconv.Atoi(u.Query().Get("cache"))
	_ = make([]item, other)
}

func ofValues(query url.Values) {
	size, _ := strconv.Atoi(query.Get("size"))
	_ = make([]item, size) // want "the number that Atoi gives is the size of new memory"
}

func inClosure(r *http.Request, run func(func())) {
	var in input
	json.NewDecoder(r.Body).Decode(&in)
	if in.Count > 100 {
		return
	}
	run(func() {
		_ = make([]item, in.Count)
	})
}

func inClosureWithoutLimit(r *http.Request, run func(func())) {
	var in input
	json.NewDecoder(r.Body).Decode(&in)
	run(func() {
		_ = make([]item, in.Count) // want "the field Count of the request is the size of new memory"
	})
}

func others(r *http.Request) {
	n, _ := strconv.ParseInt(r.FormValue("n"), 10, 64)
	_ = make(map[int]item, n)               // want "the number that ParseInt gives"
	_ = strings.Repeat("a", int(n)*2)       // want "the number that ParseInt gives"
	small, _ := strconv.ParseInt(r.FormValue("n"), 10, 32)
	_ = make([]byte, small)
}

type input struct {
	Count int
	Size  int `+"`validate:\"max=100\"`"+`
	Limit int
}

func fields(r *http.Request) {
	var in input
	json.NewDecoder(r.Body).Decode(&in)
	_ = make([]byte, in.Count) // want "the field Count of the request is the size of new memory"
	_ = make([]byte, in.Size)
	if in.Limit > 100 {
		return
	}
	_ = make([]byte, in.Limit)
}

func queryInt(r *http.Request, name string, other int) int {
	n, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil {
		return other
	}
	return n
}

func parse(text string, other int) int {
	if text == "" {
		return other
	}
	if n, err := strconv.Atoi(strings.TrimSpace(text)); err == nil && n > 0 {
		return n
	}
	return other
}

func parseSmall(text string) int {
	n, _ := strconv.Atoi(text)
	if n > 100 {
		return 100
	}
	return n
}

func byText(r *http.Request, items []item) {
	limit := parse(r.FormValue("a"), 20)
	list := make([]item, 0, limit) // want "the number that parse gives is the size of new memory"
	for _, i := range items {
		if len(list) >= limit {
			break
		}
		list = append(list, i)
	}
	_ = make([]item, parseSmall(r.FormValue("b")))
	_ = make([]item, parse("20", 10))
}

func smallInt(r *http.Request, name string) int {
	n, _ := strconv.Atoi(r.URL.Query().Get(name))
	return min(n, 100)
}

func list(limit int) []item { return make([]item, 0, limit) }

func careful(limit int) []item {
	if limit > 100 {
		limit = 100
	}
	return make([]item, 0, limit)
}

type store struct{}

func (*store) list(name string, limit int) []item { return list(limit) }

type lister interface {
	list(name string, limit int) []item
}

func byFunction(r *http.Request, s *store, l lister) {
	_ = make([]item, queryInt(r, "a", 10)) // want "the number that queryInt gives is the size of new memory"
	_ = make([]item, smallInt(r, "b"))
	list(queryInt(r, "c", 10))       // want "list uses the number that queryInt gives as the size of new memory at p.go:"
	s.list("x", queryInt(r, "d", 1)) // want "list uses the number that queryInt gives as the size of new memory at p.go:"
	l.list("x", queryInt(r, "e", 1)) // want "list uses the number that queryInt gives as the size of new memory at p.go:"
	careful(queryInt(r, "f", 10))
}

func limited(r *http.Request, items []item) {
	a, _ := strconv.Atoi(r.FormValue("a"))
	if a > 100 {
		a = 100
	}
	_ = make([]item, a)
	b, _ := strconv.Atoi(r.FormValue("b"))
	_ = make([]item, min(b, 100))
	c, _ := strconv.Atoi(r.FormValue("c"))
	if c < 1 || c > len(items) {
		return
	}
	_ = make([]item, c)
	d, _ := strconv.Atoi(r.FormValue("d"))
	if check(d) != nil {
		return
	}
	_ = make([]item, d)
	e, _ := strconv.Atoi(r.FormValue("e"))
	_ = items[:e]
	_ = make([]item, e)
}

func check(n int) error {
	if n > 100 {
		return errors.New("too large")
	}
	return nil
}
`)
}

func TestRequestSizedMemoryFromLiteral(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRequestSizedMemory, `package p

import (
	"net/http"
	"strconv"
)

func Handle(w http.ResponseWriter, r *http.Request) {
	limit := func(r *http.Request) int {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		return n
	}
	_ = make([]int, 0, limit(r)) // want "the number that the function literal gives is the size of new memory"
}
`)
}
