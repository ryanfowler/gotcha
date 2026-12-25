package leaks_test

import (
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestLostResult(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/rs/zerolog/zerolog.go": `package zerolog

type Event struct{}

func (e *Event) Err(error) *Event           { return e }
func (e *Event) Str(key, val string) *Event { return e }
func (e *Event) Msg(string)                 {}
func (e *Event) Enabled() bool              { return true }

type Logger struct{}

func (l *Logger) Error() *Event { return &Event{} }
`,
		"github.com/Masterminds/squirrel/squirrel.go": `package squirrel

type SelectBuilder struct{ n int }

func (b SelectBuilder) Where(s string) SelectBuilder { return b }
func (b SelectBuilder) Exec() error                  { return nil }
`,
		"p/p.go": `package p

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Masterminds/squirrel"
	"github.com/rs/zerolog"
)

func BadRequest(ctx context.Context, req *http.Request) {
	req.WithContext(ctx) // want "no code uses the result of WithContext: it gives a new request and does not change the old one"
	http.DefaultClient.Do(req)
}

func BadURLQuery(u *url.URL) string {
	u.Query().Set("page", "2") // want "only this map changes"
	return u.String()
}

func BadQueryVariable(req *http.Request, key string) (*http.Response, error) {
	q := req.URL.Query()
	q.Add("key", key) // want "assign the result of its method Encode to the field RawQuery"
	q.Set("page", "2")
	return http.DefaultClient.Do(req)
}

func BadLimit(w http.ResponseWriter, req *http.Request) {
	http.MaxBytesReader(w, req.Body, 1024) // want "so the body has no limit"
	req.URL.ResolveReference(req.URL) // want "it gives a new URL"
	req.URL.JoinPath("items") // want "it gives a new URL and does not change the old one"
}

func GoodURLQuery(req *http.Request, key string) {
	q := req.URL.Query()
	q.Add("key", key)
	req.URL.RawQuery = q.Encode()
}

func GoodQueryRead(req *http.Request) url.Values {
	q := req.URL.Query()
	q.Del("token")
	return q
}

func BadQueryMap(u *url.URL) {
	u.Query()["page"] = []string{"2"} // want "only this map changes"
}

func BadTime(t time.Time) time.Time {
	t.Add(time.Hour) // want "no code uses the result of Add"
	return t
}

func BadText(s string) string {
	strings.TrimSpace(s) // want "no code uses the result of TrimSpace"
	return s
}

func BadSort(list []int) {
	sort.Reverse(sort.IntSlice(list)) // want "it gives a new order and does not sort"
}

func BadError(n int) error {
	if n < 0 {
		errors.New("negative") // want "it only makes an error"
	}
	return nil
}

func BadLogger(l *slog.Logger) {
	l.With("a", 1) // want "it gives a new logger"
	l.Info("x")
}

func BadEvent(l *zerolog.Logger, err error) {
	l.Error().Err(err)            // want "no code uses the result of Err: it only makes a log event and does not write it"
	l.Error().Str("a", "b").Msg("x")
	l.Error().Enabled()
}

func BadQuery(b squirrel.SelectBuilder, name string) error {
	if name != "" {
		b.Where("name = ?") // want "it gives a new query and does not change the old one"
	}
	b.Exec()
	return b.Exec()
}

func BadAppend(list []int, n int) {
	list = append(list, n) // want "no code reads the slice with the new elements after this"
}

func BadCollect(in []func() error) {
	var errs []error
	for _, f := range in {
		if err := f(); err != nil {
			errs = append(errs, err) // want "no code reads the slice"
		}
	}
}

func BadMapList(names []string) map[string][]string {
	all := map[string][]string{}
	for _, name := range names {
		if list, ok := all[name[:1]]; ok {
			list = append(list, name) // want "the elements are lost"
		} else {
			all[name[:1]] = []string{name}
		}
	}
	return all
}

func (b *box) BadField(n int) {
	list := b.list
	list = append(list, n) // want "the elements are lost"
}

func BadOtherBlank(items, unused []string) {
	_ = unused
	items = append(items, "lost") // want "the elements are lost"
}

func GoodKnown(in []func() error) {
	var errs []error
	for _, f := range in {
		errs = append(errs, f())
	}
	_ = errs
}

func GoodRequest(ctx context.Context, req *http.Request) *http.Request {
	req = req.WithContext(ctx)
	return req
}

func GoodUnused(s string) string {
	name := s
	s = strings.ToLower(s)
	return name
}

func _() {
	strings.TrimSpace("keep the import")
}

func GoodEvent(l *zerolog.Logger, e *zerolog.Event, err error) {
	e.Str("a", "b")
	event := l.Error()
	event.Err(err)
	event.Msg("x")
}

func GoodDeadList(in []int) {
	var out []int
	for _, x := range in {
		out = append(out, x)
	}
}

func GoodBlank(list []int, in []int) {
	_ = append(list, in...)
}

func GoodDelete(list []int, i int) {
	_ = append(list[:i], list[i+1:]...)
}

func GoodAppend(in []int) int {
	var out []int
	for _, x := range in {
		out = append(out, x)
	}
	return len(out)
}

func GoodDouble(list []int) []int {
	list = append(list, list...)
	return list
}

func GoodCaptured() func() []int {
	var out []int
	add := func(n int) { out = append(out, n) }
	add(1)
	return func() []int { return out }
}

type box struct{ list []int }

func (b *box) GoodField(n int) { b.list = append(b.list, n) }
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleLostResult: true}}), "p")
}

// TestLostResultManyBranches checks that the time of the analysis does not double with each branch.
func TestLostResultManyBranches(t *testing.T) {
	t.Parallel()
	branches := strings.Repeat("\tif next() {\n\t\tlist = append(list, 1)\n\t}\n", 60)
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": "package p\n\nfunc Good(next func() bool) {\n\tvar list []int\n" + branches + "}\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleLostResult: true}}), "p")
}
