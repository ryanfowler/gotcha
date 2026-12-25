package ui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestDiff(t *testing.T) {
	const text = "one\ntwo\nthree\nfour\nfive"
	edit := func(old, new string) report.TextEdit {
		start := strings.Index(text, old)
		return report.TextEdit{Start: start, End: start + len(old), NewText: new}
	}
	for name, test := range map[string]struct {
		edits []report.TextEdit
		want  []Hunk
	}{
		"part of a line": {
			[]report.TextEdit{edit("wo", "WO")},
			[]Hunk{{OldLine: 2, NewLine: 2, Before: []string{"two"}, After: []string{"tWO"}}},
		},
		"new line before a line": {
			[]report.TextEdit{edit("", "zero\n")},
			[]Hunk{{OldLine: 1, NewLine: 1, Before: []string{}, After: []string{"zero"}}},
		},
		"removed line": {
			[]report.TextEdit{edit("two\n", "")},
			[]Hunk{{OldLine: 2, NewLine: 2, Before: []string{"two"}, After: []string{}}},
		},
		"two edits of one line, not in order": {
			[]report.TextEdit{edit("ree", "REE"), edit("h", "H")},
			[]Hunk{{OldLine: 3, NewLine: 3, Before: []string{"three"}, After: []string{"tHREE"}}},
		},
		"the first edit moves the lines of the second": {
			[]report.TextEdit{edit("one", "a\nb\nc"), edit("five", "5")},
			[]Hunk{
				{OldLine: 1, NewLine: 1, Before: []string{"one"}, After: []string{"a", "b", "c"}},
				{OldLine: 5, NewLine: 7, Before: []string{"five"}, After: []string{"5"}},
			},
		},
		"no change": {[]report.TextEdit{edit("two", "two")}, nil},
	} {
		got, err := diff(text, test.edits)
		if err != nil || fmt.Sprint(got) != fmt.Sprint(test.want) {
			t.Errorf("%s: got %+v, error %v; want %+v", name, got, err, test.want)
		}
	}
	for name, edits := range map[string][]report.TextEdit{
		"overlap":                    {{Start: 0, End: 4}, {Start: 2, End: 6}},
		"two insertions at one spot": {{Start: 2, End: 2, NewText: "a"}, {Start: 2, End: 2, NewText: "b"}},
		"after the end":              {{Start: 0, End: len(text) + 1}},
		"negative":                   {{Start: -1, End: 2}},
		"end before start":           {{Start: 3, End: 2}},
	} {
		if got, err := diff(text, edits); err == nil {
			t.Errorf("%s: got %+v, want an error", name, got)
		}
	}
}

// TestFix checks the preview endpoint: it obeys the restrictions of the source
// endpoint, and it does not change a file.
func TestFix(t *testing.T) {
	root := project(t)
	file := filepath.Join(root, "pkg", "a.go")
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	fix := func(file string, end int) report.SuggestedFix {
		return report.SuggestedFix{Message: "change it", Edits: []report.TextEdit{{File: file, End: end, NewText: "// new"}}}
	}
	ts := serve(t, report.NewReport([]report.Finding{{}, {Fixes: []report.SuggestedFix{
		fix(file, len("// line 1")),
		fix(filepath.Join(filepath.Dir(root), "secret.go"), 0),
		fix(filepath.Join(root, ".env"), 0),
		fix(file, 1<<20),
		fix(filepath.Join(root, "pkg", "none.go"), 0),
	}}}, nil, root))

	status, _, body := get(t, ts.URL+"/api/fix?finding=1&fix=0")
	var got []Hunk
	if err := json.Unmarshal([]byte(body), &got); err != nil || status != http.StatusOK {
		t.Fatalf("status %d, error %v: %s", status, err, body)
	}
	want := []Hunk{{File: "pkg/a.go", OldLine: 1, NewLine: 1, Before: []string{"// line 1"}, After: []string{"// new"}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if after, _ := os.ReadFile(file); string(after) != string(before) {
		t.Error("the preview changed the file")
	}

	for query, want := range map[string]int{
		"finding=1&fix=1":  http.StatusForbidden, // outside the root
		"finding=1&fix=2":  http.StatusForbidden, // not a Go file
		"finding=1&fix=3":  http.StatusNotFound,  // after the end of the file
		"finding=1&fix=4":  http.StatusNotFound,  // no such file
		"finding=1&fix=5":  http.StatusNotFound,
		"finding=0&fix=0":  http.StatusNotFound,
		"finding=2&fix=0":  http.StatusNotFound,
		"finding=-1&fix=0": http.StatusNotFound,
		"finding=1&fix=-1": http.StatusNotFound,
		"finding=1":        http.StatusBadRequest,
		"":                 http.StatusBadRequest,
	} {
		status, _, body := get(t, ts.URL+"/api/fix?"+query)
		if status != want {
			t.Errorf("%q: status = %d, want %d", query, status, want)
		}
		if strings.Contains(body, root) || strings.Contains(body, "TOKEN") || strings.Contains(body, "// outside") {
			t.Errorf("%q: the response leaks content: %s", query, body)
		}
	}
}
