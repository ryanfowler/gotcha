package ui

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestFix checks the preview endpoint: it obeys the restrictions of the source
// endpoint, and it does not change a file.
func TestFix(t *testing.T) {
	root := project(t)
	file := filepath.Join(root, "pkg", "a.go")
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	hash := report.ContentHash(before)
	fix := func(file string, end int) report.SuggestedFix {
		return report.SuggestedFix{Message: "change it", Edits: []report.TextEdit{{File: file, End: end, NewText: "// new", FileHash: hash}}}
	}
	ts := serve(t, report.NewReport([]report.Finding{{}, {Fixes: []report.SuggestedFix{
		fix(file, len("// line 1")),
		fix(filepath.Join(filepath.Dir(root), "secret.go"), 0),
		fix(filepath.Join(root, ".env"), 0),
		fix(file, 1<<20),
		fix(filepath.Join(root, "pkg", "none.go"), 0),
	}}}, nil, root))

	status, _, body := get(t, ts.URL+"/api/fix?finding=1&fix=0")
	var got []report.Hunk
	if err := json.Unmarshal([]byte(body), &got); err != nil || status != http.StatusOK {
		t.Fatalf("status %d, error %v: %s", status, err, body)
	}
	want := []report.Hunk{{File: "pkg/a.go", OldLine: 1, NewLine: 1, Before: []string{"// line 1"}, After: []string{"// new"}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if after, _ := os.ReadFile(file); string(after) != string(before) {
		t.Error("the preview changed the file")
	}

	for query, want := range map[string]int{
		"finding=1&fix=1":  http.StatusForbidden, // outside the root
		"finding=1&fix=2":  http.StatusForbidden, // not a Go file
		"finding=1&fix=3":  http.StatusConflict,  // after the end of the file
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

	// The positions of the edits are those of the analyzed text.
	if err := os.WriteFile(file, append([]byte("// new line\n"), before...), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, _, body := get(t, ts.URL+"/api/fix?finding=1&fix=0"); status != http.StatusConflict {
		t.Errorf("a file that changed after the analysis: status %d: %s", status, body)
	}
}
