package reach

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/claim"
)

func TestExpression(t *testing.T) {
	for _, tc := range []struct{ start, path, want string }{
		{"s", "", "s"},
		{"s", "a.b", "s.a.b"},
		{"s", "a.[*].b", "s.a[*].b"},
		{"p.all", "[*]", "p.all[*]"},
		{"p.all", "[*].[*].b", "p.all[*][*].b"},
	} {
		if got := expression(tc.start, tc.path); got != tc.want {
			t.Errorf("expression(%q, %q) = %q, want %q", tc.start, tc.path, got, tc.want)
		}
	}
}

func TestTooLong(t *testing.T) {
	path := strings.Repeat("a.", claim.MaxDepth-1) + "a"
	if tooLong(path) || !tooLong(claim.Join(path, "a")) {
		t.Errorf("the longest path does not have %d steps", claim.MaxDepth)
	}
}

// TestUseFormat checks the names in the JSON form of a use, which the cache keeps.
func TestUseFormat(t *testing.T) {
	const text = `{"f":"p.f","at":{"p":1,"o":"a.[*].b"},"w":true,"k":true,"s":"f","a":true,"file":"p.go","l":2,"c":3}`
	want := use{
		Access: claim.Access{Place: claim.Place{Func: "p.f", Object: claim.Object{Param: 1, Path: "a.[*].b"}}, Write: true},
		Locked: true, Symbol: "f", Append: true, File: "p.go", Line: 2, Column: 3,
	}
	got, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != text {
		t.Errorf("got  %s\nwant %s", got, text)
	}
}

func TestPackageOfFunc(t *testing.T) {
	t.Parallel()
	for fn, want := range map[string]string{
		"fmt.Println":                          "fmt",
		"(*net/http.Server).Serve":             "net/http",
		"(example.com/a.b/c.T).M$1":            "example.com/a.b/c",
		"example.com/c.F[example.com/other.T]": "example.com/c",
		"gopkg.in/yaml.v3.Marshal":             "gopkg.in/yaml.v3",
		"gopkg.in/yaml.v3.Marshal$1":           "gopkg.in/yaml.v3",
		"gopkg.in/yaml.v3.init#1":              "gopkg.in/yaml.v3",
		"(*gopkg.in/yaml.v3.Node).Decode$1$2":  "gopkg.in/yaml.v3",
		"(a/pkg.v2.Map[K, V]).Get":             "a/pkg.v2",
		"(*a/pkg.v2.Map[func(K) V]).Get":       "a/pkg.v2",
		"a/pkg.v2.T":                           "a/pkg.v2",
	} {
		if got := packageOfFunc(fn); got != want {
			t.Errorf("%s: got %s, want %s", fn, got, want)
		}
	}
}
