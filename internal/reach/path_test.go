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
	path := strings.Repeat("a.", maxDepth-1) + "a"
	if tooLong(path) || !tooLong(join(path, "a")) {
		t.Errorf("the longest path does not have %d steps", maxDepth)
	}
}

// TestUseFormat checks the names in the JSON form of a use, which the cache keeps.
func TestUseFormat(t *testing.T) {
	const text = `{"f":"p.f","at":{"p":1,"o":"a.[*].b"},"w":true,"k":true,"b":true,"s":"f","a":true,"file":"p.go","l":2,"c":3}`
	want := use{
		Access: claim.Access{Place: claim.Place{Func: "p.f", Object: claim.Object{Param: 1, Path: "a.[*].b"}}, Write: true},
		Locked: true, Guarded: true, Symbol: "f", Append: true, File: "p.go", Line: 2, Column: 3,
	}
	got, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != text {
		t.Errorf("got  %s\nwant %s", got, text)
	}
}
