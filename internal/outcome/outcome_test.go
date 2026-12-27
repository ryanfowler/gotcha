package outcome

import "testing"

func TestSure(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		nodes map[string]*Node[string]
		want  bool // for the node "start"
	}{
		{"end", map[string]*Node[string]{"start": {End: true}}, true},
		{"nothing", map[string]*Node[string]{"start": {}}, false},
		{"any", map[string]*Node[string]{"start": {Next: []string{"no", "yes"}}, "no": {}, "yes": {End: true}}, true},
		{"all", map[string]*Node[string]{"start": {Kind: All, Next: []string{"no", "yes"}}, "no": {}, "yes": {End: true}}, false},
		{"all sides", map[string]*Node[string]{"start": {Kind: All, Next: []string{"a", "b"}}, "a": {End: true}, "b": {End: true}}, true},
		{"first", map[string]*Node[string]{"start": {Kind: First, Next: []string{"yes", "no"}}, "no": {}, "yes": {End: true}}, true},
		{"second", map[string]*Node[string]{"start": {Kind: First, Next: []string{"no", "yes"}}, "no": {}, "yes": {End: true}}, false},
		{"only the second is possible", map[string]*Node[string]{"start": {Kind: First, Next: []string{"yes"}}, "yes": {End: true}}, true},
		{"in the loop", map[string]*Node[string]{
			"start": {Kind: Loop, Next: []string{"body", "after"}}, "body": {Next: []string{"start", "yes"}}, "yes": {End: true}, "after": {},
		}, true},
		{"after the loop", map[string]*Node[string]{
			"start": {Kind: Loop, Next: []string{"body", "after"}}, "body": {Next: []string{"start"}}, "after": {End: true},
		}, true},
		{"the loop prevents it", map[string]*Node[string]{
			"start": {Kind: Loop, Next: []string{"body", "after"}}, "body": {}, "after": {End: true},
		}, false},
		{"the loop possibly prevents it", map[string]*Node[string]{
			"start": {Kind: Loop, Next: []string{"body", "after"}}, "body": {Kind: All, Next: []string{"start", "no"}}, "no": {}, "after": {End: true},
		}, false},
		{"two loops", map[string]*Node[string]{
			"start": {Kind: Loop, Next: []string{"inner", "after"}}, "inner": {Kind: Loop, Next: []string{"body", "start"}},
			"body": {Next: []string{"inner"}}, "after": {End: true},
		}, true},
		{"the inner loop prevents it", map[string]*Node[string]{
			"start": {Kind: Loop, Next: []string{"inner", "after"}}, "inner": {Kind: Loop, Next: []string{"no", "start"}}, "no": {}, "after": {End: true},
		}, false},
		{"a loop that possibly has no iteration", map[string]*Node[string]{
			"start": {Kind: Ends, Next: []string{"yes", "after"}}, "yes": {End: true}, "after": {},
		}, false},
		{"after a loop that possibly has no iteration", map[string]*Node[string]{
			"start": {Kind: Ends, Next: []string{"body", "after"}}, "body": {Next: []string{"start"}}, "after": {End: true},
		}, true},
		{"on each way through such a loop", map[string]*Node[string]{
			"start": {Kind: Ends, Next: []string{"yes", "after"}}, "yes": {End: true}, "after": {End: true},
		}, true},
		{"a cycle without an end", map[string]*Node[string]{"start": {Next: []string{"start"}}}, false},
	} {
		if got := Sure(tc.nodes)["start"]; got != tc.want {
			t.Errorf("%s: got %t, want %t", tc.name, got, tc.want)
		}
	}
}
