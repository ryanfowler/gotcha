package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestReplacedField checks a field of a private object that gets a new pointer. The rule is silent only if the two accesses surely use
// different pointers.
func TestReplacedField(t *testing.T) {
	t.Parallel()
	const proven, likely, none = report.ConfidenceProven, report.ConfidenceLikely, ""
	cases := []struct{ name, confidence, code string }{
		{"correct", none, "for range 3 { b := s.batch; s.batch = make([]int, 4); go func() { b[0]++ }() }"},
		{"argument", none, "for range 3 { b := s.batch; s.batch = make([]int, 4); go work(b) }"},
		{"before", none, "b := s.batch; s.batch = make([]int, 4); go func() { s.batch[0]++ }(); println(b[0])"},
		{"twostarts", none, "b := s.batch; s.batch = make([]int, 4); go func() { b[0]++ }(); go func() { s.batch[0]++ }()"},

		{"keeps", proven, "b := s.batch; s.batch = make([]int, 4); go func() { b[0]++ }(); println(b[0])"},
		{"newvalue", proven, "println(len(s.batch)); s.batch = make([]int, 4); go func() { s.batch[0]++ }(); println(s.batch[0])"},
		{"shared", proven, "for range 3 { go func() { s.batch[0]++ }() }"},
		{"outside", proven, "b := s.batch; for range 3 { s.batch = make([]int, 4); go func() { b[0]++ }() }"},
		{"otherobject", proven, "for range 3 { b := s.batch; newS(); go func() { b[0]++ }() }"},
		{"build", proven, "for i := range 3 { s.batch = append(s.batch, i) }; go func() { s.batch[0] = 1 }(); s.batch[0] = 2"},
		{"branch", proven, "for i := range 3 { b := s.batch; if i == 1 { s.batch = make([]int, 4) }; go func() { b[0]++ }() }"},

		{"same", likely, "old := s.batch; for range 3 { b := s.batch; s.batch = old; go func() { b[0]++ }() }"},
		{"onenew", likely, "n := make([]int, 4); for range 3 { b := s.batch; s.batch = n; go func() { b[0]++ }() }"},
		{"coin", likely, "for range 3 { b := s.batch; if coin() { s.batch = make([]int, 4) }; go func() { b[0]++ }() }"},
		{"helper", likely, "for range 3 { s.flush() }"},
		{"cursor", likely, "for s.cur != nil { p := s.cur; s.cur = p.next; go func() { p.n++ }() }"},
	}
	files, pkgs := make(map[string]string), make([]string, 0, len(cases))
	for _, test := range cases {
		helper := ""
		if test.name == "helper" {
			helper = "func (s *S) flush() { b := s.batch; s.batch = make([]int, 4); go func() { b[0]++ }() }\n"
		}
		files[test.name+"/a.go"] = "package " + test.name + `

type node struct {
	n    int
	next *node
}

type S struct {
	batch []int
	cur   *node
}

var coin func() bool

func newS() *S {
	s := &S{}
	s.batch, s.cur = make([]int, 4), &node{}
	return s
}

func work(b []int) { b[0]++ }

` + helper + `
func Run() {
	s := newS()
	` + test.code + `
}
`
		pkgs = append(pkgs, test.name)
	}
	analyzer := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	got := make(map[string]string)
	for _, r := range analyzertest.Run(discard{t}, analyzertest.WriteFiles(t, files), analyzer, pkgs...) {
		for _, f := range r.Result.(*races.Result).Findings {
			got[r.Pass.Pkg.Path()] = f.Confidence
		}
	}
	for _, test := range cases {
		if got[test.name] != test.confidence {
			t.Errorf("%s: the finding is %q, want %q", test.name, got[test.name], test.confidence)
		}
	}
}
