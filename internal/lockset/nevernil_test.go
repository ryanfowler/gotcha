package lockset

import (
	"fmt"
	"strings"
	"testing"
)

// TestNeverNil checks that lockset recognizes package-level error variables
// initialized once to a non-nil value and never changed elsewhere, and rejects
// variables that can be nil or mutated.
func TestNeverNil(t *testing.T) {
	t.Parallel()
	res := resultOf(t, "example.com/p", `package p

import (
	"errors"
	"sync"
)

var (
	errFixed     = errors.New("fixed")
	errReinit    = errors.New("reinit")
	errMutated   = errors.New("mutated")
	errAliased   = errors.New("aliased")
	errMaybeNil  error
)

func init() {
	errReinit = errors.New("again")
}

func mutate() {
	errMutated = nil
}

func alias() *error {
	return &errAliased
}

type S struct {
	mu sync.Mutex
}

func (s *S) Fixed(ok bool) error {
	if !ok {
		return errFixed
	}
	s.mu.Lock()
	return nil
}

func (s *S) Reinit(ok bool) error {
	if !ok {
		return errReinit
	}
	s.mu.Lock()
	return nil
}

func (s *S) Mutated(ok bool) error {
	if !ok {
		return errMutated
	}
	s.mu.Lock()
	return nil
}

func (s *S) Aliased(ok bool) error {
	if !ok {
		return errAliased
	}
	s.mu.Lock()
	return nil
}

func (s *S) MaybeNil(ok bool) error {
	if !ok {
		return errMaybeNil
	}
	s.mu.Lock()
	return nil
}
`)

	want := map[string]int{
		"Fixed":    1,
		"Reinit":   0,
		"Mutated":  0,
		"Aliased":  0,
		"MaybeNil": 0,
	}
	for name, wantResult := range want {
		fi := infoOf(t, res, name)
		if len(fi.Summary.Uncertain) != 1 {
			t.Fatalf("%s: got %d uncertain effects, want 1", name, len(fi.Summary.Uncertain))
		}
		if got := fi.Summary.Uncertain[0].Result; got != wantResult {
			t.Errorf("%s: Uncertain[0].Result = %d, want %d", name, got, wantResult)
		}
	}
}

// BenchmarkNeverNil measures lockset analysis on packages with N sentinel
// error variables and N functions that return them on failure. Before caching
// neverNil in a single pass, this grew as the square of N.
func BenchmarkNeverNil(b *testing.B) {
	for _, n := range []int{30, 60, 120} {
		var sb strings.Builder
		sb.WriteString("package p\n\nimport (\n\t\"errors\"\n\t\"sync\"\n)\n\n")
		sb.WriteString("type S struct { mu sync.Mutex }\n\n")
		for i := range n {
			fmt.Fprintf(&sb, "var err%d = errors.New(\"err%d\")\n", i, i)
		}
		for i := range n {
			fmt.Fprintf(&sb, "func (s *S) F%d(ok bool) error {\n\tif !ok {\n\t\treturn err%d\n\t}\n\ts.mu.Lock()\n\treturn nil\n}\n", i, i)
		}
		src := sb.String()
		newPass := loadSource(b, "example.com/p", src)
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				out, err := Analyzer.Run(newPass(Analyzer))
				if err != nil {
					b.Fatal(err)
				}
				if len(out.(*Result).Funcs) == 0 {
					b.Fatal("empty result")
				}
			}
		})
	}
}
