package suite

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/checker"
	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/goguard/internal/locks/inference"
	"github.com/ryanfowler/goguard/internal/report"
)

// demo has one finding of each module: an unlocked read in Peek, and a
// uintptr that crosses a call in Bad.
const demo = `package demo

import (
	"sync"
	"unsafe"
)

type Store struct {
	mu sync.Mutex
	n  int
}

func (s *Store) Add()   { s.mu.Lock(); s.n++; s.mu.Unlock() }
func (s *Store) Sub()   { s.mu.Lock(); s.n--; s.mu.Unlock() }
func (s *Store) Reset() { s.mu.Lock(); s.n = 0; s.mu.Unlock() }
func (s *Store) Get() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n
}

func (s *Store) Peek() int { s.mu.Lock(); n := s.n; s.mu.Unlock(); return n + s.n }

func pause() {}

func Bad(p *int) *int {
	u := uintptr(unsafe.Pointer(p))
	pause()
	return (*int)(unsafe.Pointer(u))
}
`

func config(enable, disable []string) Config {
	return Config{Locks: inference.DefaultConfig(), Enable: enable, Disable: disable}
}

func TestSelection(t *testing.T) {
	all := []string{"goguardlocks", "goguardprovenance", "goguardunsafe", "goguardraces"}
	for _, tc := range []struct {
		name            string
		enable, disable []string
		want            []string
	}{
		{"default", nil, nil, all},
		{"empty names", []string{"", " "}, []string{""}, all},
		{"one module", []string{"locks"}, nil, all[:1]},
		{"module off", nil, []string{"locks"}, all[1:]},
		{"races", []string{"races"}, nil, all[3:]},
		{"one rule", []string{"legacy-header"}, nil, all[1:3]},
		{"rule off", nil, []string{"legacy-header"}, all},
		{"all rules of a module off", nil, []string{"unlocked-field-access", "write-under-rlock"}, all[1:]},
	} {
		s, err := New(config(tc.enable, tc.disable))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		var got []string
		for _, a := range s.Analyzers {
			got = append(got, a.Name)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: analyzers %v, want %v", tc.name, got, tc.want)
		}
		if err := analysis.Validate([]*analysis.Analyzer{s.Reporter()}); err != nil {
			t.Errorf("%s: the reporter is not valid: %v", tc.name, err)
		}
	}

	for _, tc := range []struct {
		name            string
		enable, disable []string
		want            bool
	}{
		{"default", nil, nil, false},
		{"module", []string{"locks"}, nil, false},
		{"rule", []string{report.RuleUnlockedOutlier}, nil, true},
		{"modules and rule", []string{"locks", "races", report.RuleUnlockedOutlier}, nil, true},
		{"module off", []string{"unsafe", report.RuleUnlockedOutlier}, []string{"locks"}, false},
	} {
		s, err := New(config(tc.enable, tc.disable))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got := s.rules[report.RuleUnlockedOutlier]; got != tc.want {
			t.Errorf("%s: opt-in rule selected: %t, want %t", tc.name, got, tc.want)
		}
	}

	bad := config(nil, nil)
	bad.Locks.MinAccesses = 0
	for name, cfg := range map[string]Config{
		"unknown name":  config([]string{"lock"}, nil),
		"unknown rule":  config(nil, []string{"legacy-headers"}),
		"nothing left":  config(nil, []string{"locks", "unsafe", "races"}),
		"enable is off": config([]string{"legacy-header"}, []string{"unsafe"}),
		"bad tuning":    bad,
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// TestReporter runs the reporter as the only root analyzer, as
// golangci-lint does. A driver of this kind must see one diagnostic
// for each selected finding, and no related positions.
func TestReporter(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{"go.mod": "module example.com/demo\n\ngo 1.24\n", "demo.go": demo} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pkgs, err := packages.Load(&packages.Config{Mode: packages.LoadAllSyntax, Dir: dir}, ".")
	if err != nil || packages.PrintErrors(pkgs) > 0 {
		t.Fatalf("the package does not load: %v", err)
	}
	for _, tc := range []struct {
		name    string
		disable []string
		want    []string
	}{
		{"all rules", nil, []string{report.RuleUnlockedFieldAccess, report.RuleUintptrSafepoint}},
		{"one rule off", []string{report.RuleUintptrSafepoint}, []string{report.RuleUnlockedFieldAccess}},
		{"one module off", []string{"locks"}, []string{report.RuleUintptrSafepoint}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := New(config(nil, tc.disable))
			if err != nil {
				t.Fatal(err)
			}
			graph, err := checker.Analyze([]*analysis.Analyzer{s.Reporter()}, pkgs, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(graph.Roots) != 1 || graph.Roots[0].Err != nil {
				t.Fatalf("want one root action without an error, got %v", graph.Roots)
			}
			var got []string
			for _, d := range graph.Roots[0].Diagnostics {
				got = append(got, d.Category)
				if len(d.Related) != 0 {
					t.Errorf("%s: the diagnostic has %d related positions; a driver shows them as issues", d.Category, len(d.Related))
				}
				if !strings.HasSuffix(d.Message, "["+d.Category+"]") {
					t.Errorf("the message does not name the rule: %q", d.Message)
				}
				if p := pkgs[0].Fset.Position(d.Pos); filepath.Base(p.Filename) != "demo.go" || p.Line < 22 {
					t.Errorf("%s: wrong position %v", d.Category, p)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("diagnostics %v, want %v", got, tc.want)
			}
		})
	}
}
