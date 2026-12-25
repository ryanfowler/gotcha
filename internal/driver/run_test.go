package driver

import (
	"context"
	"errors"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/suite"
)

// testModule makes a module, and makes its directory the working directory.
func testModule(t *testing.T, files map[string]string) {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("GOWORK", "off")
	t.Setenv("GOFLAGS", "")
	writeFile(t, "go.mod", "module example.com/m\n\ngo 1.24\n")
	for name, src := range files {
		writeFile(t, name, src)
	}
}

func writeFile(t *testing.T, name, src string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
}

func testSuite(t *testing.T, rules ...string) *suite.Suite {
	t.Helper()
	s, err := suite.New(suite.Config{Enable: rules, Locks: locks.DefaultConfig()})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// hooks is a Progress that calls functions, which can be nil.
type hooks struct {
	stage    func(name string)
	packages func()
	done     func()
}

func (h hooks) Stage(name string) {
	if h.stage != nil {
		h.stage(name)
	}
}

func (h hooks) Packages(int, bool) {
	if h.packages != nil {
		h.packages()
	}
}

func (h hooks) Done(bool) {
	if h.done != nil {
		h.done()
	}
}

const (
	racyDep  = "package dep\n\nfunc Spawn(f func()) { go f() }\n"
	quietDep = "package dep\n\nfunc Spawn(f func()) { f() }\n"
	depUser  = "package app\n\nimport \"example.com/m/dep\"\n\nfunc Run() int {\n\tx := 0\n\tdep.Spawn(func() { x = 1 })\n\treturn x\n}\n"
)

// A run must not store results for the keys of the old source if a file changes
// during the run.
func TestCacheAndEditsDuringRun(t *testing.T) {
	edit := func(t *testing.T) func() {
		return func() { writeFile(t, "dep/dep.go", quietDep) }
	}
	for name, progress := range map[string]func(t *testing.T) hooks{
		"after the list of the packages": func(t *testing.T) hooks {
			return hooks{stage: func(name string) {
				if name == "analyzing packages" {
					edit(t)()
				}
			}}
		},
		"after the cache keys": func(t *testing.T) hooks { return hooks{packages: edit(t)} },
	} {
		t.Run(name, func(t *testing.T) {
			testModule(t, map[string]string{"dep/dep.go": racyDep, "app/app.go": depUser})
			s := testSuite(t, report.RuleGoroutineRace)
			cache := t.TempDir()
			findings := func(p Progress) int {
				t.Helper()
				rep, broken, err := Run(s, []string{"./app"}, Options{Jobs: 4, CacheDir: cache, Progress: p})
				if err != nil || broken != nil {
					t.Fatalf("err = %v, broken = %v", err, broken)
				}
				return len(rep.Findings)
			}
			if got := findings(progress(t)); got != 0 {
				t.Errorf("the run with the edit has %d findings, want those of the new source", got)
			}
			if files, _ := filepath.Glob(filepath.Join(cache, "*", "*.json")); len(files) != 0 {
				t.Errorf("the run with the edit stored results: %v", files)
			}
			writeFile(t, "dep/dep.go", racyDep)
			if got := findings(nil); got != 1 {
				t.Errorf("the old source has %d findings, want 1", got)
			}
		})
	}
}

func TestVerifyUnparsed(t *testing.T) {
	dir := t.TempDir()
	source, made := filepath.Join(dir, "a.go"), filepath.Join(dir, "a.cgo1.go")
	writeFile(t, source, "package a")
	writeFile(t, made, "package a")
	n := &pkgNode{pkg: &packages.Package{GoFiles: []string{source}, CompiledGoFiles: []string{made}}}
	c := &diskCache{loadStart: time.Now().Add(time.Hour)}
	c.hashFiles([]*pkgNode{n}, 1)
	if got := c.fileSize(source); got != int64(len("package a")) {
		t.Errorf("size = %d", got)
	}
	if !c.verifyUnparsed(n.pkg) {
		t.Error("the source is the same, but verifyUnparsed reports a change")
	}
	writeFile(t, source, "package b")
	if c.verifyUnparsed(n.pkg) {
		t.Error("verifyUnparsed does not see the change of a source of cgo")
	}
}

// After a run, the file set must be empty, and the errors must still have their
// positions.
func TestRunReleasesFiles(t *testing.T) {
	testModule(t, map[string]string{
		"dep/dep.go":       racyDep,
		"app/app.go":       depUser,
		"broken/broken.go": "package broken\n\nimport \"example.com/m/dep\"\n\nvar X int = dep.Spawn\n",
	})
	s := testSuite(t, report.RuleGoroutineRace)
	l, err := load(t.Context(), []string{"./dep", "./app"}, false)
	if err != nil {
		t.Fatal(err)
	}
	r := &run{suite: s, workers: 4, filters: factFilters(s.Analyzers, s.DepAnalyzers), fset: token.NewFileSet()}
	roots, all := newGraph(l.good)
	if err := r.processAll(t.Context(), selectWork(all, nil), noProgress{}); err != nil {
		t.Fatal(err)
	}
	for _, n := range roots {
		if n.pkgErr != nil {
			t.Errorf("%s: %v", n.pkg.ID, n.pkgErr)
		}
	}
	r.fset.Iterate(func(f *token.File) bool {
		t.Errorf("the file set still has %s", f.Name())
		return false
	})

	_, broken, err := Run(s, []string{"./..."}, Options{Jobs: 4})
	if err != nil {
		t.Fatal(err)
	}
	if broken == nil || !strings.Contains(broken.Error(), "broken.go:5:13: ") {
		t.Errorf("the error has no position: %v", broken)
	}
}

func TestRunContext(t *testing.T) {
	testModule(t, map[string]string{"dep/dep.go": racyDep, "app/app.go": depUser})
	s := testSuite(t, report.RuleGoroutineRace)
	stop := errors.New("stop")
	for name, hook := range map[string]func(cancel func()) hooks{
		"before the go command": func(cancel func()) hooks { return hooks{stage: func(string) { cancel() }} },
		"before the analysis":   func(cancel func()) hooks { return hooks{packages: cancel} },
		// The other workers then wait for a package.
		"after the first package": func(cancel func()) hooks { return hooks{done: sync.OnceFunc(cancel)} },
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			rep, _, err := RunContext(ctx, s, []string{"./app"}, Options{Jobs: 4, Progress: hook(func() { cancel(stop) })})
			if !errors.Is(err, stop) || rep != nil {
				t.Errorf("report = %v, err = %v, want the cause of the end", rep, err)
			}
		})
	}
	rep, broken, err := RunContext(t.Context(), s, []string{"./app"}, Options{Jobs: 4})
	if err != nil || broken != nil || len(rep.Findings) != 1 {
		t.Errorf("report = %v, broken = %v, err = %v", rep, broken, err)
	}
}
