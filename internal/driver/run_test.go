package driver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/reach"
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
				rep, broken, err := Run(t.Context(), s, []string{"./app"}, Options{Jobs: 4, CacheDir: cache, Progress: p})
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

// A package with several broken dependencies has the same error in each run.
func TestErrorOfDependencyIsSame(t *testing.T) {
	files := make(map[string]string)
	imports := ""
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		files[name+"/"+name+".go"] = "package " + name + "\n\nvar X = missing\n"
		imports += "import _ \"example.com/m/" + name + "\"\n"
	}
	files["app/app.go"] = "package app\n\n" + imports
	files["good/good.go"] = "package good\n"
	testModule(t, files)
	s := testSuite(t, report.RuleGoroutineRace)
	for range 5 {
		rep, _, err := Run(t.Context(), s, []string{"./app", "./good"}, Options{Jobs: 4})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Missing) != 1 || !strings.Contains(rep.Missing[0].Error, filepath.Join("a", "a.go")) {
			t.Fatalf("missing = %v, want the error of the first import", rep.Missing)
		}
	}
}

// A damaged result is not a result without findings.
func TestCacheDamagedResult(t *testing.T) {
	testModule(t, map[string]string{"dep/dep.go": racyDep, "app/app.go": depUser})
	s := testSuite(t, report.RuleGoroutineRace)
	cache := t.TempDir()
	for _, damage := range []string{"", "null", "{}"} {
		files, _ := filepath.Glob(filepath.Join(cache, "*", "*.json"))
		if damage != "" && len(files) != 1 {
			t.Fatalf("the cache has the results %v, want one", files)
		}
		for _, file := range files {
			if err := os.WriteFile(file, []byte(damage), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		rep, broken, err := Run(t.Context(), s, []string{"./app"}, Options{Jobs: 1, CacheDir: cache})
		if err != nil || broken != nil || len(rep.Findings) != 1 {
			t.Errorf("result %q: %+v, broken = %v, err = %v; want one finding", damage, rep, broken, err)
		}
	}
}

// Another process can remove the facts of a dependency after the run read them for the first
// time. The run must then analyze the dependency again.
func TestCacheLosesFacts(t *testing.T) {
	testModule(t, map[string]string{"dep/dep.go": racyDep, "app/app.go": depUser})
	s := testSuite(t, report.RuleGoroutineRace)
	cache := t.TempDir()
	findings := func() int {
		rep, broken, err := Run(t.Context(), s, []string{"./app"}, Options{Jobs: 1, CacheDir: cache})
		if err != nil || broken != nil {
			t.Errorf("err = %v, broken = %v", err, broken)
			return -1
		}
		return len(rep.Findings)
	}
	findings()
	types, _ := filepath.Glob(filepath.Join(cache, "*", "*.types"))
	if len(types) != 1 {
		t.Fatalf("the cache has the types %v, want those of dep", types)
	}
	facts := strings.TrimSuffix(types[0], ".types") + ".facts"
	key := strings.TrimSuffix(filepath.Base(facts), ".facts")
	if err := os.Remove(types[0]); err != nil {
		t.Fatal(err)
	}
	writeFile(t, "app/app.go", depUser+"\n// a change\n")

	// The run reads the facts, does not find the types, and then waits for this lock.
	unlock := (&diskCache{dir: cache}).lockKey(key)
	done := make(chan int)
	go func() { done <- findings() }()
	for isWaiting := false; !isWaiting; time.Sleep(time.Millisecond) {
		keyLocksMu.Lock()
		isWaiting = keyLocks[cache+"\x00"+key].refs == 2
		keyLocksMu.Unlock()
	}
	if err := os.Remove(facts); err != nil {
		t.Error(err)
	}
	unlock()
	if got := <-done; got != 1 {
		t.Errorf("the run without the facts has %d findings, want 1", got)
	}
	if got := findings(); got != 1 {
		t.Errorf("the next run has %d findings, want 1", got)
	}
}

// A run that stops early must leave a cache that the next run can use.
func TestCacheAfterStop(t *testing.T) {
	testModule(t, map[string]string{"dep/dep.go": racyDep, "app/app.go": depUser})
	s := testSuite(t, report.RuleGoroutineRace)
	cache := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, _, err := Run(ctx, s, []string{"./app"}, Options{Jobs: 4, CacheDir: cache, Progress: hooks{done: cancel}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want %v", err, context.Canceled)
	}
	if files, _ := filepath.Glob(filepath.Join(cache, "*", tempPrefix+"*")); len(files) != 0 {
		t.Errorf("the stopped run left temporary files: %v", files)
	}
	for _, name := range []string{"first", "second"} {
		rep, broken, err := Run(t.Context(), s, []string{"./app"}, Options{Jobs: 4, CacheDir: cache})
		if err != nil || broken != nil || len(rep.Findings) != 1 {
			t.Errorf("%s run after the stop: report = %v, broken = %v, err = %v, want 1 finding", name, rep, broken, err)
		}
	}
}

// The build tags select the files, also those of a dependency, and a run must not
// use the stored results of a run with other tags.
func TestTags(t *testing.T) {
	testModule(t, map[string]string{
		"dep/quiet.go": "//go:build !racy\n\n" + quietDep,
		"dep/racy.go":  "//go:build racy\n\n" + racyDep,
		"app/app.go":   depUser,
	})
	s := testSuite(t, report.RuleGoroutineRace)
	cache := t.TempDir()
	for _, tc := range []struct {
		goflags, tags string
		want          int
	}{
		{"", "", 0},
		{"", "racy", 1},
		{"", "", 0},
		{"", "other racy", 1},
		{"", "other", 0},
		{"-tags=racy", "", 1},
		{"-tags=racy", "other", 0}, // as for the go command, the option replaces GOFLAGS
	} {
		t.Setenv("GOFLAGS", tc.goflags)
		for _, dir := range []string{"", cache, cache} {
			rep, broken, err := Run(t.Context(), s, []string{"./app"}, Options{Jobs: 4, Tags: tc.tags, CacheDir: dir})
			if err != nil || broken != nil {
				t.Fatalf("%+v: err = %v, broken = %v", tc, err, broken)
			}
			if got := len(rep.Findings); got != tc.want {
				t.Errorf("%+v, cache %q: %d findings, want %d", tc, dir, got, tc.want)
			}
		}
	}
}

func TestCacheKeysOfTags(t *testing.T) {
	s := testSuite(t, report.RuleGoroutineRace)
	open := func(tags string) *diskCache {
		t.Helper()
		c := openCache(t.TempDir(), "", s, normalTags(tags), time.Now())
		if c == nil {
			t.Fatal("no cache")
		}
		return c
	}
	none, ab, ba := open(""), open("a,b"), open(" b, a,,b")
	if none.configHash == ab.configHash || none.factConfigHash == ab.factConfigHash {
		t.Error("the keys do not depend on the build tags")
	}
	if ab.configHash != ba.configHash || ab.factConfigHash != ba.factConfigHash {
		t.Error("the keys depend on the order of the build tags")
	}
}

func TestVerifyUnparsed(t *testing.T) {
	dir := t.TempDir()
	source, made := filepath.Join(dir, "a.go"), filepath.Join(dir, "a.cgo1.go")
	writeFile(t, source, "package a")
	writeFile(t, made, "package a")
	n := &pkgNode{pkg: &packages.Package{GoFiles: []string{source}, CompiledGoFiles: []string{made}}}
	c := &diskCache{dir: t.TempDir(), loadStart: time.Now().Add(time.Hour)}
	c.hashFiles([]*pkgNode{n})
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

func TestHashFilesCompiledModTime(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "a.go")
	edited := filepath.Join(dir, "b.go")
	made := filepath.Join(dir, "a.cgo1.go")
	writeFile(t, source, "package a")
	writeFile(t, edited, "package a")
	writeFile(t, made, "package a")

	loadStart := time.Now()
	past := loadStart.Add(-time.Hour)
	future := loadStart.Add(time.Hour)
	for path, mtime := range map[string]time.Time{
		source: past,
		edited: future,
		made:   future,
	} {
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}

	n := &pkgNode{pkg: &packages.Package{
		GoFiles:         []string{source, edited},
		CompiledGoFiles: []string{made, edited},
	}}
	c := &diskCache{dir: t.TempDir(), loadStart: loadStart}
	c.hashFiles([]*pkgNode{n})

	if !c.isCurrent(source, report.ContentHash([]byte("package a"))) {
		t.Error("unchanged source file is not current")
	}
	if !c.isCurrent(made, report.ContentHash([]byte("package a"))) {
		t.Error("compiled cgo file with newer mtime is not current")
	}
	if c.isCurrent(edited, report.ContentHash([]byte("package a"))) {
		t.Error("source file edited after loadStart is still current")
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
	l, err := load(t.Context(), listQuery{dir: "", patterns: []string{"./dep", "./app"}}, "", time.Now())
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

	_, broken, err := Run(t.Context(), s, []string{"./..."}, Options{Jobs: 4})
	if err != nil {
		t.Fatal(err)
	}
	if broken == nil || !strings.Contains(broken.Error(), "broken.go:5:13: ") {
		t.Errorf("the error has no position: %v", broken)
	}
}

// TestRunReleasesPackages checks that the run frees the code and the types of each package after the analysis, although it keeps the results. A
// large program does not fit in memory otherwise.
func TestRunReleasesPackages(t *testing.T) {
	testModule(t, map[string]string{
		"dep/dep.go": racyDep,
		"app/app.go": depUser,
		// gotcha needs a first SSA form to find that stop ends the run.
		"stop/stop.go": "package stop\n\nimport \"os\"\n\nvar exit = os.Exit\n\nfunc stop() { exit(1) }\n\n" +
			"func Get(m map[int]int) int {\n\tif m == nil {\n\t\tstop()\n\t}\n\treturn m[0]\n}\n",
	})
	for _, selected := range []string{suite.AllRules, report.ModuleLeaks} {
		s := testSuite(t, selected)
		var analyzed, alive atomic.Int32
		watch := &analysis.Analyzer{Name: "watch", Doc: "counts the packages in memory", Run: func(pass *analysis.Pass) (any, error) {
			analyzed.Add(1)
			alive.Add(1)
			runtime.AddCleanup(pass.Pkg, func(int) { alive.Add(-1) }, 0)
			return nil, nil
		}}
		s.Analyzers = append(s.Analyzers, watch)
		l, err := load(t.Context(), listQuery{patterns: []string{"./..."}}, "", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		r := &run{suite: s, workers: 4, filters: factFilters(s.Analyzers, s.DepAnalyzers), fset: token.NewFileSet()}
		roots, all := newGraph(l.good)
		if err := r.processAll(t.Context(), selectWork(all, nil), noProgress{}); err != nil {
			t.Fatal(err)
		}
		for range 100 {
			if runtime.GC(); alive.Load() == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond) // the cleanups run at the same time as the test
		}
		if analyzed.Load() != 3 || alive.Load() != 0 {
			t.Errorf("%s: %d of %d packages are still in memory, want 0 of 3", selected, alive.Load(), analyzed.Load())
		}
		runtime.KeepAlive(roots)
	}
}

// badResult is the result of an analyzer with a defect that shows only when the driver uses the result.
type badResult struct{}

func (badResult) AllFindings() []claim.Finding { panic("defect") }

// A defect of gotcha in one package must not hide the findings of the other packages. A finding of a package that imports it has a doubt.
func TestInternalError(t *testing.T) {
	testModule(t, map[string]string{
		"dep/dep.go": racyDep,
		"app/app.go": depUser,
		"bad/bad.go": "package bad\n\nfunc F() {}\n",
		// The package mid is between the packages user and bad.
		"mid/mid.go":   "package mid\n\nimport \"example.com/m/bad\"\n\nfunc G() { bad.F() }\n",
		"user/user.go": "package user\n\nimport (\n\t\"example.com/m/lib\"\n\t\"example.com/m/mid\"\n)\n\nfunc Run() int {\n\tx := lib.Run()\n\tgo func() { x = 1 }()\n\tmid.G()\n\treturn x\n}\n",
		// The package user calls the package lib, and can thus show a run of its race.
		"lib/lib.go": "package lib\n\nfunc Run() int {\n\tx := 0\n\tgo func() { x = 1 }()\n\treturn x\n}\n",
	})
	const bad = "example.com/m/bad"
	for _, tc := range []struct {
		name     string
		patterns []string
		run      func() (any, error)
	}{
		{"panic", []string{"./..."}, func() (any, error) { panic("defect") }},
		{"error", []string{"./..."}, func() (any, error) { return nil, errors.New("defect") }},
		{"panic with the result", []string{"./..."}, func() (any, error) { return badResult{}, nil }},
		{"panic in a dependency", []string{"./app", "./lib", "./user"}, func() (any, error) { panic("defect") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testSuite(t, report.RuleGoroutineRace)
			defect := &analysis.Analyzer{Name: "defect", Doc: "defect", Run: func(pass *analysis.Pass) (any, error) {
				if pass.Pkg.Path() == bad {
					return tc.run()
				}
				return nil, nil
			}}
			s.Analyzers = append(slices.Clone(s.Analyzers), defect)
			s.DepAnalyzers = append(slices.Clone(s.DepAnalyzers), defect)
			cache := t.TempDir()
			var missing []report.MissingPackage
			for _, name := range []string{"first run", "run with the cache"} {
				rep, broken, err := Run(t.Context(), s, tc.patterns, Options{Jobs: 4, CacheDir: cache})
				if err != nil || broken == nil {
					t.Fatalf("%s: err = %v, broken = %v", name, err, broken)
				}
				text := broken.Error()
				if first, _, _ := strings.Cut(text, "\n"); first != "packages with errors: "+bad {
					t.Errorf("%s: %q, want the package %s", name, first, bad)
				}
				if strings.Count(text, "internal error of gotcha in the package "+bad+": ") != 1 || !strings.Contains(text, "defect") {
					t.Errorf("%s: want one internal error, got %q", name, text)
				}
				// The report has the error without the stack, which is different in each run.
				if m := rep.Missing; len(m) != 1 || m[0].Package != bad || !strings.Contains(text, "\n"+m[0].Error) || strings.Contains(m[0].Error, "\n") {
					t.Errorf("%s: missing packages %q, want %s", name, m, bad)
				}
				if missing == nil {
					missing = rep.Missing
				}
				if !slices.Equal(rep.Missing, missing) {
					t.Errorf("%s: missing packages %q, want those of the first run %q", name, rep.Missing, missing)
				}
				var got []string
				for _, f := range rep.Findings {
					got = append(got, f.Package+" "+f.Confidence+" "+strings.Join(f.Assumptions, " "))
				}
				const doubt = " likely The package " + bad + ", which gotcha did not examine, does not prevent the defect."
				want := []string{"example.com/m/app proven ", "example.com/m/lib" + doubt, "example.com/m/user" + doubt}
				if !slices.Equal(got, want) {
					t.Errorf("%s: findings %q, want %q", name, got, want)
				}
			}
		})
	}
}

// A search without an end stops at the limit of its package. The other packages have their usual results, and the cache does not have the package.
func TestWorkLimit(t *testing.T) {
	testModule(t, map[string]string{
		"dep/dep.go":   racyDep,
		"app/app.go":   depUser,
		"bad/bad.go":   "package bad\n\nfunc F() {}\n",
		"user/user.go": "package user\n\nimport \"example.com/m/bad\"\n\nfunc G() { bad.F() }\n",
	})
	defer func(limit int64) { maxWork = limit }(maxWork)
	maxWork = 1_000_000
	var f func(fn *ssa.Function)
	for name, search := range map[string]func(fn *ssa.Function){
		"loop": func(fn *ssa.Function) {
			for {
				engine.AnyInstr(fn, func(ssa.Instruction) bool { return false })
			}
		},
		"recursion": func(fn *ssa.Function) { engine.Work(fn, 1); f(fn) },
	} {
		f = search
		t.Run(name, func(t *testing.T) {
			s := testSuite(t, report.RuleGoroutineRace)
			defect := &analysis.Analyzer{Name: "defect", Doc: "defect", Requires: []*analysis.Analyzer{engine.Analyzer}, Run: func(pass *analysis.Pass) (any, error) {
				if pass.Pkg.Path() == "example.com/m/bad" {
					f(pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs[0])
				}
				return nil, nil
			}}
			s.Analyzers = append(slices.Clone(s.Analyzers), defect)
			s.DepAnalyzers = append(slices.Clone(s.DepAnalyzers), defect)
			const want = "packages with errors: example.com/m/bad\n" +
				"internal error of gotcha in the package example.com/m/bad: the analysis needed too much work"
			cache := t.TempDir()
			var first string
			for _, name := range []string{"first run", "run with the cache"} {
				rep, broken, err := Run(t.Context(), s, []string{"./..."}, Options{Jobs: 4, CacheDir: cache})
				if err != nil || broken == nil || len(rep.Findings) != 1 {
					t.Fatalf("%s: report = %v, broken = %v, err = %v, want the finding of the package app", name, rep, broken, err)
				}
				text := broken.Error()
				if !strings.HasPrefix(text, want) || !strings.Contains(text, "in the function example.com/m/bad.F.") {
					t.Errorf("%s: %q, want the limit", name, text)
				}
				if m := rep.Missing; len(m) != 1 || text != "packages with errors: "+m[0].Package+"\n"+m[0].Error {
					t.Errorf("%s: missing packages %q, want the error %q", name, m, text)
				}
				if first == "" {
					first = text
				}
				if text != first {
					t.Errorf("%s: %q, want the text of the first run %q", name, text, first)
				}
			}
		})
	}
}

// A function tests a captured error after each of many calls of a function literal. The search for functions that always fail examines each
// value one time, thus the work grows with the number of the calls, and not with the number of the ways through them.
func TestWorkOfCapturedError(t *testing.T) {
	const calls = 40
	// The limit is also for the packages that the code imports, thus it imports none.
	testModule(t, map[string]string{"app/app.go": `package app

type failure struct{}

func (failure) Error() string { return "empty part" }

func Decode(parts []string) (n int, err error) {
	parse := func(part string) bool {
		if part == "" {
			err = failure{}
			return false
		}
		n++
		return true
	}
` + strings.Repeat("\tif !parse(parts[n]) {\n\t\treturn n, err\n\t}\n", calls) + `	return n, err
}
`})
	defer func(limit int64) { maxWork = limit }(maxWork)
	maxWork = 1_000 * calls
	_, broken, err := Run(t.Context(), testSuite(t, report.RuleResourceLeak), []string{"./..."}, Options{Jobs: 4, CacheDir: t.TempDir()})
	if err != nil || broken != nil {
		t.Errorf("broken = %v, err = %v, want a complete analysis", broken, err)
	}
}

// A call of a helper that returns only for a good argument adds a condition to the function. A long test has hundreds of these calls.
func TestWorkOfCheckedCalls(t *testing.T) {
	const calls = 400
	// The limit is also for the packages that the code imports, thus it imports none.
	testModule(t, map[string]string{"app/app.go": `package app

type failure struct{}

func (failure) Error() string { return "empty" }

type store struct{ n int }

func (s *store) add(n int) error {
	if n < 0 {
		return failure{}
	}
	s.n += n
	return nil
}

func noError(err error) {
	if err != nil {
		panic(err)
	}
}

func isTrue(ok bool) {
	if !ok {
		panic("false")
	}
}

func Use(s *store, done chan error) {
	err := s.add(1)
` + strings.Repeat("\tnoError(err)\n\terr = s.add(s.n)\n\tisTrue(err == nil)\n\tnoError(s.add(2))\n", calls/3) + `	go func() { done <- s.add(3) }()
	noError(<-done)
}
`})
	defer func(limit int64) { maxWork = limit }(maxWork)
	maxWork = 5_000 * calls
	_, broken, err := Run(t.Context(), testSuite(t), []string{"./..."}, Options{Jobs: 4, CacheDir: t.TempDir()})
	if err != nil || broken != nil {
		t.Errorf("broken = %v, err = %v, want a complete analysis", broken, err)
	}
}

// The state that decides the result of a call can depend on the call itself: the code sets the variable with the object again after it examined
// the error, and a function literal reads the variable.
func TestWorkOfReplacedObject(t *testing.T) {
	testModule(t, map[string]string{"app/app.go": `package app

type failure struct{}

func (failure) Error() string { return "empty" }

type appender interface{ Commit() error }

type first struct{ n int }

func (f *first) Commit() error {
	if f.n == 0 {
		return failure{}
	}
	return nil
}

type second struct{ n int }

func (s *second) Commit() error {
	if s.n == 1 {
		return failure{}
	}
	return nil
}

func Use(ok bool, done chan error) error {
	var app appender = &first{}
	if err := app.Commit(); err != nil {
		return err
	}
	app = &second{}
	ch := make(chan error)
	go func() { ch <- app.Commit() }()
	if ok {
		return nil
	}
	return <-ch
}
`})
	rep, broken, err := Run(t.Context(), testSuite(t, report.RuleGoroutineLeak), []string{"./..."}, Options{Jobs: 4, CacheDir: t.TempDir()})
	if err != nil || broken != nil || len(rep.Findings) != 1 {
		t.Errorf("report = %v, broken = %v, err = %v, want the leak of the goroutine", rep, broken, err)
	}
}

// After the analyzers, the driver asks package outcome about the doubts of the findings. The limit counts this work together with that of the
// analyzers: if they leave no unit, these questions stop the analysis, and the package has no findings.
func TestWorkLimitAfterAnalyzers(t *testing.T) {
	const src = `package main

import "net/http"

type counter struct{ n int }

func (c *counter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := check(r.Method); err != nil {
		return
	}
	c.add()
}

func (c *counter) add() { c.n++ }

type failure struct{}

func (failure) Error() string { return "" }

func check(method string) error {
	if method != "GET" {
		return failure{}
	}
	return nil
}

func main() {
	http.ListenAndServe("", &counter{})
}
`
	testModule(t, nil)
	defer func(limit int64) { maxWork = limit }(maxWork)
	s := testSuite(t, report.RuleRequestRace)
	cache := t.TempDir() // for the standard library
	free, complete := 0, false
	last := &analysis.Analyzer{Name: "last", Doc: "leaves only the free units", Requires: append(slices.Clone(s.Analyzers), engine.Analyzer),
		Run: func(pass *analysis.Pass) (any, error) {
			engine.Work(pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs[0], int(maxWork)-free)
			complete = true
			return nil, nil
		}}
	s.Analyzers = append(slices.Clone(s.Analyzers), last)
	run := func(units int) (findings int, broken error) {
		free, complete = units, false
		writeFile(t, "app/app.go", src+fmt.Sprintf("// %d\n", units)) // the cache has no result for this text
		rep, broken, err := Run(t.Context(), s, []string{"./..."}, Options{Jobs: 4, CacheDir: cache})
		if err != nil {
			t.Fatal(err)
		}
		if rep != nil {
			findings = len(rep.Findings)
		}
		return findings, broken
	}
	needed := sort.Search(1<<12, func(units int) bool { run(units); return complete }) // for the analyzers
	if n, broken := run(needed); n != 0 || broken == nil || !strings.Contains(broken.Error(), "too much work") {
		t.Errorf("%d findings, broken = %v with the units of the analyzers, want the limit", n, broken)
	}
	if n, broken := run(1 << 12); n != 1 || broken != nil {
		t.Errorf("%d findings, broken = %v with more units, want the race", n, broken)
	}
}

// The second analysis of a package, which decides the doubts of its findings, can also fail.
func TestInternalErrorInSecondAnalysis(t *testing.T) {
	testModule(t, map[string]string{"dep/dep.go": racyDep, "app/app.go": depUser})
	s := testSuite(t, report.RuleGoroutineRace)
	l, err := load(t.Context(), listQuery{dir: "", patterns: []string{"./dep", "./app"}}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r, err := analyze(t.Context(), s, l.good, nil, Options{Jobs: 4, Progress: noProgress{}})
	if err != nil {
		t.Fatal(err)
	}
	analyze := reach.Analyzer.Run
	defer func() { reach.Analyzer.Run = analyze }()
	reach.Analyzer.Run = func(pass *analysis.Pass) (any, error) {
		if pass.Pkg.Path() == "example.com/m/app" {
			panic("defect")
		}
		return analyze(pass)
	}
	for _, n := range r.roots {
		n.cached = false
		if _, err := r.process(n); err != nil {
			t.Fatal(err)
		}
	}
	if res := r.results(); len(res.missing) != 1 || res.missing[0].Package != "example.com/m/app" || res.packages != 1 || len(res.findings) != 0 {
		t.Errorf("want only the results of dep, got %+v", res)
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
			rep, _, err := Run(ctx, s, []string{"./app"}, Options{Jobs: 4, Progress: hook(func() { cancel(stop) })})
			if !errors.Is(err, stop) || rep != nil {
				t.Errorf("report = %v, err = %v, want the cause of the end", rep, err)
			}
		})
	}
	rep, broken, err := Run(t.Context(), s, []string{"./app"}, Options{Jobs: 4})
	if err != nil || broken != nil || len(rep.Findings) != 1 {
		t.Errorf("report = %v, broken = %v, err = %v", rep, broken, err)
	}
}

// A package that does not compile can have the code that makes a defect possible. The run
// must then not use the other packages to show that there is no defect.
func TestRefutationNeedsAllPackages(t *testing.T) {
	const other = `package other

import "example.com/m/store"

var shared = &store.Log{}

func Start() { go shared.Inc(); shared.Configure(1) }

func Empty() *store.Store { return &store.Store{} }
`
	// What the packages without errors show is evidence in each case.
	const proven = report.RuleRequestRace + " (*Store).ServeHTTP " + report.ConfidenceProven
	const outlier, lazy = report.RuleUnlockedOutlier + " (*Log).Configure:Log.n", report.RuleLazyInitRace + " (*Store).ServeHTTP"
	cache := t.TempDir() // the cases share the results of the standard library
	t.Setenv("GOWORK", "off")
	t.Setenv("GOFLAGS", "")
	for _, tc := range []struct {
		name, other string // other is the source of a package, or ""
		broken      bool
		refuted     bool   // the findings outlier and lazy are not in the report
		defect      string // the package that gotcha cannot analyze, or ""
	}{
		{name: "all the packages", refuted: true},
		{name: "a package with the defects", other: other},
		{name: "a package with an error", other: other + "\nvar x int = shared\n", broken: true},
		{name: "a package that gotcha cannot analyze", other: other, broken: true, defect: "example.com/m/other"},
		// The findings then have a doubt, but the run has the summary of each package of the module.
		{name: "a dependency that gotcha cannot analyze", broken: true, refuted: true, defect: "sync/atomic"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files := map[string]string{
				"store/store.go": `package store

import (
	"net/http"
	"sync"
)

type Log struct {
	mu sync.Mutex
	n  int
}

func (l *Log) Configure(n int) { l.n = n }

func (l *Log) Inc()      { l.mu.Lock(); l.n++; l.mu.Unlock() }
func (l *Log) Get() int  { l.mu.Lock(); defer l.mu.Unlock(); return l.n }
func (l *Log) Get2() int { l.mu.Lock(); defer l.mu.Unlock(); return l.n + 1 }
func (l *Log) Get3() int { l.mu.Lock(); defer l.mu.Unlock(); return l.n + 2 }

type Store struct {
	Env  *int
	hits int
}

func New() *Store { return &Store{Env: new(int)} }

func (s *Store) ServeHTTP(http.ResponseWriter, *http.Request) {
	if s.Env == nil {
		s.Env = new(int)
	}
	s.hits++
}
`,
				"main.go": `package main

import (
	"net/http"

	"example.com/m/store"
)

func main() {
	l := &store.Log{}
	l.Configure(1)
	go l.Inc()
	http.ListenAndServe("localhost:0", store.New())
}
`,
			}
			if tc.other != "" {
				files["other/other.go"] = tc.other
			}
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/m\n\ngo 1.24\n")
			for name, src := range files {
				writeFile(t, filepath.Join(dir, name), src)
			}
			s := testSuite(t, report.RuleUnlockedOutlier, report.RuleLazyInitRace, report.RuleRequestRace)
			defect := &analysis.Analyzer{Name: "defect", Doc: "defect", Run: func(pass *analysis.Pass) (any, error) {
				if pass.Pkg.Path() == tc.defect {
					panic("defect")
				}
				return nil, nil
			}}
			s.Analyzers = append(slices.Clone(s.Analyzers), defect)
			s.DepAnalyzers = append(slices.Clone(s.DepAnalyzers), defect)
			cache := cache
			if tc.defect != "" {
				cache = t.TempDir() // the other cases store the package without a defect
			}
			for _, run := range []string{"first run", "run with the cache"} {
				rep, broken, err := Run(t.Context(), s, []string{"./..."}, Options{Dir: dir, Jobs: 4, CacheDir: cache})
				if err != nil || (broken != nil) != tc.broken {
					t.Fatalf("%s: err = %v, broken = %v", run, err, broken)
				}
				got := make(map[string]bool)
				for _, f := range rep.Findings {
					got[f.Rule+" "+f.Symbol] = true
					got[f.Rule+" "+f.Symbol+" "+f.Confidence] = true
				}
				for name, want := range map[string]bool{proven: tc.defect != "sync/atomic", outlier: !tc.refuted, lazy: !tc.refuted} {
					if got[name] != want {
						t.Errorf("%s: found %q = %v, want %v: %v", run, name, got[name], want, got)
					}
				}
			}
		})
	}
}

// Parallel parsing of a package must assign token.Pos ranges in the order of
// its files, so rules that compare positions across files are deterministic.
func TestParseOrderDeterministic(t *testing.T) {
	files := map[string]string{
		"p/a.go": "package p\n\ntype S struct {\n\tpad byte\n\tval int64\n}\n",
	}
	for i := range 24 {
		var b strings.Builder
		b.WriteString("package p\n\nimport \"sync/atomic\"\n\n")
		if i%2 == 0 {
			for range (24 - i) * 80 {
				b.WriteString("// padding comment to vary file size and parse time\n")
			}
		}
		fmt.Fprintf(&b, "func Use%02d(s *S) { atomic.AddInt64(&s.val, 1) }\n", i)
		files[fmt.Sprintf("p/f%02d.go", i)] = b.String()
	}
	testModule(t, files)

	l, err := load(t.Context(), listQuery{dir: "", patterns: []string{"./p"}}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	node := &pkgNode{pkg: l.good[0], isRoot: true}
	paths := node.pkg.CompiledGoFiles
	r := &run{workers: 4, fset: token.NewFileSet()}
	for iter := range 25 {
		parsed, _, err := r.parse(node, false)
		if err != nil {
			t.Fatalf("iter %d: %v", iter, err)
		}
		var tokFiles []*token.File
		for i, f := range parsed {
			tf := r.fset.File(f.FileStart)
			if tf == nil {
				t.Fatalf("iter %d: file %d missing from file set", iter, i)
			}
			if tf.Name() != paths[i] {
				t.Fatalf("iter %d: file %d name = %q, want %q", iter, i, tf.Name(), paths[i])
			}
			if line := r.fset.Position(f.Package).Line; line != 1 {
				t.Fatalf("iter %d: %s package line = %d, want 1", iter, paths[i], line)
			}
			if i > 0 && parsed[i-1].FileEnd >= f.FileStart {
				t.Fatalf("iter %d: %s (%d) is not after %s (%d)",
					iter, filepath.Base(paths[i]), f.FileStart, filepath.Base(paths[i-1]), parsed[i-1].FileEnd)
			}
			tokFiles = append(tokFiles, tf)
		}
		removeFiles(r.fset, tokFiles)
	}

	s := testSuite(t, report.RuleAtomicAlign32)
	for iter := range 5 {
		rep, broken, err := Run(t.Context(), s, []string{"./p"}, Options{Jobs: 4})
		if err != nil || broken != nil {
			t.Fatalf("run %d: err = %v, broken = %v", iter, err, broken)
		}
		if len(rep.Findings) != 1 {
			t.Fatalf("run %d: got %d findings, want 1", iter, len(rep.Findings))
		}
		if got := filepath.Base(rep.Findings[0].File); got != "f00.go" {
			t.Fatalf("run %d: finding file = %q, want f00.go", iter, got)
		}
	}
}

// A panic after the analysis of the packages is an error, and does not end the process.
func TestPanicInCompleteProgram(t *testing.T) {
	var broken *suite.Suite // its methods read a nil pointer
	if _, _, err := (&run{}).settle(t.Context(), broken, true, noProgress{}); err == nil || !strings.Contains(err.Error(), "internal error of gotcha") {
		t.Errorf("err = %v, want an internal error", err)
	}
}

// TestProgressStages checks that Run reports the stages after the analysis of the packages, and reports a 32-bit build check only when one runs.
func TestProgressStages(t *testing.T) {
	testModule(t, map[string]string{
		"clean/a.go": "package clean\n\nfunc F() int { return 1 }\n",
		"align/a.go": "package align\n\nimport \"sync/atomic\"\n\ntype Counter struct {\n\tid int32\n\tn  int64\n}\n\nfunc (c *Counter) Add() { atomic.AddInt64(&c.n, 1) }\n",
	})
	s := testSuite(t, report.RuleAtomicAlign32)
	runStages := func(pattern string) []string {
		t.Helper()
		var stages []string
		_, broken, err := Run(t.Context(), s, []string{pattern}, Options{
			Jobs:     2,
			Progress: hooks{stage: func(name string) { stages = append(stages, name) }},
		})
		if err != nil || broken != nil {
			t.Fatalf("%s: err = %v, broken = %v", pattern, err, broken)
		}
		return stages
	}

	wantClean := []string{"loading packages", "analyzing packages", "settling findings"}
	if got := runStages("./clean"); !slices.Equal(got, wantClean) {
		t.Errorf("clean stages = %v, want %v", got, wantClean)
	}
	wantAlign := append(wantClean, "checking "+platforms32()[0]+" build")
	if got := runStages("./align"); !slices.Equal(got, wantAlign) {
		t.Errorf("align stages = %v, want %v", got, wantAlign)
	}
}

// TestDecideCached checks the shared-load fast path of decide:
//   - an indirect dependency type in a field shared across two roots has one identity,
//   - removing a .types or .facts cache entry before decide falls back cleanly,
//   - Jobs=1 and Jobs=16 produce identical findings.
func TestDecideCached(t *testing.T) {
	testModule(t, map[string]string{
		"leaf/leaf.go": `package leaf

type Item struct {
	Count int
}
`,
		"mid/mid.go": `package mid

import "example.com/m/leaf"

type Holder struct {
	Item *leaf.Item
	Flag bool
}

func (h *Holder) Bump() {
	h.Item.Count++
}
`,
		"r1/r1.go": `package r1

import (
	"net/http"
	"example.com/m/mid"
)

type API struct {
	H *mid.Holder
}

func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "" {
		a.H.Bump()
	}
}
`,
		"r2/r2.go": `package r2

import (
	"net/http"
	"example.com/m/mid"
)

type API struct {
	H *mid.Holder
}

func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if a.H.Flag {
		a.H.Bump()
	}
}
`,
		"main.go": `package main

import (
	"net/http"
	"example.com/m/leaf"
	"example.com/m/mid"
	"example.com/m/r1"
	"example.com/m/r2"
)

func main() {
	h := &mid.Holder{Item: &leaf.Item{}}
	http.Handle("/1", &r1.API{H: h})
	http.Handle("/2", &r2.API{H: h})
	http.ListenAndServe(":0", nil)
}
`,
	})

	s := testSuite(t, report.RuleRequestRace)
	noCache, broken, err := Run(t.Context(), s, []string{"./..."}, Options{Jobs: 2})
	if err != nil || broken != nil {
		t.Fatalf("no-cache: err = %v, broken = %v", err, broken)
	}
	wantJSON, _ := json.Marshal(noCache.Findings)

	// Cached run with Jobs=1 and Jobs=16 must match no-cache run.
	for _, jobs := range []int{1, 16} {
		cacheDir := t.TempDir()
		rep, broken, err := Run(t.Context(), s, []string{"./..."}, Options{Jobs: jobs, CacheDir: cacheDir})
		if err != nil || broken != nil {
			t.Fatalf("jobs=%d: err = %v, broken = %v", jobs, err, broken)
		}
		gotJSON, _ := json.Marshal(rep.Findings)
		if !bytes.Equal(gotJSON, wantJSON) {
			t.Fatalf("jobs=%d findings differ:\nwant: %s\ngot:  %s", jobs, wantJSON, gotJSON)
		}
	}

	// Deleting .types or .facts right before settling must fall back cleanly.
	for _, ext := range []string{"*.types", "*.facts"} {
		cacheDir := t.TempDir()
		removed := false
		rep, broken, err := Run(t.Context(), s, []string{"./..."}, Options{
			Jobs:     2,
			CacheDir: cacheDir,
			Progress: hooks{stage: func(name string) {
				if name == "settling findings" && !removed {
					removed = true
					matches, _ := filepath.Glob(filepath.Join(cacheDir, "*", ext))
					for _, m := range matches {
						os.Remove(m)
					}
				}
			}},
		})
		if err != nil || broken != nil {
			t.Fatalf("remove %s: err = %v, broken = %v", ext, err, broken)
		}
		gotJSON, _ := json.Marshal(rep.Findings)
		if !bytes.Equal(gotJSON, wantJSON) {
			t.Fatalf("remove %s findings differ:\nwant: %s\ngot:  %s", ext, wantJSON, gotJSON)
		}
	}
}

type decideProgress struct {
	noProgress
	settling   bool
	decideRuns int
	usedDeps   bool
}

func (p *decideProgress) Stage(name string) {
	if name == "settling findings" {
		p.settling = true
	}
}

func (p *decideProgress) Packages(_ int, withDeps bool) {
	if p.settling {
		p.decideRuns++
		p.usedDeps = p.usedDeps || withDeps
	}
}

// TestDecideAfterContentHit verifies that when a direct dependency of a decide
// root got a content-key cache hit (and thus wrote no .types file), loadImports
// still succeeds without falling back to selectWork/processAll.
func TestDecideAfterContentHit(t *testing.T) {
	testModule(t, map[string]string{
		"leaf/leaf.go": `package leaf

type Item struct {
	Count int
}
`,
		"mid/mid.go": `package mid

import "example.com/m/leaf"

type Holder struct {
	Item *leaf.Item
	Flag bool
}

func (h *Holder) Bump() {
	h.Item.Count++
}
`,
		"r1/r1.go": `package r1

import (
	"net/http"
	"example.com/m/mid"
)

type API struct {
	H *mid.Holder
}

func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "" {
		a.H.Bump()
	}
}
`,
		"main.go": `package main

import (
	"net/http"
	"example.com/m/leaf"
	"example.com/m/mid"
	"example.com/m/r1"
)

func main() {
	h := &mid.Holder{Item: &leaf.Item{}}
	http.Handle("/1", &r1.API{H: h})
	http.ListenAndServe(":0", nil)
}
`,
	})

	s := testSuite(t, report.RuleRequestRace)
	cacheDir := t.TempDir()
	if _, broken, err := Run(t.Context(), s, []string{"./..."}, Options{Jobs: 2, CacheDir: cacheDir}); err != nil || broken != nil {
		t.Fatalf("cold: err = %v, broken = %v", err, broken)
	}

	// Edit leaf (so mid gets a content-key hit and skips .types) and r1 (so r1
	// re-analyzes and enters decide with mid as a direct dependency).
	for _, p := range []string{"leaf/leaf.go", "r1/r1.go"} {
		src, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, append([]byte("// edited\n"), src...), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	var prog decideProgress
	rep, broken, err := Run(t.Context(), s, []string{"./..."}, Options{Jobs: 2, CacheDir: cacheDir, Progress: &prog})
	if err != nil || broken != nil {
		t.Fatalf("cached edit: err = %v, broken = %v", err, broken)
	}
	if prog.decideRuns == 0 {
		t.Fatal("decide did not run")
	}
	if prog.usedDeps {
		t.Fatal("decide fell back to selectWork/processAll instead of using loadImports")
	}

	noCache, broken, err := Run(t.Context(), s, []string{"./..."}, Options{Jobs: 2})
	if err != nil || broken != nil {
		t.Fatalf("no-cache: err = %v, broken = %v", err, broken)
	}
	gotJSON, _ := json.Marshal(rep.Findings)
	wantJSON, _ := json.Marshal(noCache.Findings)
	if !bytes.Equal(gotJSON, wantJSON) {
		t.Fatalf("findings differ:\nwant: %s\ngot:  %s", wantJSON, gotJSON)
	}
}

// TestDecideCachedTestVariants checks that loadImports detects two package
// variants sharing one PkgPath (such as "mid" and "mid [mid.test]" under
// --include-tests) and falls back cleanly without colliding.
func TestDecideCachedTestVariants(t *testing.T) {
	testModule(t, map[string]string{
		"mid/mid.go": `package mid

type Box struct {
	N int
}

func (b *Box) Bump() { b.N++ }
`,
		"mid/mid_test.go": `package mid

import "testing"

func (b *Box) BumpInTest() { b.N++ }

func TestBox(t *testing.T) {
	var b Box
	b.BumpInTest()
}
`,
		"mid/ext_test.go": `package mid_test

import (
	"net/http"
	"testing"
	"example.com/m/mid"
)

type API struct{ B *mid.Box }

func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "" {
		a.B.Bump()
	}
}

func TestExt(t *testing.T) {
	http.Handle("/", &API{B: &mid.Box{}})
}
`,
		"app/app.go": `package app

import (
	"net/http"
	"example.com/m/mid"
)

type API struct{ B *mid.Box }

func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "" {
		a.B.Bump()
	}
}

func Start() {
	http.Handle("/", &API{B: &mid.Box{}})
	http.ListenAndServe(":0", nil)
}
`,
	})

	s, err := suite.New(suite.Config{
		Enable:       []string{report.RuleRequestRace},
		IncludeTests: true,
		Locks:        locks.DefaultConfig(),
	})
	if err != nil {
		t.Fatal(err)
	}
	noCache, broken, err := Run(t.Context(), s, []string{"./..."}, Options{Jobs: 2})
	if err != nil || broken != nil {
		t.Fatalf("no-cache: err = %v, broken = %v", err, broken)
	}
	withCache, broken, err := Run(t.Context(), s, []string{"./..."}, Options{Jobs: 2, CacheDir: t.TempDir()})
	if err != nil || broken != nil {
		t.Fatalf("with-cache: err = %v, broken = %v", err, broken)
	}
	wantJSON, _ := json.Marshal(noCache.Findings)
	gotJSON, _ := json.Marshal(withCache.Findings)
	if !bytes.Equal(gotJSON, wantJSON) {
		t.Fatalf("findings differ with --include-tests:\nwant: %s\ngot:  %s", wantJSON, gotJSON)
	}

	// Also verify loadImports directly rejects two distinct nodes with one PkgPath.
	d1 := &pkgNode{pkg: &packages.Package{ID: "example.com/m/mid", PkgPath: "example.com/m/mid"}}
	d2 := &pkgNode{pkg: &packages.Package{ID: "example.com/m/mid [example.com/m/mid.test]", PkgPath: "example.com/m/mid"}}
	r1 := &pkgNode{pkg: &packages.Package{ID: "r1", PkgPath: "r1"}, deps: []*pkgNode{d1}}
	r2 := &pkgNode{pkg: &packages.Package{ID: "r2", PkgPath: "r2"}, deps: []*pkgNode{d2}}
	r := &run{workers: 2}
	if _, ok, err := r.loadImports(t.Context(), []*pkgNode{r1, r2}); ok || err != nil {
		t.Fatalf("loadImports with colliding variants = (ok=%v, err=%v), want (false, nil)", ok, err)
	}
}

// A round of decide must give each root the facts that the usual way gives it: also those of an indirect dependency that no type of a
// direct import uses, and not those of packages that only another root imports.
func TestLoadImportsFacts(t *testing.T) {
	testModule(t, map[string]string{
		"lib/leaf/leaf.go": "package leaf\n\ntype Job interface{ Run() }\n\nvar Jobs []Job\n",
		// The package runs the methods of another package, which only its package fact tells.
		"lib/hub/hub.go": "package hub\n\nimport \"example.com/m/lib/leaf\"\n\nfunc Start() {\n\tfor _, j := range leaf.Jobs {\n\t\tgo j.Run()\n\t}\n}\n",
		"mid/mid.go":     "package mid\n\nimport \"example.com/m/lib/hub\"\n\nfunc Start() { hub.Start() }\n",
		"other/other.go": "package other\n\nimport \"os\"\n\nfunc Exit() { os.Exit(1) }\n",
		"r1/r1.go":       "package r1\n\nimport \"example.com/m/mid\"\n\nfunc Start() { mid.Start() }\n",
		"r2/r2.go":       "package r2\n\nimport \"example.com/m/other\"\n\nfunc Start() { other.Exit() }\n",
	})
	s := testSuite(t, report.RuleRequestRace)
	l, err := load(t.Context(), listQuery{dir: ".", patterns: []string{"./..."}}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r, err := analyze(t.Context(), s, l.good, openCache(t.TempDir(), "", s, "", time.Now()), Options{Jobs: 4, Progress: noProgress{}})
	if err != nil {
		t.Fatal(err)
	}
	nodes := make(map[string]*pkgNode)
	for _, n := range r.all {
		nodes[strings.TrimPrefix(n.pkg.PkgPath, "example.com/m/")] = n
	}
	roots := []*pkgNode{nodes["r1"], nodes["r2"]}
	loaded, ok, err := r.loadImports(t.Context(), roots)
	if !ok || err != nil {
		t.Fatalf("loadImports = (ok=%v, err=%v), want (true, nil)", ok, err)
	}
	hasCallbacks := false
	for _, n := range roots {
		want := make(map[string]int)
		var add func(n *pkgNode)
		add = func(n *pkgNode) {
			for _, dep := range n.deps {
				if _, isKnown := want[dep.pkg.PkgPath]; !isKnown && dep.pkg.PkgPath != "unsafe" {
					want[dep.pkg.PkgPath] = 0
					if f, ok := r.cache.facts(dep); !ok {
						t.Fatalf("the cache does not have the facts of %s", dep.pkg.PkgPath)
					} else if f != nil {
						want[dep.pkg.PkgPath] = len(f.pkgFacts) + len(f.objFacts)
					}
					add(dep)
				}
			}
		}
		add(n)
		maps.DeleteFunc(want, func(_ string, facts int) bool { return facts == 0 })
		imported, without := loaded.dependencies(n)
		got := make(map[string]int)
		for pkg, f := range imported {
			got[pkg.Path()] = len(f.pkgFacts) + len(f.objFacts)
			for _, e := range f.pkgFacts {
				_, isCallbacks := e.fact.(*facts.Callbacks)
				hasCallbacks = hasCallbacks || isCallbacks && n == nodes["r1"] && pkg.Path() == "example.com/m/lib/hub"
			}
		}
		if !maps.Equal(got, want) || len(without) > 0 {
			t.Errorf("%s gets the facts %v without %v, want %v", n.pkg.PkgPath, got, without, want)
		}
	}
	if !hasCallbacks {
		t.Error("r1 does not get the callbacks of hub")
	}

	nodes["lib/hub"].defect = errors.New("defect")
	if loaded, ok, err = r.loadImports(t.Context(), roots); !ok || err != nil {
		t.Fatalf("with a defect: loadImports = (ok=%v, err=%v), want (true, nil)", ok, err)
	}
	if _, without := loaded.dependencies(nodes["r1"]); !slices.Equal(without, []string{"example.com/m/lib/hub"}) {
		t.Errorf("r1 is without %v, want the package hub", without)
	}
	if _, without := loaded.dependencies(nodes["r2"]); len(without) > 0 {
		t.Errorf("r2 is without %v, want none", without)
	}
}
