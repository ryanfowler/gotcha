package driver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/tools/go/packages"
)

// listText describes all of a list that an analysis can use.
func listText(pkgs []*packages.Package) string {
	var b strings.Builder
	for _, pkg := range pkgs {
		fmt.Fprintln(&b, "root", pkg.ID)
	}
	seen := make(map[string]bool)
	packages.Visit(pkgs, nil, func(pkg *packages.Package) {
		if seen[pkg.ID] {
			b.WriteString("the list has two packages with the ID " + pkg.ID)
		}
		seen[pkg.ID] = true
		var imports []string
		for _, path := range slices.Sorted(maps.Keys(pkg.Imports)) {
			imports = append(imports, path+" = "+pkg.Imports[path].ID)
		}
		data, err := json.Marshal(struct {
			ID, Name, PkgPath, Dir, ForTest                string
			GoFiles, Compiled, OtherFiles, Ignored, Import []string
			Errors                                         []packages.Error
			Module                                         *packages.Module
			Sizes                                          string
		}{pkg.ID, pkg.Name, pkg.PkgPath, pkg.Dir, pkg.ForTest, pkg.GoFiles, pkg.CompiledGoFiles, pkg.OtherFiles, pkg.IgnoredFiles, imports, pkg.Errors, pkg.Module, fmt.Sprintf("%+v", pkg.TypesSizes)})
		if err != nil {
			panic(err)
		}
		b.Write(data)
		b.WriteByte('\n')
	})
	return b.String()
}

// listTest compares the lists of the cache with those of the go command. Its methods can run at the same time for different
// modules, so they do not use a testing.T.
type listTest struct {
	query listQuery
	cache string
}

// prepareLists sets what all list tests of t need.
func prepareLists(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" {
		t.Skip("this system does not give the change time of a file")
	}
	old := stableAge
	stableAge = 30 * time.Millisecond
	t.Cleanup(func() { stableAge = old })
	for name, value := range map[string]string{"GOWORK": "", "GOFLAGS": "", "GOPROXY": "off", "GOPACKAGESDRIVER": "off"} {
		t.Setenv(name, value)
	}
}

// age gives each new file an old modification time. For a file that is less than 2 s old, the go command does not use its own
// index, and it then finds other errors in the files that the build ignores.
func (lt *listTest) age() {
	recent := time.Now().Add(-time.Minute)
	filepath.WalkDir(filepath.Dir(lt.query.dir), func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if info, err := d.Info(); err == nil && info.ModTime().After(recent) {
				old := info.ModTime().Add(-time.Hour)
				os.Chtimes(path, old, old)
			}
		}
		return nil
	})
	time.Sleep(2 * stableAge)
}

// fill puts the list of the packages in the cache.
func (lt *listTest) fill() error {
	lt.age()
	_, err := listPackages(context.Background(), lt.query, lt.cache, time.Now())
	return err
}

// isStored reports whether a run uses the list of the cache.
func (lt *listTest) isStored() bool {
	lt.age()
	p := newProject(context.Background(), lt.query, lt.cache, time.Now())
	if p == nil {
		return false
	}
	l := new(packageList)
	return readGob(p.path, listFileMagic, l) && p.isCurrent(context.Background(), l)
}

// check compares the two lists. used tells whether the cache had a good one. failed tells that the go command makes none.
// After it, the cache has the list.
func (lt *listTest) check() (used, failed bool, err error) {
	used = lt.isStored()
	want, wantErr := lt.query.load(context.Background(), listMode)
	got, gotErr := listPackages(context.Background(), lt.query, lt.cache, time.Now())
	if fmt.Sprint(gotErr) != fmt.Sprint(wantErr) {
		return used, true, fmt.Errorf("err = %v, want %v", gotErr, wantErr)
	} else if gotErr != nil {
		return used, true, nil
	}
	gotLines := strings.Split(listText(got), "\n")
	for try := 0; ; try++ {
		wantLines := strings.Split(listText(want), "\n")
		if slices.Equal(gotLines, wantLines) {
			return used, false, nil
		}
		// For a package with errors, two lists of the go command can have different errors.
		if try < 20 && strings.Contains(listText(want), `"Kind":`) {
			if want, err = lt.query.load(context.Background(), listMode); err != nil {
				return used, true, err
			}
			continue
		}
		onlyIn := func(a, b []string) string {
			return strings.Join(slices.DeleteFunc(slices.Clone(a), func(line string) bool { return slices.Contains(b, line) }), "\n")
		}
		return used, false, fmt.Errorf("the list (from the cache: %v) is wrong:\ngot  %s\nwant %s", used, onlyIn(gotLines, wantLines), onlyIn(wantLines, gotLines))
	}
}

var listFiles = map[string]string{
	"a/a.go":                "// Package a is the first.\npackage a\n\nimport (\n\t\"example.com/m/b\"\n\t\"fmt\"\n)\n\nfunc A() { fmt.Println(b.B) }\n",
	"a/a_test.go":           "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
	"b/b.go":                "package b\n\nvar B = 1\n",
	"b/b_linux.go":          "package b\n\nvar System = 1\n",
	"b/b_other.go":          "//go:build !linux\n\npackage b\n\nvar System = 2\n",
	"c/c.go":                "package c\n\nimport _ \"example.com/dep/x\"\n",
	"c/asm.s":               "// text\n",
	"d/d.go":                "package d\n\nimport _ \"embed\"\n\n//go:embed static\nvar D string\n",
	"d/static/one.txt":      "1",
	"docs/readme.txt":       "text",
	"nested/go.mod":         "module example.com/nested\n\ngo 1.24\n",
	"nested/n.go":           "package nested\n",
	"testdata/t.go":         "package testdata\n",
	"../dep/go.mod":         "module example.com/dep\n\ngo 1.24\n",
	"../dep/x/x.go":         "package x\n",
	"../dep/unused/u.go":    "package unused\n",
	"../other/go.mod":       "module example.com/m/other\n\ngo 1.24\n",
	"../other/deep/deep.go": "package deep\n",
	"e/e.go":                "package e\n\nimport _ \"example.com/m/other/deep\"\n",
}

const listMod = "module example.com/m\n\ngo 1.24\n\nrequire (\n\texample.com/dep v1.0.0\n\texample.com/m/other v1.0.0\n)\n\n" +
	"replace example.com/dep => ../dep\n\nreplace example.com/m/other => ../other\n"

// newListTest makes the module of listFiles in root/m.
func newListTest(root string, tests bool, patterns ...string) (*listTest, error) {
	dir := filepath.Join(root, "m")
	for name, src := range listFiles {
		if err := write(name, src)(dir); err != nil {
			return nil, err
		}
	}
	return &listTest{listQuery{dir: dir, patterns: patterns, tests: tests}, filepath.Join(root, "cache")}, write("go.mod", listMod)(dir)
}

// A listChange changes files of the module in dir.
type listChange func(dir string) error

func write(name, src string) listChange {
	return func(dir string) error {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		return os.WriteFile(path, []byte(src), 0o644)
	}
}

func remove(name string) listChange {
	return func(dir string) error { return os.RemoveAll(filepath.Join(dir, name)) }
}

func rename(from, to string) listChange {
	return func(dir string) error { return os.Rename(filepath.Join(dir, from), filepath.Join(dir, to)) }
}

func link(to, name string) listChange {
	return func(dir string) error { return os.Symlink(to, filepath.Join(dir, name)) }
}

func TestListFromCache(t *testing.T) {
	prepareLists(t)
	cases := []struct {
		name   string
		change listChange
		stays  bool // the cache must use the old list without tests
		tested bool // and also with tests
	}{
		{"no change", func(string) error { return nil }, true, true},
		{"new body", write("b/b.go", "package b\n\nvar B = 2\n\nfunc New() {}\n"), true, true},
		{"new body, written to a new file", func(dir string) error {
			return errors.Join(write("b/tmp", "package b\n\nvar B = 3\n")(dir), rename("b/tmp", "b/b.go")(dir))
		}, true, true},
		{"new import", write("b/b.go", "package b\n\nimport _ \"os\"\n\nvar B = 1\n"), false, false},
		{"new package name", write("b/b.go", "package bb\n\nvar B = 1\n"), false, false},
		{"new build constraint", write("b/b.go", "//go:build never\n\npackage b\n"), false, false},
		{"wrong syntax", write("b/b.go", "package b\n\nimpor \"os\"\n"), false, false},
		{"import of C", write("b/b.go", "package b\n\n// int x;\nimport \"C\"\n\nvar B = C.x\n"), false, false},
		{"first embed", write("b/b.go", "package b\n\nimport _ \"embed\"\n\n//go:embed b.go\nvar B string\n"), false, false},
		{"other embed without a file", write("d/d.go", "package d\n\nimport _ \"embed\"\n\n//go:embed missing\nvar D string\n"), true, true},
		{"other embed with a file", write("d/d.go", "package d\n\nimport _ \"embed\"\n\n//go:embed static/one.txt\nvar D string\n"), true, true},
		{"new embedded file", write("d/static/two.txt", "2"), true, true},
		{"removed embedded files", remove("d/static"), true, true},
		{"new file", write("b/new.go", "package b\n"), false, false},
		{"new file that the build ignores", write("b/b_plan9.go", "package b\n"), false, false},
		{"new header of C", write("b/b.h", ""), false, false},
		{"new text file", write("b/notes.txt", ""), true, true},
		{"new hidden file", write("b/.b.go.swp", ""), true, true},
		{"removed file", remove("b/b_linux.go"), false, false},
		{"renamed file", rename("b/b_linux.go", "b/b_unix.go"), false, false},
		{"new package", write("new/deep/n.go", "package deep\n"), false, false},
		{"new package for a later change", write("docs/d.go", "package docs\n"), false, false},
		{"new package in testdata", write("testdata/x/x.go", "package x\n"), true, true},
		{"new directory without source files", write("new/deep/readme.txt", "text"), true, true},
		{"removed package", remove("d"), false, false},
		{"removed directory without source files", remove("docs"), true, true},
		{"renamed directory", rename("b", "bb"), false, false},
		{"package that two modules have", write("other/deep/d.go", "package deep\n"), false, false},
		{"directory of a different module", write("other/readme.txt", ""), false, false},
		{"new module in the tree", write("b/go.mod", "module example.com/b\n"), false, false},
		{"module in the tree goes away", remove("nested/go.mod"), false, false},
		{"new package of a module in the tree", write("nested/p/p.go", "package p\n"), true, true},
		{"symbolic link to a directory", link("../b", "docs/b"), true, true},
		{"symbolic link to a source file", link("../b/b.go", "docs/b.go"), false, false},
		{"symbolic link gives a package", link("../other", "other"), false, false},
		{"new go.mod", write("go.mod", listMod+"\n// text\n"), false, false},
		{"new go.sum", write("go.sum", ""), false, false},
		{"new replaced module", write("../dep/go.mod", "module example.com/dep\n\ngo 1.24\n\n// text\n"), false, false},
		{"new import in a replaced module", write("../dep/x/x.go", "package x\n\nimport _ \"os\"\n"), false, false},
		{"new body in a replaced module", write("../dep/x/x.go", "package x\n\nvar X = 1\n"), true, true},
		{"removed replaced package", remove("../dep/x"), false, false},
		{"new package that nothing imports in a replaced module", write("../dep/y/y.go", "package y\n"), true, true},
		{"new directory vendor", write("vendor/modules.txt", ""), false, false},
		{"new empty directory vendor", func(dir string) error { return os.Mkdir(filepath.Join(dir, "vendor"), 0o755) }, false, false},
		{"new workspace", write("go.work", "go 1.24\n\nuse .\n"), false, false},
		{"new body of a test", write("a/a_test.go", "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) { t.Log() }\n"), true, true},
		{"new test in a file", write("a/a_test.go", "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\nfunc TestB(t *testing.T) {}\n"), true, false},
		{"test in a comment", write("a/a_test.go", "package a\n\nimport \"testing\"\n\n/*\nfunc TestA(t *testing.T) {}\n*/\nvar _ testing.T\n"), true, false},
		{"wrong test function", write("a/a_test.go", "package a\n\nimport \"testing\"\n\nfunc TestA(t testing.T) {}\n"), true, false},
		{"wrong syntax in the body of a test", write("a/a_test.go", "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {\n"), true, false},
		{"new example", write("a/a_test.go", "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n\nfunc ExampleA() {\n\t// Output: 1\n}\n"), true, false},
		{"new import in a test", write("a/a_test.go", "package a\n\nimport _ \"os\"\n"), true, false},
		{"new embed in a test", write("a/a_test.go", "package a\n\nimport _ \"embed\"\n\n//go:embed missing\nvar X string\n"), true, false},
		{"new test file", write("b/b_test.go", "package b\n\nimport \"testing\"\n\nfunc TestB(t *testing.T) {}\n"), true, false},
		{"new external test", write("b/b_test.go", "package b_test\n\nimport _ \"example.com/m/b\"\n"), true, false},
		{"test becomes external", write("a/a_test.go", "package a_test\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n"), true, false},
		{"removed test", remove("a/a_test.go"), true, false},
		{"test of a wrong package", write("b/b_test.go", "package x\n"), false, false},
		{"test with wrong syntax", write("b/b_test.go", "package b\n\nimport os\n"), false, false},
		{"test with C", write("b/b_test.go", "package b\n\nimport \"C\"\n"), false, false},
		{"test that the build ignores", write("b/b_plan9_test.go", "package b\n"), false, false},
		{"test with a constraint", write("b/b_test.go", "//go:build never\n\npackage b\n"), false, false},
		{"package with only a test", write("docs/d_test.go", "package docs\n"), false, false},
	}
	root := t.TempDir()
	problems := make([]string, 2*len(cases))
	eachParallel(len(problems), runtime.GOMAXPROCS(0), func(i int) {
		tc, tests := cases[i/2], i%2 == 1
		want := tc.stays
		if tests {
			want = tc.tested
		}
		problems[i] = func() string {
			lt, err := newListTest(filepath.Join(root, fmt.Sprint(i)), tests, "./...")
			if err = errors.Join(err, lt.fill()); err == nil {
				err = tc.change(lt.query.dir)
			}
			if err != nil {
				return err.Error()
			}
			used, failed, err := lt.check()
			if err != nil {
				return err.Error()
			}
			if used != want {
				return fmt.Sprintf("the run used the list of the cache: %v, want %v", used, want)
			}
			if !failed && !lt.isStored() {
				return "the run after the change did not use the list of the cache"
			}
			return ""
		}()
	})
	for i, problem := range problems {
		if problem != "" {
			t.Errorf("%s, tests = %v: %s", cases[i/2].name, i%2 == 1, problem)
		}
	}
}

// A pattern does not follow a symbolic link, also if the files behind the link are the same.
func TestListOfLinkedPackage(t *testing.T) {
	prepareLists(t)
	for _, tests := range []bool{false, true} {
		lt, err := newListTest(t.TempDir(), tests, "./...")
		if err = errors.Join(err, lt.fill()); err != nil {
			t.Fatal(err)
		}
		toLink := func(dir string) error { return errors.Join(rename("b", "../moved")(dir), link("../moved", "b")(dir)) }
		toDir := func(dir string) error { return errors.Join(remove("b")(dir), rename("../moved", "b")(dir)) }
		for i, change := range []listChange{toLink, toDir} {
			if err := change(lt.query.dir); err != nil {
				t.Fatal(err)
			}
			if used, _, err := lt.check(); err != nil || used {
				t.Errorf("tests = %v, change %d: used = %v, err = %v", tests, i, used, err)
			}
			if !lt.isStored() {
				t.Errorf("tests = %v, change %d: the next run did not use the list of the cache", tests, i)
			}
		}
	}
}

// The settings of the go command are a part of the key.
func TestListOfSettings(t *testing.T) {
	prepareLists(t)
	lt, err := newListTest(t.TempDir(), false, "./...")
	if err = errors.Join(err, lt.fill()); err != nil {
		t.Fatal(err)
	}
	for _, setting := range [][2]string{{"GOFLAGS", "-tags=x"}, {"GOOS", "plan9"}, {"GOARCH", "386"}, {"CGO_ENABLED", "0"}, {"CGO_CFLAGS", "-O1"}, {"GOEXPERIMENT", "synctest"}} {
		t.Run(setting[0], func(t *testing.T) {
			t.Setenv(setting[0], setting[1])
			if setting[0] == "GOEXPERIMENT" {
				if err := exec.Command("go", "env", "GOOS").Run(); err != nil {
					t.Skip("the go command does not know the experiment")
				}
			}
			if used, _, err := lt.check(); err != nil || used {
				t.Errorf("used = %v, err = %v", used, err)
			}
			if !lt.isStored() {
				t.Error("the cache does not have the list for the setting")
			}
		})
	}
	for _, flags := range []string{"-mod=mod", "-modfile=x.mod", "-overlay=x.json"} {
		t.Setenv("GOFLAGS", flags)
		if p := newProject(t.Context(), lt.query, lt.cache, time.Now()); p != nil {
			t.Errorf("the cache has lists for GOFLAGS=%s", flags)
		}
	}
	t.Setenv("GOFLAGS", "")
	if !lt.isStored() {
		t.Error("the cache lost the list for the first setting")
	}
	t.Setenv("GOPACKAGESDRIVER", "x")
	if lt.isStored() {
		t.Error("the cache has the list of a different driver")
	}
}

func TestNamedDirs(t *testing.T) {
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	for _, tc := range []struct {
		patterns []string
		want     map[string]bool
	}{
		{nil, map[string]bool{dir: false}},
		{[]string{"./..."}, map[string]bool{dir: true}},
		{[]string{"./a", "./a/...", "./b"}, map[string]bool{at("a"): true, at("b"): false}},
		{[]string{"./a/b..."}, map[string]bool{at("a"): true}},
		{[]string{"./a...b/c"}, map[string]bool{dir: true}},
		{[]string{at("a") + "/..."}, map[string]bool{at("a"): true}},
		{[]string{"../..."}, map[string]bool{filepath.Dir(dir): true}},
		{[]string{"./a", "fmt"}, nil},
		{[]string{"all"}, nil},
		{[]string{"a/..."}, nil},
		{[]string{"./a.go"}, nil},
		{[]string{"file=./a"}, nil},
	} {
		if got := namedDirs(dir, tc.patterns); !maps.Equal(got, tc.want) || (got == nil) != (tc.want == nil) {
			t.Errorf("%q: %v, want %v", tc.patterns, got, tc.want)
		}
	}
}

func TestHeaderOf(t *testing.T) {
	for _, tc := range []struct{ header, rest string }{
		{"package a", "\n"},
		{"package a", ""},
		{"package a", "; var X = 1"},
		{"// text\n\npackage a // text\n\nimport \"os\"", "\n\n// text\nfunc a() {}"},
		{"package a\nimport (\n\tx \"os\"\n\t. `fmt`\n\n)", "\ntype T int"},
		{"package a\nimport ()\nimport _ \"os\"", "\nconst x = 1 $"},
		{"package a\nimport (\n\t\"os\"; \"fmt\"\n)", "\nvar x = \"import\""},
	} {
		if header, _, ok := headerOf([]byte(tc.header + tc.rest)); !ok || string(header) != tc.header {
			t.Errorf("%q: header = %q, %v, want %q", tc.header+tc.rest, header, ok, tc.header)
		}
	}
	for _, src := range []string{
		"", "package", "package a b", "package a\nimport os", "package a\nimport (\"os\"", "package a\nimpor", "package a\ni", "package a\n$", "package a\n/* text",
		"package a\nimport \"os\" var x int", "package a\nimport \"o\ns\"",
	} {
		if header, _, ok := headerOf([]byte(src)); ok {
			t.Errorf("%q: header = %q, want none", src, header)
		}
	}
}

// An error of a package can go away without a change in the module, and the files of the go command can go away.
func TestListAsksAgain(t *testing.T) {
	prepareLists(t)
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skip("no C compiler")
	}
	outside := t.TempDir() // for what the user installs
	t.Setenv("CPATH", outside)
	t.Setenv("PKG_CONFIG", filepath.Join(outside, "pkg-config"))
	t.Setenv("GOCACHE", t.TempDir())
	t.Setenv("CGO_ENABLED", "1")
	lt, err := newListTest(t.TempDir(), true, "./...")
	if err != nil {
		t.Fatal(err)
	}
	do := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(what string, want bool) {
		t.Helper()
		if used, _, err := lt.check(); err != nil || used != want {
			t.Errorf("%s: used = %v, want %v, err = %v", what, used, want, err)
		}
	}
	dir := lt.query.dir
	do(write("usesc/c.go", "package usesc\n\n// #include <library.h>\nimport \"C\"\n\nvar X C.number\n")(dir))
	do(write("usespc/c.go", "package usespc\n\n// #cgo pkg-config: library\nimport \"C\"\n\nvar X C.int\n")(dir))
	do(write("usesmissing/m.go", "package usesmissing\n\nimport _ \"example.com/missing\"\n")(dir))
	do(write("aboveerror/c.go", "package aboveerror\n\nimport \"C\"\nimport _ \"example.com/m/usesmissing\"\n\nvar X C.int\n")(dir))
	do(write("cycle/c.go", "package cycle\n\nimport _ \"example.com/m/cycle/two\"\n")(dir))
	do(write("cycle/two/c.go", "package two\n\nimport _ \"example.com/m/cycle\"\n")(dir))
	check("first run", false)
	check("no change", true)
	do(write("library.h", "typedef int number;\n")(outside))
	check("new header of a library", false)
	check("no change after the header", true)
	do(write("library.h", "typedef long number;\n")(outside)) // the go command does not see this
	check("new content of the header", true)
	do(write("pkg-config", "#!/bin/sh\n")(outside))
	do(os.Chmod(filepath.Join(outside, "pkg-config"), 0o755))
	check("new library of pkg-config", false)
	check("no change after the library", true)
	do(write("pkg-config", "#!/bin/sh\necho -I/other\n")(outside))
	check("other flags of pkg-config", true) // the content of the files is the same, thus also their names
	do(remove("pkg-config")(outside))
	check("removed pkg-config", true) // the go command uses its own cache
	do(write("usesc/c.go", "package usesc\n\n// #include <library.h>\nimport \"C\"\n\nvar X, Y C.number\n")(dir))
	check("new body of a file with C", false)
	check("no change after the body", true)

	pkgs, err := lt.query.load(t.Context(), listMode)
	do(err)
	removed := 0
	for _, pkg := range pkgs {
		for _, file := range pkg.GoFiles {
			if pkg.ID == "example.com/m/a.test" && filepath.Dir(file) != pkg.Dir {
				do(os.Remove(file))
				removed++
			}
		}
	}
	if removed != 1 {
		t.Errorf("the test has %d main files, want 1", removed)
	}
	check("removed main file of a test", false)
	check("no change after the main file", true)

	p := newProject(t.Context(), lt.query, lt.cache, time.Now())
	data, err := os.ReadFile(p.path)
	do(err)
	data[len(data)/2]++
	do(os.WriteFile(p.path, data, 0o644))
	check("damaged file", false)
	check("no change after the damage", true)
}

// The cache has no list if a file changed when the go command possibly read it.
func TestListOfNewFiles(t *testing.T) {
	prepareLists(t)
	lt, err := newListTest(t.TempDir(), false, "./...")
	if err != nil {
		t.Fatal(err)
	}
	if err := lt.fill(); err != nil || !lt.isStored() {
		t.Fatalf("no list in the cache, err = %v", err)
	}
	stableAge = time.Hour
	lt.cache = t.TempDir()
	if _, err := listPackages(t.Context(), lt.query, lt.cache, time.Now()); err != nil {
		t.Fatal(err)
	}
	stableAge = 30 * time.Millisecond
	if lt.isStored() {
		t.Error("the cache has a list of files that are too new")
	}
}

// The list must be right after each of many random changes.
func TestListAfterRandomChanges(t *testing.T) {
	prepareLists(t)
	modules, steps := 6, 12
	seed := uint64(1)
	if text := os.Getenv("GOTCHA_LIST_SEED"); text != "" { // for a longer test
		if _, err := fmt.Sscan(text, &seed, &steps); err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	problems, used := make([]string, modules), make([]int, modules)
	eachParallel(modules, runtime.GOMAXPROCS(0), func(i int) {
		r := rand.New(rand.NewPCG(seed, uint64(i)))
		var lt *listTest
		var log []string
		for step := range steps {
			if lt == nil {
				var err error
				lt, err = newListTest(filepath.Join(root, fmt.Sprint(i, "-", step)), i%2 == 1, "./...")
				if err = errors.Join(err, lt.fill()); err != nil {
					problems[i] = err.Error()
					return
				}
				log = nil
			}
			for range 1 + r.IntN(2) {
				name, change := randomChange(r)
				if change(lt.query.dir) != nil {
					name += " (failed)"
				}
				log = append(log, name)
			}
			isUsed, failed, err := lt.check()
			if err != nil {
				problems[i] = fmt.Sprintf("module %d: %v\nafter these changes:\n%s", i, err, strings.Join(log, "\n"))
				return
			}
			if isUsed {
				used[i]++
			}
			if failed { // most changes do not repair the module
				lt = nil
			}
		}
	})
	for _, problem := range problems {
		if problem != "" {
			t.Error(problem)
		}
	}
	t.Logf("runs of %d that used the list of the cache: %v", steps, used)
}

func randomChange(r *rand.Rand) (name string, change listChange) {
	pick := func(list ...string) string { return list[r.IntN(len(list))] }
	dir := pick("a", "b", "b", "c", "d", "e", "docs", "new", "new/deep", "testdata/x", "other/deep", "nested", "../dep/x", "../dep/y", "../other/deep", "vendor/example.com/dep/x")
	file := dir + "/" + pick("x.go", "x.go", "y.go", "a.go", "b.go", "x_linux.go", "x_plan9.go", "x_test.go", "y_test.go", "a_test.go", "x_linux_test.go", "x.s", "x.h", "x.txt", "_x.go")
	switch n := r.IntN(20); {
	case n < 11:
		src := pick("", "", "", "", "// text\n\n", "//go:build linux\n\n", "//go:build !linux\n\n")
		pkg := filepath.Base(dir)
		if strings.HasSuffix(file, "_test.go") {
			pkg += pick("", "_test")
		}
		src += "package " + pick(pkg, pkg, pkg, pkg, pkg, pkg, "other") + "\n\n"
		for range r.IntN(3) {
			src += "import _ \"" + pick("os", "fmt", "embed", "C", "example.com/m/a", "example.com/m/b", "example.com/m/new", "example.com/m/new/deep", "example.com/dep/x", "example.com/dep/y",
				"example.com/m/other/deep", "example.com/m/nested", "example.com/m/docs", "example.com/missing", "a b") + "\"\n"
		}
		src += pick("", "", "func F() {}\n", "//go:embed x.txt\nvar X string\n", "import\n", "func TestX(t *testing.T) {}\n", "func TestY(t *testing.T) {}\n", "func TestX(t testing.T) {}\n", "func ExampleX() {\n\t// Output: 1\n}\n", "func (\n")
		return fmt.Sprintf("write %s: %q", file, src), write(file, src)
	case n < 13:
		// Most changes of a user are in the body.
		return "append to " + file, func(root string) error {
			data, err := os.ReadFile(filepath.Join(root, file))
			if err != nil {
				return err
			}
			return write(file, string(data)+"\nvar _ = 1\n")(root)
		}
	case n < 15:
		return "remove " + file, func(root string) error { return os.Remove(filepath.Join(root, file)) }
	case n == 15:
		return "remove " + dir, remove(dir)
	case n == 16:
		to := pick("a", "b", "new", "docs/deep", "testdata/y", "_hidden")
		return "rename " + dir + " to " + to, rename(dir, to)
	case n == 17:
		name := pick("new", "docs/link", "other", "b/l.go")
		to := pick("../b", "b", "../b/b.go", "missing")
		return "link " + name + " to " + to, link(to, name)
	case n == 18:
		name := pick("b", "docs", "nested", "new") + "/go.mod"
		return "write " + name, write(name, "module example.com/"+pick("x", "m/b")+"\n\ngo 1.24\n")
	default:
		text := pick("", "", "\n// text\n", "\nexclude example.com/x v1.0.0\n")
		return "write go.mod with " + text, write("go.mod", listMod+text)
	}
}

// The keys and the content of the files in the cache must not depend on whether a run reads or writes a list. Package gob gives
// numbers to the types in the order of their first use in a process, so this test needs more than one process.
func TestListKeepsKeys(t *testing.T) {
	if dir := os.Getenv("GOTCHA_TEST_LIST_CACHE"); dir != "" {
		_, _, err := Run(t.Context(), testSuite(t), []string{os.Getenv("GOTCHA_TEST_LIST_PATTERN")}, Options{Jobs: 4, CacheDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	testModule(t, map[string]string{"dep/dep.go": racyDep, "app/app.go": depUser})
	time.Sleep(stableAge + 100*time.Millisecond) // a process of the test uses the real time
	// run returns the names of the files in the cache after a run. The names have
	// the keys.
	run := func(cache, pattern string) []string {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestListKeepsKeys$")
		cmd.Env = append(os.Environ(), "GOTCHA_TEST_LIST_CACHE="+cache, "GOTCHA_TEST_LIST_PATTERN="+pattern)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		paths, err := filepath.Glob(filepath.Join(cache, "*", "*"))
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, path := range paths {
			names = append(names, filepath.Base(path))
		}
		return names
	}
	isList := func(name string) bool { return filepath.Ext(name) == ".list" }
	cache := t.TempDir()
	first := run(cache, "./...")
	if !slices.ContainsFunc(first, isList) && runtime.GOOS != "windows" {
		t.Error("the first run wrote no list")
	}
	if second := run(cache, "./..."); !slices.Equal(first, second) {
		t.Errorf("the second run has other keys:\n%q\n%q", first, second)
	}
	// A run without a list has the same keys.
	first = slices.DeleteFunc(first, isList)
	if other := run(t.TempDir(), "example.com/m/..."); !slices.Equal(first, other) {
		t.Errorf("a run without a list has other keys:\n%q\n%q", first, other)
	}
}
