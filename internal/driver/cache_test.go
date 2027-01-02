package driver

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/build"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/gcexportdata"
	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/reach"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestCachePrune(t *testing.T) {
	now := time.Now()
	old, recent := now.Add(-maxUnused-time.Hour), now.Add(-maxUnused+time.Hour)
	key := strings.Repeat("ab", sha256.Size)
	c := &diskCache{dir: t.TempDir()}
	write := func(name string, at time.Time) {
		t.Helper()
		file := filepath.Join(c.dir, filepath.FromSlash(name))
		writeFile(t, file, "")
		if err := os.Chtimes(file, at, at); err != nil {
			t.Fatal(err)
		}
	}
	exists := func(name string) bool {
		_, err := os.Stat(filepath.Join(c.dir, filepath.FromSlash(name)))
		return err == nil
	}
	removed := []string{"ab/" + key + ".facts", "ab/" + key + ".types", "ab/" + key + ".json", "ab/" + key + ".ref", "ab/" + key + ".hashes", "ab/" + key + ".list", "ab/" + tempPrefix + "123"}
	kept := []string{binHashFile, "notes.json", "ab/notes.json", "ab/" + key + ".txt", "cd/" + key + ".json", "src/" + key + ".json", "ab/" + key + "0.json"}
	for _, name := range slices.Concat(removed, kept) {
		write(name, old)
	}
	used := "ab/" + strings.Repeat("ab", sha256.Size-1) + "cd.json"
	write(used, recent)

	c.prune(now)
	for _, name := range removed {
		if exists(name) {
			t.Errorf("%s is old, but the cache keeps it", name)
		}
	}
	for _, name := range append(kept, used) {
		if !exists(name) {
			t.Errorf("the cache removed %s", name)
		}
	}

	// The next run on the same day does not search again.
	write(removed[0], old)
	c.prune(now.Add(time.Hour))
	if !exists(removed[0]) {
		t.Error("the cache searched for old files two times in one day")
	}
	c.prune(now.Add(pruneInterval + time.Minute))
	if exists(removed[0]) {
		t.Error("the cache did not search for old files after one day")
	}

	// A file that a run uses again becomes new.
	write(removed[0], old)
	markUsed(filepath.Join(c.dir, filepath.FromSlash(removed[0])), now)
	c.prune(now.Add(2*pruneInterval + time.Hour))
	if !exists(removed[0]) {
		t.Error("the cache removed a file that a run used")
	}

	var off *diskCache
	off.prune(now)
	(&diskCache{dir: filepath.Join(c.dir, "missing")}).prune(now)
	if exists("missing") {
		t.Error("prune made the directory of the cache")
	}
}

// The cache removes the files that no run used for the longest time until the
// others fit in the limit. It counts and removes only its own files.
func TestCachePruneSize(t *testing.T) {
	const unit = maxCacheBytes / 4
	now := time.Now()
	c := &diskCache{dir: t.TempDir()}
	write := func(name string, size int64, age time.Duration) string {
		t.Helper()
		file := filepath.Join(c.dir, filepath.FromSlash(name))
		writeFile(t, file, "")
		// The file has no data blocks, so it needs no space on the disk.
		if err := os.Truncate(file, size); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
		return file
	}
	entry := func(dir, ext string) string {
		return dir + "/" + strings.Repeat(dir, sha256.Size) + ext
	}
	check := func(label string, files []string, want bool) {
		t.Helper()
		for _, file := range files {
			if _, err := os.Stat(file); (err == nil) != want {
				t.Errorf("%s: %s: exists = %v, want %v", label, file, err == nil, want)
			}
		}
	}

	// These files are old and large, but the cache did not make them, or another
	// run can be writing them.
	others := []string{
		write("notes.json", maxCacheBytes, 100*time.Hour),
		write("aa/notes.json", maxCacheBytes, 100*time.Hour),
		write("aa/"+strings.Repeat("aa", sha256.Size)+".txt", maxCacheBytes, 100*time.Hour),
		write("aa/"+strings.Repeat("bb", sha256.Size)+".json", maxCacheBytes, 100*time.Hour),
		write("src/"+strings.Repeat("aa", sha256.Size)+".json", maxCacheBytes, 100*time.Hour),
		write("aa/"+tempPrefix+"1", maxCacheBytes, time.Hour),
	}
	// The cache removes .types first, then .facts, then .json (oldest first in
	// each group), regardless of names or whether another kind is older.
	oldestTypes := write(entry("bb", ".types"), unit, 10*time.Hour)
	oldestFacts := write(entry("cc", ".facts"), unit, 30*time.Hour)
	olderJSON := write(entry("aa", ".json"), unit, 50*time.Hour)
	newerJSON := write(entry("dd", ".json"), unit, 20*time.Hour)
	expired := write(entry("ee", ".json"), maxCacheBytes, maxUnused+time.Hour)

	// The expired file does not count, and the others are exactly at the limit.
	c.prune(now)
	check("at the limit", []string{expired}, false)
	check("at the limit", slices.Concat(others, []string{oldestTypes, oldestFacts, olderJSON, newerJSON}), true)

	// One more byte is too much. A run that stored nothing does not look again on
	// the same day, but a run that stored a file does.
	tiny := write(entry("ff", ".json"), 1, 0)
	c.prune(now)
	check("nothing stored", []string{oldestTypes}, true)
	c.stored.Store(true)
	c.prune(now)
	check("evicts .types before older .facts and .json", []string{oldestTypes}, false)
	check("keeps .facts and .json", slices.Concat(others, []string{oldestFacts, olderJSON, newerJSON, tiny}), true)

	large := write(entry("ab", ".json"), 2*unit-1, 0)
	c.prune(now)
	check("evicts .facts before older .json", []string{oldestFacts}, false)
	check("keeps older and newer .json", slices.Concat(others, []string{olderJSON, newerJSON, tiny, large}), true)

	extra := write(entry("cd", ".json"), 1, 0)
	c.prune(now)
	check("evicts older .json before newer .json", []string{olderJSON}, false)
	check("keeps newer .json", slices.Concat(others, []string{newerJSON, tiny, large, extra}), true)
}

func TestSchemaFingerprint(t *testing.T) {
	type v1 struct {
		A int `json:"a"`
	}
	type v2 struct {
		A int `json:"b"`
	}
	type v3 struct {
		A int `json:"a"`
		B string
	}
	type recursive struct {
		Next *recursive
		Val  int
	}
	fp1 := schemaFingerprint(reflect.TypeFor[v1]())
	if fp1 != schemaFingerprint(reflect.TypeFor[v1]()) {
		t.Fatal("schemaFingerprint is not deterministic")
	}
	if fp1 == schemaFingerprint(reflect.TypeFor[v2]()) {
		t.Fatal("tag change did not alter schemaFingerprint")
	}
	if fp1 == schemaFingerprint(reflect.TypeFor[v3]()) {
		t.Fatal("field addition did not alter schemaFingerprint")
	}
	if fpRec := schemaFingerprint(reflect.TypeFor[recursive]()); fpRec == "" {
		t.Fatal("recursive type produced empty schemaFingerprint")
	}
	if fpRes := schemaFingerprint(reflect.TypeFor[pkgResult]()); fpRes == "" {
		t.Fatal("pkgResult produced empty schemaFingerprint")
	}

	// Nested struct boundaries must not collide.
	type nested1 struct {
		A struct{ X int }
		Y int
	}
	type nested2 struct {
		A struct {
			X int
			Y int
		}
	}
	if schemaFingerprint(reflect.TypeFor[nested1]()) == schemaFingerprint(reflect.TypeFor[nested2]()) {
		t.Fatal("nested struct boundary collision in schemaFingerprint")
	}

	// Embedded vs named fields and unexported embedded structs must be distinguished.
	type Foo struct{ X int }
	type withEmbedded struct{ Foo }
	type withNamed struct{ Foo Foo }
	if schemaFingerprint(reflect.TypeFor[withEmbedded]()) == schemaFingerprint(reflect.TypeFor[withNamed]()) {
		t.Fatal("embedded and named fields collided in schemaFingerprint")
	}
	type unexpBase1 struct{ Exported int }
	type unexpBase2 struct{ Exported string }
	type derived1 struct{ unexpBase1 }
	type derived2 struct{ unexpBase2 }
	if schemaFingerprint(reflect.TypeFor[derived1]()) == schemaFingerprint(reflect.TypeFor[derived2]()) {
		t.Fatal("unexported embedded struct change did not alter schemaFingerprint")
	}
}

func TestBinaryHashCache(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "cache")
	bin := filepath.Join(dir, "gotcha")
	content1 := strings.Repeat("a", 70*1024)
	writeFile(t, bin, content1)
	now := time.Now()
	old := now.Add(-time.Minute)
	const build1 = "go\tgo1.26.0\nbuild\tvcs.revision=aaaa\n"
	const build2 = "go\tgo1.26.0\nbuild\tvcs.revision=bbbb\n"

	// Recent or constant pre-2009 mtimes do not write or use the disk entry.
	for _, ts := range []time.Time{now.Add(-time.Second), time.Unix(0, 0), time.Unix(1, 0), time.Date(2008, 12, 31, 0, 0, 0, 0, time.UTC)} {
		if err := os.Chtimes(bin, ts, ts); err != nil {
			t.Fatal(err)
		}
		if sum := binaryHashOf(bin, cacheDir, build1, now); sum == "" {
			t.Fatalf("binaryHashOf(%v) returned empty hash", ts)
		}
		if _, err := os.Stat(filepath.Join(cacheDir, binHashFile)); err == nil {
			t.Fatalf("binaryHashOf(%v) wrote cache file for unstable timestamp", ts)
		}
	}

	// Stable file writes the cache entry and returns the same hash.
	if err := os.Chtimes(bin, old, old); err != nil {
		t.Fatal(err)
	}
	sum1 := binaryHashOf(bin, cacheDir, build1, now)
	if _, err := os.Stat(filepath.Join(cacheDir, binHashFile)); err != nil {
		t.Fatalf("expected binary hash cache file: %v", err)
	}
	if got := binaryHashOf(bin, cacheDir, build1, now); got != sum1 {
		t.Fatalf("cached hit got %q, want %q", got, sum1)
	}

	// Same path, size, and mtime with a different build info must re-hash.
	content2 := strings.Repeat("b", len(content1))
	writeFile(t, bin, content2)
	if err := os.Chtimes(bin, old, old); err != nil {
		t.Fatal(err)
	}
	sum2 := binaryHashOf(bin, cacheDir, build2, now)
	if sum2 == "" || sum2 == sum1 {
		t.Fatalf("different build info hash = %q, want different from %q", sum2, sum1)
	}

	// Corrupted cache file falls back to hashing.
	writeFile(t, filepath.Join(cacheDir, binHashFile), "{bad json")
	if got := binaryHashOf(bin, cacheDir, build2, now); got != sum2 {
		t.Fatalf("after corrupt cache got %q, want %q", got, sum2)
	}
}

// A change of a file that the build ignores, or of an assembly file, can change the findings. So a run after the change must not use the old
// results, also if the file is in a dependency. A run without a change must use the cache.
func TestCacheKeyOfOtherFiles(t *testing.T) {
	const (
		guard = `package %s

import (
	"errors"
	"sync"
)

type Store struct{ mu sync.Mutex }

func (s *Store) Open() error {
	s.mu.Lock()
	if err := %sCheck(); err != nil {
		s.mu.Unlock()
		return err
	}
	return nil
}
`
		check = "\nfunc Check() error { return errors.New(\"unsupported\") }\n"
	)
	// A step writes a file, or removes it if the text is empty. want is the number of findings after it.
	type step struct {
		file, text string
		want       int
	}
	local := fmt.Sprintf(guard, "app", "") + check
	imported := strings.Replace(fmt.Sprintf(guard, "app", "dep."), "\t\"errors\"\n\t\"sync\"\n", "\t\"sync\"\n\n\t\"example.com/m/dep\"\n", 1)
	dead := "package app\n\nimport \"sync\"\n\nvar (\n\tmu    sync.Mutex\n\tlevel int\n)\n\n" +
		"func Open() {\n\tif level == 3 {\n\t\tmu.Lock()\n\t\tmu.Lock()\n\t}\n}\n"
	assembly := "app/set_" + runtime.GOARCH + ".s"
	s, cache := testSuite(t, report.RuleMissingUnlock, report.RuleSelfDeadlock), t.TempDir()
	for name, tc := range map[string]struct {
		files map[string]string
		steps []step
	}{
		"ignored": {map[string]string{"app/a.go": local}, []step{
			{"app/a.go", local, 0},
			{"app/other_plan9.go", "package app\n", 1},
			{"app/other_plan9.go", "", 0},
			{"app/tagged.go", "//go:build special\n\npackage app\n", 1},
		}},
		"ignored in dependency": {map[string]string{
			"app/a.go": imported, "dep/a.go": "package dep\n\nimport \"errors\"\n" + check,
		}, []step{
			{"app/a.go", imported, 0},
			{"dep/other_plan9.go", "package dep\n", 1},
			{"dep/other_plan9.go", "", 0},
		}},
		"assembly": {map[string]string{"app/a.go": dead}, []step{
			{"app/a.go", dead, 0},
			{assembly, "// no name\n", 0},
			{assembly, "// MOVQ $3, ·level(SB)\n", 1},
			{assembly, "", 0},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			testModule(t, tc.files)
			results := func() int {
				files, err := filepath.Glob(filepath.Join(cache, "*", "*.json"))
				if err != nil {
					t.Fatal(err)
				}
				return len(files)
			}
			seen := make(map[string]bool) // the states of the files with a stored result
			files := maps.Clone(tc.files)
			for _, step := range tc.steps {
				if step.text == "" {
					if err := os.Remove(step.file); err != nil {
						t.Fatal(err)
					}
					delete(files, step.file)
				} else {
					writeFile(t, step.file, step.text)
					files[step.file] = step.text
				}
				isNew := !seen[fmt.Sprint(files)]
				seen[fmt.Sprint(files)] = true
				for i := range 2 {
					before := results()
					rep, broken, err := Run(t.Context(), s, []string{"./app"}, Options{Jobs: 2, CacheDir: cache})
					if err != nil || broken != nil {
						t.Fatalf("%+v: err = %v, broken = %v", step, err, broken)
					}
					if got := len(rep.Findings); got != step.want {
						t.Errorf("%+v, run %d: %d findings, want %d", step, i, got, step.want)
					}
					if stored := results() > before; stored != (isNew && i == 0) {
						t.Errorf("%+v, run %d: stored a new result: %v", step, i, stored)
					}
				}
			}
		})
	}
}

// An analyzer can read only files whose content is in the key.
func TestSetFiles(t *testing.T) {
	dir := t.TempDir()
	file := func(name string) string {
		path := filepath.Join(dir, name)
		writeFile(t, path, name)
		return path
	}
	pkg := &packages.Package{
		ID: "p", GoFiles: []string{file("a.go")}, CompiledGoFiles: []string{file("a.go"), file("made.go")},
		OtherFiles: []string{file("a.h"), file("a.s")}, IgnoredFiles: []string{file("a_plan9.go"), file("a_plan9.s")},
	}
	pass := new(analysis.Pass)
	setFiles(pass, pkg)
	if want := []string{file("a.s")}; !slices.Equal(pass.OtherFiles, want) {
		t.Errorf("OtherFiles = %q, want %q", pass.OtherFiles, want)
	}
	if !slices.Equal(pass.IgnoredFiles, pkg.IgnoredFiles) {
		t.Errorf("IgnoredFiles = %q, want %q", pass.IgnoredFiles, pkg.IgnoredFiles)
	}
	for name, want := range map[string]bool{
		"a.go": true, "made.go": true, "a.s": true, "a.h": false, "a_plan9.go": false, "a_plan9.s": false,
	} {
		if text, err := pass.ReadFile(file(name)); (err == nil) != want || want && string(text) != name {
			t.Errorf("%s: text = %q, err = %v", name, text, err)
		}
	}

	// The run must see an edit of the assembly file after the keys.
	c := &diskCache{dir: t.TempDir(), loadStart: time.Now().Add(time.Hour)}
	c.hashFiles([]*pkgNode{{pkg: pkg}})
	if !c.verifyUnparsed(pkg) {
		t.Error("no file changed, but verifyUnparsed reports a change")
	}
	writeFile(t, filepath.Join(dir, "a.s"), "new text")
	if c.verifyUnparsed(pkg) {
		t.Error("verifyUnparsed does not see the change of an assembly file")
	}
}

// The variables GOOS and GOARCH change build.Default, but go env -w does not. In both cases, go env shows the same values.
func TestCacheKeyOfBuildDefault(t *testing.T) {
	s := testSuite(t, report.RuleAtomicAlign32)
	before := openCache(t.TempDir(), "", s, "", time.Now())
	old := build.Default.GOARCH
	defer func() { build.Default.GOARCH = old }()
	build.Default.GOARCH = "riscv64"
	after := openCache(t.TempDir(), "", s, "", time.Now())
	if before.configHash == after.configHash || before.factConfigHash == after.factConfigHash {
		t.Error("the keys do not depend on build.Default")
	}
}

// TestCachePkgResultGob checks that gob round-trips pkgResult cleanly, clears
// every field tagged `json:"-"` without changing the live value, and preserves
// zero-value pointers and callArgs.
func TestCachePkgResultGob(t *testing.T) {
	summary := &reach.Summary{
		Package: "example.com/p",
		Needs:   []string{"example.com/dep"},
		Values:  []string{},
		Serving: nil,
		Ifaces:  map[string][]string{},
		Widened: nil,
	}
	// Populate unexported slice elements (call.Args with Set: true and zero
	// claim.Object, and lockAcq.At pointing to a zero claim.Object) via reflect.
	sv := reflect.ValueOf(summary).Elem()
	callsField := sv.FieldByName("Calls")
	callVal := reflect.New(callsField.Type().Elem()).Elem()
	callVal.FieldByName("Caller").SetString("p.F")
	argsField := callVal.FieldByName("Args")
	argVal := reflect.New(argsField.Type().Elem()).Elem()
	argVal.FieldByName("Set").SetBool(true)
	argsField.Set(reflect.Append(argsField, argVal))
	callsField.Set(reflect.Append(callsField, callVal))

	acqsField := sv.FieldByName("LockAcqs")
	acqVal := reflect.New(acqsField.Type().Elem()).Elem()
	acqVal.FieldByName("Func").SetString("p.F")
	acqVal.FieldByName("At").Set(reflect.ValueOf(&claim.Object{}))
	acqsField.Set(reflect.Append(acqsField, acqVal))

	res := pkgResult{
		Findings: []claim.Finding{{
			Finding: report.Finding{
				Rule:    report.RuleResourceLeak,
				Package: "example.com/p",
				Pos:     token.Pos(42),
				Func:    "p.F",
			},
			Func: "claim.F",
		}},
		Reach: summary,
	}

	// Set any other exported field tagged `json:"-"` reachable from pkgResult to
	// a non-zero value so that adding a new `json:"-"` field fails this test.
	var populateIgnored func(v reflect.Value)
	populateIgnored = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Pointer:
			if !v.IsNil() {
				populateIgnored(v.Elem())
			}
		case reflect.Slice:
			for i := range v.Len() {
				populateIgnored(v.Index(i))
			}
		case reflect.Struct:
			typ := v.Type()
			for i := range typ.NumField() {
				f := typ.Field(i)
				fv := v.Field(i)
				if !f.IsExported() {
					continue
				}
				if f.Tag.Get("json") == "-" && fv.IsZero() {
					switch fv.Kind() {
					case reflect.Int, reflect.Int64:
						fv.SetInt(1)
					case reflect.String:
						fv.SetString("ignored")
					case reflect.Bool:
						fv.SetBool(true)
					case reflect.Slice:
						fv.Set(reflect.MakeSlice(fv.Type(), 1, 1))
					}
					continue
				}
				populateIgnored(fv)
			}
		}
	}
	populateIgnored(reflect.ValueOf(&res))

	c := &diskCache{dir: t.TempDir()}
	key := strings.Repeat("ab", sha256.Size)
	c.put(key, res)

	// Live res must remain unchanged.
	if res.Findings[0].Finding.Pos != token.Pos(42) || res.Findings[0].Finding.Func != "p.F" || res.Findings[0].Func != "claim.F" || len(res.Reach.Needs) != 1 {
		t.Fatalf("put modified live pkgResult: Pos=%v Finding.Func=%q Func=%q Needs=%v", res.Findings[0].Finding.Pos, res.Findings[0].Finding.Func, res.Findings[0].Func, res.Reach.Needs)
	}

	got, ok := c.get(key)
	if !ok {
		t.Fatal("cache get missed")
	}
	if got.Findings[0].Func != "claim.F" {
		t.Errorf("decoded claim.Finding.Func = %q, want %q", got.Findings[0].Func, "claim.F")
	}

	// Every field tagged `json:"-"` must be zero in the decoded result.
	var checkIgnored func(v reflect.Value, path string)
	checkIgnored = func(v reflect.Value, path string) {
		switch v.Kind() {
		case reflect.Pointer:
			if !v.IsNil() {
				checkIgnored(v.Elem(), path)
			}
		case reflect.Slice:
			for i := range v.Len() {
				checkIgnored(v.Index(i), fmt.Sprintf("%s[%d]", path, i))
			}
		case reflect.Struct:
			typ := v.Type()
			for i := range typ.NumField() {
				f := typ.Field(i)
				if !f.IsExported() {
					continue
				}
				fv := v.Field(i)
				fp := path + "." + f.Name
				if f.Tag.Get("json") == "-" {
					if !fv.IsZero() {
						t.Errorf("cached field %s (json:\"-\") = %v, want zero", fp, fv.Interface())
					}
					continue
				}
				checkIgnored(fv, fp)
			}
		}
	}
	checkIgnored(reflect.ValueOf(&got), "pkgResult")

	// Verify callArg{Set: true} with zero claim.Object and lockAcq.At -> zero claim.Object.
	gsv := reflect.ValueOf(got.Reach).Elem()
	gArgs := gsv.FieldByName("Calls").Index(0).FieldByName("Args")
	if gArgs.Len() != 1 || !gArgs.Index(0).FieldByName("Set").Bool() || !gArgs.Index(0).FieldByName("Object").IsZero() {
		t.Errorf("decoded call.Args = %+v, want [{Object:{} Set:true}]", gArgs.Interface())
	}
	gAt := gsv.FieldByName("LockAcqs").Index(0).FieldByName("At")
	if gAt.IsNil() || !gAt.Elem().IsZero() {
		t.Errorf("decoded lockAcq.At = %+v, want non-nil pointer to zero Object", gAt.Interface())
	}
	if len(got.Reach.Values) != 0 || len(got.Reach.Serving) != 0 || len(got.Reach.Ifaces) != 0 || len(got.Reach.Widened) != 0 {
		t.Errorf("empty/nil slices or maps changed: %+v", got.Reach)
	}

	// A corrupted payload with valid framing must return a miss without
	// poisoning the pooled decoder for subsequent reads.
	badKey := strings.Repeat("cd", sha256.Size)
	writeFramed(c.entryPath(badKey), resultFileMagic, []byte{0xff, 0x00, 0x01})
	if _, ok := c.get(badKey); ok {
		t.Fatal("c.get(badKey) succeeded on corrupted gob payload")
	}
	if _, ok := c.get(key); !ok {
		t.Fatal("c.get(key) failed after decoding a corrupted payload")
	}
}

func checkSourcePkg(t *testing.T, path, src string) (*token.FileSet, *types.Package) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	conf := types.Config{Importer: importer.Default()}
	pkg, err := conf.Check(path, fset, []*ast.File{f}, nil)
	if err != nil {
		t.Fatalf("typecheck: %v", err)
	}
	return fset, pkg
}

func TestTypeNoPosExportDataMatchesCompact(t *testing.T) {
	baseSrc := `package p

import "io"

const (
	Untyped = 1
	Typed   int64 = 1
	Str     = "hello"
)

type Embedded struct {
	hidden int
}

type Box[T ~int | ~string] struct {
	Embedded
	Val T ` + "`json:\"val\"`" + `
	r   io.Reader
}

func (b *Box[T]) Get() T { return b.Val }
func (b *Box[T]) unexp() {}

type Alias = Box[int]

type Iface interface {
	io.Reader
	Do(xs ...int) error
}

func Variadic(xs ...int) int { return len(xs) }
func BasicNames(b byte, r rune, a any) {}
`
	encode := func(pkg *types.Package) []byte {
		sum := hashPkgTypesNoPos(pkg)
		return sum[:]
	}
	fset1, pkg1 := checkSourcePkg(t, "example.com/p", baseSrc)
	comp := compactPackage(pkg1)
	b1 := encode(comp)

	var withPos bytes.Buffer
	if err := gcexportdata.Write(&withPos, fset1, comp); err != nil {
		t.Fatalf("gcexportdata.Write(fset): %v", err)
	}
	imports := map[string]*types.Package{"unsafe": types.Unsafe}
	loaded, err := gcexportdata.Read(&withPos, token.NewFileSet(), imports, "example.com/p")
	if err != nil {
		t.Fatalf("gcexportdata.Read: %v", err)
	}
	if !bytes.Equal(b1, encode(loaded)) {
		t.Errorf("position-free export data differs between compactPackage and gcexportdata.Read")
	}

	// Trailing comment and moved lines keep position-free export data identical.
	_, pkgC := checkSourcePkg(t, "example.com/p", baseSrc+"\n// trailing comment\n")
	if !bytes.Equal(b1, encode(compactPackage(pkgC))) {
		t.Errorf("trailing comment changed position-free export data")
	}
	_, pkgM := checkSourcePkg(t, "example.com/p", "\n\n\n"+baseSrc)
	if !bytes.Equal(b1, encode(compactPackage(pkgM))) {
		t.Errorf("moving lines changed position-free export data")
	}

	// Semantic changes must change position-free export data.
	mutations := map[string]string{
		"const kind":      strings.Replace(baseSrc, "Typed   int64 = 1", "Typed   int32 = 1", 1),
		"struct tag":      strings.Replace(baseSrc, `json:"val"`, `json:"v2"`, 1),
		"unexported fld":  strings.Replace(baseSrc, "hidden int", "hidden int64", 1),
		"unexported meth": strings.Replace(baseSrc, "func (b *Box[T]) unexp() {}", "func (b *Box[T]) unexp() int { return 0 }", 1),
		"constraint":      strings.Replace(baseSrc, "~int | ~string", "~int | ~float64", 1),
		"alias":           strings.Replace(baseSrc, "type Alias = Box[int]", "type Alias = Box[string]", 1),
		"variadic":        strings.Replace(baseSrc, "func Variadic(xs ...int) int", "func Variadic(xs []int) int", 1),
		"pointer recv":    strings.Replace(baseSrc, "func (b *Box[T]) Get() T", "func (b Box[T]) Get() T", 1),
		"byte vs uint8":   strings.Replace(baseSrc, "b byte", "b uint8", 1),
		"rune vs int32":   strings.Replace(baseSrc, "r rune", "r int32", 1),
		"any vs iface{}":  strings.Replace(baseSrc, "a any", "a interface{}", 1),
	}
	for name, src := range mutations {
		_, pkgX := checkSourcePkg(t, "example.com/p", src)
		if bytes.Equal(b1, encode(compactPackage(pkgX))) {
			t.Errorf("mutation %q did not change position-free export data", name)
		}
	}
}

type countProgress struct {
	hits, misses atomic.Int32
}

func (p *countProgress) Stage(string)       {}
func (p *countProgress) Packages(int, bool) {}
func (p *countProgress) Done(cached bool) {
	if cached {
		p.hits.Add(1)
	} else {
		p.misses.Add(1)
	}
}

func TestContentCacheRandomEdits(t *testing.T) {
	type state struct {
		leafLeadLines int
		leafBodyStmt  int
		leafComment   int
		leafUnexp     int
		leafExp       int
		leafConstVal  int
		leafConstKind string
		leafSigInt64  bool
		leafDelFn     bool
		leafExits     bool // indirect fact change (os.Exit vs return)
		midLeadLines  int
		midStructTag  int
		midExtraField bool
		midExtraMeth  bool
		midRace       bool
	}
	render := func(st state) map[string]string {
		var leaf strings.Builder
		leaf.WriteString(strings.Repeat("\n", st.leafLeadLines))
		leaf.WriteString("package leaf\n\n")
		fmt.Fprintf(&leaf, "const Magic %s = %d\n\n", st.leafConstKind, st.leafConstVal)
		sig := "int"
		if st.leafSigInt64 {
			sig = "int64"
		}
		fmt.Fprintf(&leaf, "func Compute(x %s) %s { y := x + %d; return y }\n", sig, sig, st.leafBodyStmt)
		if !st.leafDelFn {
			leaf.WriteString("func Extra() int { return 1 }\n")
		}
		if st.leafExits {
			leaf.WriteString("func MaybeStop(fn func()) { go fn(); go fn() }\n")
		} else {
			leaf.WriteString("func MaybeStop(fn func()) { fn() }\n")
		}
		for i := range st.leafExp {
			fmt.Fprintf(&leaf, "func Exp%d() int { return %d }\n", i, i)
		}
		for i := range st.leafUnexp {
			fmt.Fprintf(&leaf, "func unexp%d() int { return %d }\n", i, i)
		}
		if st.leafComment > 0 {
			fmt.Fprintf(&leaf, "// comment %d\n", st.leafComment)
		}

		var mid strings.Builder
		mid.WriteString(strings.Repeat("\n", st.midLeadLines))
		mid.WriteString("package mid\n\nimport \"example.com/m/leaf\"\n\n")
		mid.WriteString("type Holder struct {\n")
		fmt.Fprintf(&mid, "\tV int `json:\"v%d\"`\n", st.midStructTag)
		if st.midExtraField {
			mid.WriteString("\tExtra string\n")
		}
		mid.WriteString("}\n\n")
		if st.midExtraMeth {
			mid.WriteString("func (h *Holder) Tag() int { return h.V }\n\n")
		}
		if st.leafSigInt64 {
			mid.WriteString("func Work(x int64) int64 { return leaf.Compute(x) }\n")
		} else {
			mid.WriteString("func Work(x int) int { return leaf.Compute(x) }\n")
		}
		if !st.leafDelFn {
			mid.WriteString("func CallExtra() int { return leaf.Extra() }\n")
		}
		mid.WriteString("func Stop(fn func()) { leaf.MaybeStop(fn) }\n")
		if st.midRace {
			mid.WriteString("func Run(fn func()) { go fn(); go fn() }\n")
		} else {
			mid.WriteString("func Run(fn func()) { fn() }\n")
		}

		var top strings.Builder
		top.WriteString("package top\n\nimport \"example.com/m/mid\"\n\n")
		top.WriteString("func Use() int {\n")
		top.WriteString("\tvar h mid.Holder\n")
		top.WriteString("\tmid.Run(func() { h.V++ })\n")
		top.WriteString("\tmid.Stop(func() { h.V++ })\n")
		top.WriteString("\treturn h.V + int(mid.Work(1))\n")
		top.WriteString("}\n")

		return map[string]string{
			"leaf/leaf.go": leaf.String(),
			"mid/mid.go":   mid.String(),
			"top/top.go":   top.String(),
		}
	}

	st := state{leafConstVal: 1, leafConstKind: "int", midRace: true}
	testModule(t, render(st))
	s := testSuite(t, report.RuleGoroutineRace)
	cacheDir := t.TempDir()

	runBoth := func(step string) (hits int32) {
		t.Helper()
		var prog countProgress
		cachedRep, broken1, err1 := Run(t.Context(), s, []string{"./..."}, Options{Jobs: 2, CacheDir: cacheDir, Progress: &prog})
		if err1 != nil || broken1 != nil {
			t.Fatalf("%s cached: err=%v broken=%v", step, err1, broken1)
		}
		freshRep, broken2, err2 := Run(t.Context(), s, []string{"./..."}, Options{Jobs: 2})
		if err2 != nil || broken2 != nil {
			t.Fatalf("%s nocache: err=%v broken=%v", step, err2, broken2)
		}
		b1, _ := json.Marshal(cachedRep.Findings)
		b2, _ := json.Marshal(freshRep.Findings)
		if !bytes.Equal(b1, b2) {
			t.Fatalf("%s: cached != nocache\ncached:  %s\nnocache: %s", step, b1, b2)
		}
		return prog.hits.Load()
	}

	countTypes := func() int {
		files, _ := filepath.Glob(filepath.Join(cacheDir, "*", "*.types"))
		return len(files)
	}

	// Cold run populates both source and content keys.
	runBoth("cold")
	typesAfterCold := countTypes()

	// Trailing comment in leaf must hit content cache for mid and top,
	// and mid must not write a new .types file.
	st.leafComment++
	for name, src := range render(st) {
		writeFile(t, name, src)
	}
	if hits := runBoth("leaf-comment"); hits < 2 {
		t.Errorf("leaf trailing comment got %d cache hits, want >= 2 (mid and top)", hits)
	}
	if got := countTypes(); got != typesAfterCold+1 {
		t.Errorf("after leaf-comment: cache has %d .types files, want %d (only leaf, not mid)", got, typesAfterCold+1)
	}

	// Moving lines in leaf must still hit content cache for indirect importer top.
	st.leafLeadLines = 3
	for name, src := range render(st) {
		writeFile(t, name, src)
	}
	if hits := runBoth("leaf-move-lines"); hits < 1 {
		t.Errorf("leaf line move got %d cache hits, want >= 1 (indirect importer top)", hits)
	}
	if got := countTypes(); got != typesAfterCold+2 {
		t.Errorf("after leaf-move-lines: cache has %d .types files, want %d (only leaf, not mid)", got, typesAfterCold+2)
	}

	// 100 random edits across all kinds.
	rng := rand.New(rand.NewPCG(42, 7))
	for i := range 100 {
		switch rng.IntN(13) {
		case 0:
			st.leafComment++
		case 1:
			st.leafLeadLines = rng.IntN(5)
		case 2:
			st.leafBodyStmt = rng.IntN(9) + 1
		case 3:
			st.leafUnexp = rng.IntN(3)
		case 4:
			st.leafExp = rng.IntN(3)
		case 5:
			st.leafConstVal = rng.IntN(5)
		case 6:
			if st.leafConstKind == "int" {
				st.leafConstKind = "int64"
			} else {
				st.leafConstKind = "int"
			}
		case 7:
			st.leafSigInt64 = !st.leafSigInt64
		case 8:
			st.leafDelFn = !st.leafDelFn
		case 9:
			st.leafExits = !st.leafExits
		case 10:
			st.midLeadLines = rng.IntN(5)
		case 11:
			st.midStructTag = rng.IntN(4)
			st.midExtraField = rng.IntN(2) == 0
			st.midExtraMeth = rng.IntN(2) == 0
		case 12:
			st.midRace = !st.midRace
		}
		for name, src := range render(st) {
			writeFile(t, name, src)
		}
		runBoth(fmt.Sprintf("edit-%d", i))
	}
}

type depPosResult []claim.Finding

func (r depPosResult) AllFindings() []claim.Finding { return r }

// TestContentCacheDepLinePosition verifies that moving a declaration in a direct
// or indirect dependency invalidates an importer whose finding cites that line.
func TestContentCacheDepLinePosition(t *testing.T) {
	posAnalyzer := &analysis.Analyzer{
		Name: "deppos",
		Doc:  "reports the line of Target in direct or indirect dependency types",
		Run: func(pass *analysis.Pass) (any, error) {
			for _, imp := range pass.Pkg.Imports() {
				if obj := imp.Scope().Lookup("Holder"); obj != nil {
					if st, ok := obj.Type().Underlying().(*types.Struct); ok && st.NumFields() > 0 {
						if named, ok := st.Field(0).Type().(*types.Named); ok {
							if ust, ok := named.Underlying().(*types.Struct); ok && ust.NumFields() > 0 {
								pos := pass.Fset.Position(ust.Field(0).Pos())
								return depPosResult{{
									Finding: report.Finding{
										Rule:    report.RuleGoroutineRace,
										Message: fmt.Sprintf("Thing.X at line %d", pos.Line),
										File:    pos.Filename,
										Line:    pos.Line,
									},
								}}, nil
							}
						}
					}
				}
			}
			return nil, nil
		},
	}
	s := testSuite(t, report.RuleGoroutineRace)
	s.Analyzers = []*analysis.Analyzer{posAnalyzer}
	s.DepAnalyzers = nil
	testModule(t, map[string]string{
		"y/y.go":     "package y\n\ntype Thing struct {\n\tX int\n}\n",
		"x/x.go":     "package x\n\nimport \"example.com/m/y\"\n\ntype Holder struct {\n\tT y.Thing\n}\n",
		"app/app.go": "package app\n\nimport \"example.com/m/x\"\n\nvar _ x.Holder\n",
	})
	cacheDir := t.TempDir()
	check := func(wantLine int) {
		t.Helper()
		rep, broken, err := Run(t.Context(), s, []string{"./app"}, Options{Jobs: 1, CacheDir: cacheDir})
		if err != nil || broken != nil {
			t.Fatalf("err=%v broken=%v", err, broken)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].Line != wantLine {
			t.Fatalf("findings = %+v, want 1 finding at line %d", rep.Findings, wantLine)
		}
	}
	check(4)
	// Move Thing.X in indirect dependency y down by 4 lines; x does not change.
	writeFile(t, "y/y.go", "package y\n\n\n\n\n\ntype Thing struct {\n\tX int\n}\n")
	check(8)
}

// TestContentCacheKeyMutations verifies that omitting any part from the named
// content key parts fails to distinguish two inputs that differ only in that part.
func TestContentCacheKeyMutations(t *testing.T) {
	makeNode := func(id, pkgPath, modVer, fileSum, ignored, transNoPos, transFacts string) (*diskCache, *pkgNode) {
		depPkg := &packages.Package{ID: "dep", PkgPath: "example.com/dep"}
		depNode := &pkgNode{
			pkg: depPkg,
			content: pkgContentKeys{
				transTypesNoPosHash: transNoPos,
				transFactsHash:      transFacts,
			},
		}
		pkg := &packages.Package{
			ID:           id,
			PkgPath:      pkgPath,
			Module:       &packages.Module{Path: "example.com/m", Version: modVer, GoVersion: "1.24", Main: true},
			GoFiles:      []string{"a.go"},
			IgnoredFiles: []string{ignored},
			Imports:      map[string]*packages.Package{"example.com/dep": depPkg},
		}
		c := &diskCache{
			configHash:     "cfg1",
			factConfigHash: "fcfg1",
			files:          map[string]sourceFile{"a.go": {sum: fileSum, size: 10}},
		}
		n := &pkgNode{pkg: pkg, isRoot: true, deps: []*pkgNode{depNode}}
		return c, n
	}

	omit := func(parts []keyPart, name string) []keyPart {
		return slices.DeleteFunc(slices.Clone(parts), func(p keyPart) bool { return p.name == name })
	}

	type mutCase struct {
		part   string
		mutate func(c *diskCache, n *pkgNode)
		isRoot bool
	}
	cases := []mutCase{
		{part: "factConfig", mutate: func(c *diskCache, _ *pkgNode) { c.factConfigHash = "fcfg2" }},
		{part: "pkgID", mutate: func(_ *diskCache, n *pkgNode) { n.pkg.ID = "p2" }},
		{part: "pkgPath", mutate: func(_ *diskCache, n *pkgNode) { n.pkg.PkgPath = "example.com/p2" }},
		{part: "module", mutate: func(_ *diskCache, n *pkgNode) { n.pkg.Module.Version = "v2.0.0" }},
		{part: "sourceFiles", mutate: func(c *diskCache, _ *pkgNode) { c.files["a.go"] = sourceFile{sum: "sum2", size: 10} }},
		{part: "ignoredFiles", mutate: func(_ *diskCache, n *pkgNode) { n.pkg.IgnoredFiles = []string{"other.go"} }},
		{part: "transTypesNoPos", mutate: func(_ *diskCache, n *pkgNode) { n.deps[0].content.transTypesNoPosHash = "tnp2" }},
		{part: "transFacts", mutate: func(_ *diskCache, n *pkgNode) { n.deps[0].content.transFactsHash = "tf2" }},
		{part: "config", mutate: func(c *diskCache, _ *pkgNode) { c.configHash = "cfg2" }, isRoot: true},
	}

	for _, tc := range cases {
		t.Run(tc.part, func(t *testing.T) {
			c1, n1 := makeNode("p1", "example.com/p1", "v1.0.0", "sum1", "ign1.go", "tnp1", "tf1")
			c2, n2 := makeNode("p1", "example.com/p1", "v1.0.0", "sum1", "ign1.go", "tnp1", "tf1")
			tc.mutate(c2, n2)

			partsOf := func(c *diskCache, n *pkgNode) []keyPart {
				fp, ok := c.contentFactKeyParts(n)
				if !ok {
					t.Fatal("contentFactKeyParts failed")
				}
				if tc.isRoot {
					return c.contentRootKeyParts(hashKeyParts(fp))
				}
				return fp
			}
			p1, p2 := partsOf(c1, n1), partsOf(c2, n2)
			if hashKeyParts(p1) == hashKeyParts(p2) {
				t.Fatalf("full key did not distinguish mutation of %s", tc.part)
			}
			if hashKeyParts(omit(p1, tc.part)) != hashKeyParts(omit(p2, tc.part)) {
				t.Fatalf("omitting %s still produced different keys", tc.part)
			}
		})
	}

	// Verify the version prefix affects both contentFactKey and contentRootKey.
	c1, n1 := makeNode("p1", "example.com/p1", "v1.0.0", "sum1", "ign1.go", "tnp1", "tf1")
	fp, _ := c1.contentFactKeyParts(n1)
	if hashKeyParts(fp) == hashKeyParts(omit(fp, "version")) {
		t.Fatal("version prefix did not affect contentFactKey")
	}
	rp := c1.contentRootKeyParts(hashKeyParts(fp))
	if hashKeyParts(rp) == hashKeyParts(omit(rp, "version")) {
		t.Fatal("version prefix did not affect contentRootKey")
	}
}

func TestHasDepPosition(t *testing.T) {
	pkg := &packages.Package{GoFiles: []string{"/mod/pkg/own.go"}}
	cases := []struct {
		name string
		res  pkgResult
		want bool
	}{
		{
			name: "own file and message",
			res: pkgResult{Findings: []claim.Finding{{Finding: report.Finding{
				File:    "/mod/pkg/own.go",
				Message: "written at own.go:42",
			}}}},
			want: false,
		},
		{
			name: "foreign file path",
			res: pkgResult{Findings: []claim.Finding{{Finding: report.Finding{
				File: "/mod/dep/other.go",
			}}}},
			want: true,
		},
		{
			name: "foreign file:line in message",
			res: pkgResult{Findings: []claim.Finding{{Finding: report.Finding{
				File:    "/mod/pkg/own.go",
				Message: "written at driver-call.go:130",
			}}}},
			want: true,
		},
		{
			name: "foreign path with same basename in message",
			res: pkgResult{Findings: []claim.Finding{{Finding: report.Finding{
				File:    "/mod/pkg/own.go",
				Message: "written at /mod/dep/own.go:130",
			}}}},
			want: true,
		},
		{
			name: "foreign file in Reach",
			res: pkgResult{Reach: &reach.Summary{
				TestFiles: []string{"/mod/dep/dep_test.go"},
			}},
			want: true,
		},
	}
	for _, tc := range cases {
		if got := hasDepPosition(pkg, tc.res); got != tc.want {
			t.Errorf("%s: hasDepPosition = %v, want %v", tc.name, got, tc.want)
		}
	}
}
