package driver

import (
	"crypto/sha256"
	"fmt"
	"go/build"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/tools/go/analysis"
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
	removed := []string{"ab/" + key + ".facts", "ab/" + key + ".types", "ab/" + key + ".json", "ab/" + tempPrefix + "123"}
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
	c := &diskCache{loadStart: time.Now().Add(time.Hour)}
	c.hashFiles([]*pkgNode{{pkg: pkg}}, 1)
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
	before := openCache(t.TempDir(), s, "", time.Now())
	old := build.Default.GOARCH
	defer func() { build.Default.GOARCH = old }()
	build.Default.GOARCH = "riscv64"
	after := openCache(t.TempDir(), s, "", time.Now())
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
}
