package driver

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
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
	kept := []string{"notes.json", "ab/notes.json", "ab/" + key + ".txt", "cd/" + key + ".json", "src/" + key + ".json", "ab/" + key + "0.json"}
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
	// The age does not follow the order of the names.
	oldest := write(entry("cc", ".facts"), unit, 50*time.Hour)
	older := write(entry("aa", ".json"), unit, 40*time.Hour)
	recent := []string{
		write(entry("dd", ".json"), unit, 30*time.Hour),
		write(entry("bb", ".facts"), unit, 20*time.Hour),
	}
	expired := write(entry("ee", ".json"), maxCacheBytes, maxUnused+time.Hour)

	// The expired file does not count, and the others are exactly at the limit.
	c.prune(now)
	check("at the limit", []string{expired}, false)
	check("at the limit", slices.Concat(others, recent, []string{oldest, older}), true)

	// One more byte is too much. A run that stored nothing does not look again on
	// the same day, but a run that stored a file does.
	recent = append(recent, write(entry("ff", ".json"), 1, 0))
	c.prune(now)
	check("nothing stored", []string{oldest}, true)
	c.stored.Store(true)
	c.prune(now)
	check("one byte too much", []string{oldest}, false)
	check("one byte too much", slices.Concat(others, recent, []string{older}), true)

	recent = append(recent, write(entry("ab", ".json"), 2*unit-1, 0))
	c.prune(now)
	check("a large file", []string{older}, false)
	check("a large file", slices.Concat(others, recent), true)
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
