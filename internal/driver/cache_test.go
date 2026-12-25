package driver

import (
	"crypto/sha256"
	"os"
	"path/filepath"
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
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, at, at); err != nil {
			t.Fatal(err)
		}
	}
	exists := func(name string) bool {
		_, err := os.Stat(filepath.Join(c.dir, filepath.FromSlash(name)))
		return err == nil
	}
	removed := []string{"ab/" + key + ".facts", "ab/" + key + ".json", "ab/" + tempPrefix + "123"}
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
