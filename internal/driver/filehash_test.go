package driver

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/ryanfowler/gotcha/internal/report"
)

// hashesOfRun returns what a new process finds for the files, if its run starts at the time start.
func hashesOfRun(t *testing.T, c *diskCache, start time.Time, paths ...string) map[string]sourceFile {
	t.Helper()
	processHashes.Clear()
	next := &diskCache{dir: c.dir, root: c.root, loadStart: start}
	return next.hashPaths(paths, func(string) bool { return true })
}

// falsify replaces the stored hashes with a wrong one, so that a test sees which files the next run opens.
func falsify(t *testing.T, c *diskCache) (stored int) {
	t.Helper()
	hashes := c.readHashes()
	for path, h := range hashes {
		h.Sum = [32]byte{1}
		hashes[path] = h
	}
	c.writeHashes(hashes, time.Now().Unix())
	return len(hashes)
}

func TestHashesOfUnchangedFiles(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" {
		t.Skip("this system does not give the change time of a file")
	}
	const text, other = "package a", "package b"
	dir := t.TempDir()
	path := filepath.Join(dir, "a.go")
	later := time.Now().Add(time.Hour)
	past := time.Now().Add(-time.Hour)
	for _, tc := range []struct {
		name   string
		change func(t *testing.T)
		want   string // the content that the next run must see
		opens  bool
	}{
		{"no change", func(*testing.T) {}, text, false},
		{"new content", func(t *testing.T) { writeFile(t, path, other) }, other, true},
		{"new content with the old modification time", func(t *testing.T) {
			writeFile(t, path, other)
			if err := os.Chtimes(path, past, past); err != nil {
				t.Fatal(err)
			}
		}, other, true},
		{"a different file with the same name", func(t *testing.T) {
			next := filepath.Join(dir, "next")
			writeFile(t, next, other)
			if err := os.Chtimes(next, past, past); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(next, path); err != nil {
				t.Fatal(err)
			}
		}, other, true},
		{"a damaged list", nil, text, true},
		{"no list", nil, text, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &diskCache{dir: t.TempDir(), root: dir}
			writeFile(t, path, text)
			if err := os.Chtimes(path, past, past); err != nil {
				t.Fatal(err)
			}
			hashesOfRun(t, c, later, path)
			if n := falsify(t, c); n != 1 {
				t.Fatalf("the cache has %d hashes, want 1", n)
			}
			switch tc.name {
			case "a damaged list":
				data, err := os.ReadFile(c.hashesPath())
				if err != nil {
					t.Fatal(err)
				}
				data[len(data)/2]++
				if err := os.WriteFile(c.hashesPath(), data, 0o644); err != nil {
					t.Fatal(err)
				}
			case "no list":
				if err := os.Remove(c.hashesPath()); err != nil {
					t.Fatal(err)
				}
			default:
				time.Sleep(20 * time.Millisecond) // more than one step of the clock of the file system
				tc.change(t)
			}
			sum := hashesOfRun(t, c, later, path)[path].sum
			if right := report.ContentHash([]byte(tc.want)); (sum == right) != tc.opens {
				t.Errorf("sum = %s, that of the content is %s, and opens = %v", sum, right, tc.opens)
			}
		})
	}
}

// A file that changed just before the run can change again with the same times.
func TestHashesOfNewFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.go")
	writeFile(t, path, "package a")
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, past, past); err != nil { // the change time stays new
		t.Fatal(err)
	}
	c := &diskCache{dir: t.TempDir()}
	hashesOfRun(t, c, time.Now(), path)
	if n := len(c.readHashes()); n != 0 {
		t.Errorf("the cache has %d hashes of a file that is too new", n)
	}
}

// The list loses the files that no run used for a long time.
func TestHashesOfUnusedFiles(t *testing.T) {
	c := &diskCache{dir: t.TempDir()}
	now := time.Now().Unix()
	day := int64(24 * 60 * 60)
	c.writeHashes(map[string]fileHash{"old": {Used: now - 8*day}, "recent": {Used: now - 6*day}}, now)
	hashes := c.readHashes()
	if _, ok := hashes["recent"]; len(hashes) != 1 || !ok {
		t.Errorf("the list has %v, want only the recent file", hashes)
	}
}
