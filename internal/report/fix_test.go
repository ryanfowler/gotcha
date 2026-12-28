package report

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestDiffLines(t *testing.T) {
	const text = "one\ntwo\nthree\nfour\nfive"
	edit := func(old, new string) TextEdit {
		start := strings.Index(text, old)
		return TextEdit{Start: start, End: start + len(old), NewText: new, FileHash: ContentHash([]byte(text))}
	}
	for name, test := range map[string]struct {
		edits []TextEdit
		want  []Hunk
	}{
		"part of a line": {
			[]TextEdit{edit("wo", "WO")},
			[]Hunk{{OldLine: 2, NewLine: 2, Before: []string{"two"}, After: []string{"tWO"}}},
		},
		"new line before a line": {
			[]TextEdit{edit("", "zero\n")},
			[]Hunk{{OldLine: 1, NewLine: 1, Before: []string{}, After: []string{"zero"}}},
		},
		"removed line": {
			[]TextEdit{edit("two\n", "")},
			[]Hunk{{OldLine: 2, NewLine: 2, Before: []string{"two"}, After: []string{}}},
		},
		"two edits of one line, not in order": {
			[]TextEdit{edit("ree", "REE"), edit("h", "H")},
			[]Hunk{{OldLine: 3, NewLine: 3, Before: []string{"three"}, After: []string{"tHREE"}}},
		},
		"the first edit moves the lines of the second": {
			[]TextEdit{edit("one", "a\nb\nc"), edit("five", "5")},
			[]Hunk{
				{OldLine: 1, NewLine: 1, Before: []string{"one"}, After: []string{"a", "b", "c"}},
				{OldLine: 5, NewLine: 7, Before: []string{"five"}, After: []string{"5"}},
			},
		},
		"no change": {[]TextEdit{edit("two", "two")}, nil},
	} {
		got, err := DiffLines(text, test.edits)
		if err != nil || fmt.Sprint(got) != fmt.Sprint(test.want) {
			t.Errorf("%s: got %+v, error %v; want %+v", name, got, err, test.want)
		}
	}
	bad := map[string][]TextEdit{
		"overlap":                    {{Start: 0, End: 4}, {Start: 2, End: 6}},
		"two insertions at one spot": {{Start: 2, End: 2, NewText: "a"}, {Start: 2, End: 2, NewText: "b"}},
		"after the end":              {{Start: 0, End: len(text) + 1}},
		"negative":                   {{Start: -1, End: 2}},
		"end before start":           {{Start: 3, End: 2}},
	}
	for _, edits := range bad {
		for i := range edits {
			edits[i].FileHash = ContentHash([]byte(text))
		}
	}
	bad["other text"] = []TextEdit{{Start: 0, End: 1, FileHash: ContentHash([]byte("One"))}}
	bad["no hash"] = []TextEdit{{Start: 0, End: 1}}
	for name, edits := range bad {
		if got, err := DiffLines(text, edits); err == nil {
			t.Errorf("%s: got %+v, want an error", name, got)
		}
	}
}

func TestApplyFixes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.go")
	src := "package a\n\nimport \"sync/atomic\"\n\ntype S struct{ n int64 }\n\nfunc (s *S) Get() int64 { return s.n }\nfunc (s *S) Set(v int64) { s.n = v }\n"
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	readOff := strings.Index(src, "s.n }")
	writeOff := strings.Index(src, "s.n = v")
	findings := []Finding{
		{
			ID:   "f1",
			File: path,
			Fixes: []SuggestedFix{{
				Message: "use atomic.LoadInt64",
				Edits:   []TextEdit{{File: path, Start: readOff, End: readOff + 3, NewText: "atomic.LoadInt64(&s.n)"}},
			}},
		},
		// Overlapping edit on the same range as f1 should be skipped and kept in remaining.
		{
			ID:   "f1-dup",
			File: path,
			Fixes: []SuggestedFix{{
				Message: "use atomic.LoadInt64",
				Edits:   []TextEdit{{File: path, Start: readOff, End: readOff + 3, NewText: "atomic.LoadInt64(&s.n)"}},
			}},
		},
		{
			ID:   "f2",
			File: path,
			Fixes: []SuggestedFix{{
				Message: "use atomic.StoreInt64",
				Edits:   []TextEdit{{File: path, Start: writeOff, End: writeOff + 7, NewText: "atomic.StoreInt64(&s.n, v)"}},
			}},
		},
		// Multi-edit fix where one edit overlaps f2 must be rejected as a whole unit.
		{
			ID:   "f3-partial-overlap",
			File: path,
			Fixes: []SuggestedFix{{
				Message: "multi-edit conflict",
				Edits: []TextEdit{
					{File: path, Start: 0, End: 0, NewText: "// should not appear\n"},
					{File: path, Start: writeOff + 1, End: writeOff + 4, NewText: "BROKEN"},
				},
			}},
		},
		// Finding without a fix stays in remaining.
		{
			ID:   "f4-nofix",
			File: path,
		},
	}

	res, err := ApplyFixes(analyzed(t, findings...))
	if err != nil {
		t.Fatalf("ApplyFixes: %v", err)
	}
	if res.Applied != 2 || res.Files != 1 || len(res.Skipped) != 0 {
		t.Fatalf("got %+v, want 2 fixes in 1 file", res)
	}
	if len(res.Remaining) != 3 {
		t.Fatalf("remaining = %d, want 3", len(res.Remaining))
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	if !strings.Contains(s, "return atomic.LoadInt64(&s.n)") || !strings.Contains(s, "atomic.StoreInt64(&s.n, v)") {
		t.Errorf("unexpected file content:\n%s", s)
	}
	if strings.Contains(s, "should not appear") {
		t.Errorf("conflicting multi-edit fix was partially applied:\n%s", s)
	}
}

func TestApplyFixesPreservesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.go")
	link := filepath.Join(dir, "link.go")
	src := "package a\n\nfunc F() int { return 1 }\n"
	if err := os.WriteFile(target, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	off := strings.Index(src, "1")
	res, err := ApplyFixes(analyzed(t, Finding{
		File: link,
		Fixes: []SuggestedFix{{
			Message: "change 1 to 2",
			Edits:   []TextEdit{{File: link, Start: off, End: off + 1, NewText: "2"}},
		}},
	}))
	if err != nil || res.Applied != 1 || res.Files != 1 || len(res.Remaining) != 0 {
		t.Fatalf("got %+v, error %v", res, err)
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was replaced with regular file: err=%v mode=%v", err, info.Mode())
	}
	got, _ := os.ReadFile(target)
	if !strings.Contains(string(got), "return 2") {
		t.Errorf("target file not updated:\n%s", got)
	}
}

func TestApplyFixesRejectsInvalidSyntaxAllOrNothing(t *testing.T) {
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "a_good.go")
	badPath := filepath.Join(dir, "b_bad.go")
	src := "package bad\n\nfunc F() int { return 1 }\n"
	if err := os.WriteFile(goodPath, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badPath, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	off := strings.Index(src, "1")
	_, err := ApplyFixes(analyzed(t, []Finding{
		{
			File: goodPath,
			Fixes: []SuggestedFix{{
				Message: "valid edit",
				Edits:   []TextEdit{{File: goodPath, Start: off, End: off + 1, NewText: "2"}},
			}},
		},
		{
			File: badPath,
			Fixes: []SuggestedFix{{
				Message: "broken",
				Edits:   []TextEdit{{File: badPath, Start: off, End: off + 1, NewText: "(((("}},
			}},
		},
	}...))
	if err == nil {
		t.Fatal("expected parse error for invalid syntax")
	}
	// Neither file should have been modified because validation failed before writing.
	for _, p := range []string{goodPath, badPath} {
		got, _ := os.ReadFile(p)
		if string(got) != src {
			t.Errorf("%s should remain untouched on error:\n%s", p, got)
		}
	}
}

// ApplyFixes must not change a file that it cannot change in a correct way. It then tells the
// reason, applies the fixes of the other files, and leaves no file of its own.
func TestApplyFixesSkipsFile(t *testing.T) {
	const src = "package a\n\nfunc F() int { return 1 }\n"
	for name, test := range map[string]struct {
		change func(t *testing.T, file string) // after the analysis
		want   string                          // in the reason
	}{
		"other content": {func(t *testing.T, file string) {
			writeSource(t, filepath.Dir(file), filepath.Base(file), "package a\n\nfunc G() int { return 1 }\n")
		}, "changed after the analysis"},
		"removed": {func(t *testing.T, file string) {
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		}, "a.go"},
		"read-only": {func(t *testing.T, file string) {
			if err := os.Chmod(file, 0o444); err != nil {
				t.Fatal(err)
			}
		}, "a.go"},
		"other process": {func(t *testing.T, file string) {
			other := openFixFile(file)
			t.Cleanup(other.release)
			if other.err != nil {
				t.Fatal(other.err)
			}
		}, "another gotcha process"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			bad, good := writeSource(t, dir, "a.go", src), writeSource(t, dir, "b.go", src)
			at := strings.Index(src, "1")
			edit := func(file string) TextEdit {
				return TextEdit{File: file, Start: at, End: at + 1, NewText: "2"}
			}
			findings := analyzed(t,
				Finding{Fixes: []SuggestedFix{{Edits: []TextEdit{edit(good), edit(bad)}}}}, // all edits or none
				Finding{Fixes: []SuggestedFix{{Edits: []TextEdit{edit(bad)}}}},
				Finding{Fixes: []SuggestedFix{{Edits: []TextEdit{edit(good)}}}},
			)
			test.change(t, bad)
			before, _ := os.ReadFile(bad)

			res, err := ApplyFixes(findings)
			if err != nil || res.Applied != 1 || res.Files != 1 || len(res.Remaining) != 2 {
				t.Fatalf("got %+v, error %v; want 1 fix in 1 file", res, err)
			}
			if len(res.Skipped) != 1 || !strings.Contains(res.Skipped[0], test.want) {
				t.Errorf("got the reasons %q, want one with %q", res.Skipped, test.want)
			}
			if after, _ := os.ReadFile(bad); string(after) != string(before) {
				t.Errorf("the file changed:\n%s", after)
			}
			if got, _ := os.ReadFile(good); string(got) != strings.Replace(src, "1", "2", 1) {
				t.Errorf("the other file has the wrong content:\n%s", got)
			}
			if name != "other process" {
				if locks, _ := filepath.Glob(filepath.Join(dir, ".*")); len(locks) != 0 {
					t.Errorf("ApplyFixes left the files %q", locks)
				}
			}
		})
	}
}

// An editor does not know the lock. A file that it saves after ApplyFixes read it stays.
func TestFixFileChangedByEditor(t *testing.T) {
	file := openFixFile(writeSource(t, t.TempDir(), "a.go", "package a\n"))
	defer file.release()
	if err := errors.Join(file.err, file.prepare(), file.checkCurrent()); err != nil {
		t.Fatal(err)
	}
	writeSource(t, filepath.Dir(file.path), "a.go", "package b\n")
	if err := file.checkCurrent(); err == nil {
		t.Error("no error for a file that changed")
	}
}

// Processes that fix the same file at the same time must not lose or repeat an edit.
func TestApplyFixesConcurrent(t *testing.T) {
	const src = "package a\n\nfunc F() int { return 1 }\n"
	at := strings.Index(src, "1")
	for range 50 {
		file := writeSource(t, t.TempDir(), "a.go", src)
		var applied atomic.Int32
		var wg sync.WaitGroup
		// All analyses end before the first fix.
		findings := analyzed(t, Finding{Fixes: []SuggestedFix{{Edits: []TextEdit{{File: file, Start: at, End: at, NewText: "1"}}}}})
		for range 4 {
			wg.Go(func() {
				res, err := ApplyFixes(findings)
				if err != nil || res.Applied == 0 && len(res.Skipped) != 1 {
					t.Errorf("got %+v, error %v", res, err)
				}
				applied.Add(int32(res.Applied))
			})
		}
		wg.Wait()
		if got, _ := os.ReadFile(file); applied.Load() != 1 || string(got) != strings.Replace(src, "1", "11", 1) {
			t.Fatalf("%d fixes, and the file is\n%s", applied.Load(), got)
		}
	}
}
