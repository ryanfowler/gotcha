package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

	remaining, applied, files, err := ApplyFixes(findings)
	if err != nil {
		t.Fatalf("ApplyFixes: %v", err)
	}
	if applied != 2 || files != 1 {
		t.Fatalf("applied=%d files=%d, want 2 and 1", applied, files)
	}
	if len(remaining) != 3 {
		t.Fatalf("remaining = %d, want 3", len(remaining))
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
	remaining, applied, files, err := ApplyFixes([]Finding{{
		File: link,
		Fixes: []SuggestedFix{{
			Message: "change 1 to 2",
			Edits:   []TextEdit{{File: link, Start: off, End: off + 1, NewText: "2"}},
		}},
	}})
	if err != nil || applied != 1 || files != 1 || len(remaining) != 0 {
		t.Fatalf("remaining=%d applied=%d files=%d err=%v", len(remaining), applied, files, err)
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
	_, _, _, err := ApplyFixes([]Finding{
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
	})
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
