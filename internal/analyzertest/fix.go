package analyzertest

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"slices"
	"sync"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"
	"golang.org/x/tools/txtar"
)

// RunWithSuggestedFixes does the same as Run. It also applies the suggested
// fixes in memory, and compares each file with its golden file. The golden file
// of p.go is p.go.golden, in the same directory. The function formats the two
// texts with go/format before it compares them.
//
// A golden file has one of two forms:
//
//   - A Go source file. It is the result of the first fix of each diagnostic,
//     which is the fix that "gotcha -fix" applies.
//   - A txtar archive. The name of each section is the message of a fix. The
//     section is the result of all the fixes with that message. Use this form if
//     a diagnostic has alternative fixes. Each fix of the file must have a section.
//
// A file that a fix changes must have a golden file. If no fix changes a file,
// the golden file is optional, and it must agree with the source.
//
// Two fixes that overlap are an error, also if their edits are equal, because
// "gotcha -fix" applies only one of them.
func RunWithSuggestedFixes(t analysistest.Testing, dir string, a *analysis.Analyzer, patterns ...string) []*Result {
	results := Run(t, dir, a, patterns...)
	// A file can be in a package and in its test variant, so do not mix the fixes
	// of different results.
	for _, r := range results {
		checkFixes(t, dir, r)
	}
	return results
}

// checkFixes compares the fixes of one package with the golden files.
func checkFixes(t analysistest.Testing, dir string, r *Result) {
	var first []analysis.SuggestedFix
	byMessage := make(map[string][]analysis.SuggestedFix)
	files := make(map[string]bool) // true if a fix changes the file
	for _, f := range r.unit.files {
		files[fset.File(f.FileStart).Name()] = false
	}
	for _, d := range r.Diagnostics {
		for i, fix := range d.SuggestedFixes {
			if i == 0 {
				first = append(first, fix)
			}
			byMessage[fix.Message] = append(byMessage[fix.Message], fix)
			for _, e := range fix.TextEdits {
				files[fset.File(e.Pos).Name()] = true
			}
		}
	}

	merge := func(fixes []analysis.SuggestedFix) []analysis.TextEdit {
		var edits []analysis.TextEdit
		for _, fix := range fixes {
			all, ok := arrangeEdits(slices.Concat(edits, fix.TextEdits))
			if !ok {
				at := lineOf(fix.TextEdits[0].Pos)
				t.Errorf("%s:%d: fix %q overlaps another fix", shortName(dir, at.file), at.n, fix.Message)
				continue
			}
			edits = all
		}
		return edits
	}
	// Merge each set of fixes only once, and only if a golden file needs it, so
	// that a conflict is one error.
	firstEdits := sync.OnceValue(func() []analysis.TextEdit { return merge(first) })
	messageEdits := make(map[string][]analysis.TextEdit)

	for _, name := range slices.Sorted(maps.Keys(files)) {
		short := shortName(dir, name)
		golden, err := os.ReadFile(name + ".golden")
		if errors.Is(err, fs.ErrNotExist) && !files[name] {
			continue
		}
		if err != nil {
			t.Errorf("%s: cannot read the golden file: %v", short, err)
			continue
		}
		source, err := os.ReadFile(name)
		if err != nil {
			t.Errorf("%s: %v", short, err)
			continue
		}

		archive := txtar.Parse(golden)
		if len(archive.Files) == 0 {
			if err := compareFixed(source, golden, editsIn(name, firstEdits())); err != nil {
				t.Errorf("%s: %v", short, err)
			}
			continue
		}
		if len(bytes.TrimSpace(archive.Comment)) > 0 {
			t.Errorf("%s.golden: text before the first section", short)
		}
		sections := make(map[string]bool)
		for _, section := range archive.Files {
			if sections[section.Name] {
				t.Errorf("%s.golden: two sections %q", short, section.Name)
				continue
			}
			sections[section.Name] = true
			if !changes(byMessage[section.Name], name) {
				t.Errorf("%s.golden: no fix %q changes the file", short, section.Name)
				continue
			}
			edits, ok := messageEdits[section.Name]
			if !ok {
				edits = merge(byMessage[section.Name])
				messageEdits[section.Name] = edits
			}
			if err := compareFixed(source, section.Data, editsIn(name, edits)); err != nil {
				t.Errorf("%s: fix %q: %v", short, section.Name, err)
			}
		}
		for _, message := range slices.Sorted(maps.Keys(byMessage)) {
			if !sections[message] && changes(byMessage[message], name) {
				t.Errorf("%s.golden: no section for fix %q", short, message)
			}
		}
	}
}

// changes reports whether a fix has an edit in the named file.
func changes(fixes []analysis.SuggestedFix, name string) bool {
	return slices.ContainsFunc(fixes, func(fix analysis.SuggestedFix) bool {
		return len(editsIn(name, fix.TextEdits)) > 0
	})
}

// editsIn returns the edits in the named file.
func editsIn(name string, edits []analysis.TextEdit) []analysis.TextEdit {
	var in []analysis.TextEdit
	for _, e := range edits {
		if fset.File(e.Pos).Name() == name {
			in = append(in, e)
		}
	}
	return in
}

// compareFixed applies arranged edits of one file to its source, and compares
// the result with the golden text.
func compareFixed(source, golden []byte, edits []analysis.TextEdit) error {
	var fixed []byte
	end := 0
	for _, e := range edits {
		file := fset.File(e.Pos)
		fixed = append(fixed, source[end:file.Offset(e.Pos)]...)
		fixed = append(fixed, e.NewText...)
		end = file.Offset(e.End)
	}
	fixed = append(fixed, source[end:]...)

	got, err := formatFile(fixed)
	if err != nil {
		return fmt.Errorf("the fixed source is not correct: %v\n%s", err, fixed)
	}
	want, err := formatFile(golden)
	if err != nil {
		return fmt.Errorf("the golden source is not correct: %v", err)
	}
	if bytes.Equal(got, want) {
		return nil
	}
	gotLines, wantLines := bytes.Split(got, []byte("\n")), bytes.Split(want, []byte("\n"))
	n := 0
	for n < len(gotLines) && n < len(wantLines) && bytes.Equal(gotLines[n], wantLines[n]) {
		n++
	}
	return fmt.Errorf("the fixed source is different from the golden source at line %d\n-- fixed --\n%s\n-- golden --\n%s", n+1, got, want)
}

// formatFile formats a full Go file, and removes the space around it. The parser
// comes first, because format.Source also accepts a part of a file.
func formatFile(src []byte) ([]byte, error) {
	if _, err := parser.ParseFile(token.NewFileSet(), "", src, parser.SkipObjectResolution); err != nil {
		return nil, err
	}
	out, err := format.Source(src)
	return bytes.TrimSpace(out), err
}

// validateFixes checks that each edit of a fix is in one file, and that the edits
// do not overlap.
func validateFixes(fset *token.FileSet, d analysis.Diagnostic) error {
	for _, fix := range d.SuggestedFixes {
		for _, e := range fix.TextEdits {
			file := fset.File(e.Pos)
			if file == nil || e.End.IsValid() && (e.End < e.Pos || int(e.End) > file.Base()+file.Size()) {
				return fmt.Errorf("fix %q: the edit has no valid position", fix.Message)
			}
		}
		if _, ok := arrangeEdits(fix.TextEdits); !ok {
			return fmt.Errorf("fix %q: two edits overlap", fix.Message)
		}
	}
	return nil
}

// arrangeEdits returns the edits in the sequence of the source, each with a valid
// end. It reports false if two edits overlap. The edits can be in different files,
// because the files of a file set have different positions.
func arrangeEdits(edits []analysis.TextEdit) ([]analysis.TextEdit, bool) {
	edits = slices.Clone(edits)
	for i := range edits {
		if !edits[i].End.IsValid() {
			edits[i].End = edits[i].Pos
		}
	}
	// An insertion can be at the start of a replacement.
	slices.SortStableFunc(edits, func(a, b analysis.TextEdit) int {
		return cmp.Or(cmp.Compare(a.Pos, b.Pos), cmp.Compare(a.End, b.End))
	})
	for i := 1; i < len(edits); i++ {
		if editsOverlap(edits[i-1], edits[i]) {
			return nil, false
		}
	}
	return edits, true
}

func editsOverlap(a, b analysis.TextEdit) bool {
	if a.Pos == a.End && b.Pos == b.End {
		return a.Pos == b.Pos
	}
	return a.Pos < b.End && b.Pos < a.End
}
