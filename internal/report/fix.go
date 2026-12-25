package report

import (
	"cmp"
	"errors"
	"fmt"
	"go/format"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Hunk is one changed part of a file in the preview of a suggested fix. The
// lines are complete source lines. Before or After can be empty, but not both.
type Hunk struct {
	File string `json:"file"` // relative to the module root
	// OldLine and NewLine are the numbers of the first line of Before and of
	// After. The other changes of the fix are part of NewLine.
	OldLine int      `json:"oldLine"`
	NewLine int      `json:"newLine"`
	Before  []string `json:"before"`
	After   []string `json:"after"`
}

// ErrBadFix reports that a fix's edits overlap or fall outside the file text.
var ErrBadFix = errors.New("the edits do not fit the file")

// DiffLines returns the line hunks that edits make to text. Edits that touch
// the same line give one hunk. Edits that overlap, or fall outside text,
// return ErrBadFix.
func DiffLines(text string, edits []TextEdit) ([]Hunk, error) {
	edits = slices.Clone(edits)
	slices.SortStableFunc(edits, func(a, b TextEdit) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.End, b.End))
	})
	for i, e := range edits {
		if e.Start < 0 || e.End < e.Start || e.End > len(text) {
			return nil, ErrBadFix
		}
		// The order of two insertions at one position is not known.
		if i > 0 && (e.Start < edits[i-1].End || e.End == edits[i-1].Start) {
			return nil, ErrBadFix
		}
	}

	var hunks []Hunk
	added := 0 // the lines that the hunks before this one add
	for len(edits) > 0 {
		from := strings.LastIndexByte(text[:edits[0].Start], '\n') + 1
		var changed strings.Builder
		at := from           // the text before at is in changed
		to := edits[0].Start // the end of the last line that the edits touch
		for len(edits) > 0 && edits[0].Start <= to {
			e := edits[0]
			edits = edits[1:]
			changed.WriteString(text[at:e.Start] + e.NewText)
			at, to = e.End, len(text)
			if i := strings.IndexByte(text[e.End:], '\n'); i >= 0 {
				to = e.End + i
			}
		}
		changed.WriteString(text[at:to])

		before := strings.Split(text[from:to], "\n")
		after := strings.Split(changed.String(), "\n")
		line := strings.Count(text[:from], "\n") + 1
		// An edit that adds whole lines does not change the lines around them.
		for len(before) > 0 && len(after) > 0 && before[0] == after[0] {
			before, after = before[1:], after[1:]
			line++
		}
		for len(before) > 0 && len(after) > 0 && before[len(before)-1] == after[len(after)-1] {
			before, after = before[:len(before)-1], after[:len(after)-1]
		}
		if len(before) > 0 || len(after) > 0 {
			hunks = append(hunks, Hunk{OldLine: line, NewLine: line + added, Before: before, After: after})
			added += len(after) - len(before)
		}
	}
	return hunks, nil
}

// ApplyFixes applies the first suggested fix of each finding to disk as
// an atomic unit per finding. Overlapping fixes are skipped rather than
// corrupting source code. Every modified file is parsed and
// gofmt-formatted in memory before any file is written.
//
// It returns the findings that were NOT fixed, the number of fixes
// applied, and the number of files modified.
func ApplyFixes(findings []Finding) (remaining []Finding, appliedFixes, modifiedFiles int, err error) {
	type fileState struct {
		realPath string
		perm     os.FileMode
		orig     []byte
		accepted []TextEdit
	}
	files := make(map[string]*fileState)
	loadFile := func(path string) (*fileState, error) {
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			real = filepath.Clean(path)
		}
		if st, ok := files[real]; ok {
			return st, nil
		}
		info, err := os.Stat(real)
		if err != nil {
			return nil, fmt.Errorf("apply fix %s: %w", path, err)
		}
		if info.Mode().Perm()&0o222 == 0 {
			return nil, fmt.Errorf("apply fix %s: file is read-only", path)
		}
		orig, err := os.ReadFile(real)
		if err != nil {
			return nil, fmt.Errorf("apply fix %s: %w", path, err)
		}
		st := &fileState{realPath: real, perm: info.Mode().Perm(), orig: orig}
		files[real] = st
		return st, nil
	}

	applied := make([]bool, len(findings))
	for i, f := range findings {
		if len(f.Fixes) == 0 || len(f.Fixes[0].Edits) == 0 {
			continue
		}
		edits := f.Fixes[0].Edits
		// Validate all edits of this fix as a unit before accepting any.
		type resolvedEdit struct {
			st   *fileState
			edit TextEdit
		}
		resolved := make([]resolvedEdit, 0, len(edits))
		ok := true
		for _, e := range edits {
			if e.File == "" || e.Start < 0 || e.End < e.Start {
				ok = false
				break
			}
			st, err := loadFile(e.File)
			if err != nil {
				return findings, 0, 0, err
			}
			if e.End > len(st.orig) {
				ok = false
				break
			}
			resolved = append(resolved, resolvedEdit{st: st, edit: e})
		}
		if !ok {
			continue
		}
		// Check for overlaps against already-accepted edits and within the fix itself.
		conflicts := false
		for j, re := range resolved {
			for _, prev := range re.st.accepted {
				if editsOverlap(prev, re.edit) {
					conflicts = true
					break
				}
			}
			if conflicts {
				break
			}
			for k := range j {
				if resolved[k].st == re.st && editsOverlap(resolved[k].edit, re.edit) {
					conflicts = true
					break
				}
			}
			if conflicts {
				break
			}
		}
		if conflicts {
			continue
		}
		for _, re := range resolved {
			re.st.accepted = append(re.st.accepted, re.edit)
		}
		applied[i] = true
		appliedFixes++
	}

	if appliedFixes == 0 {
		return findings, 0, 0, nil
	}

	// Build, parse, and format all modified files in memory before writing any.
	type preparedFile struct {
		path string
		perm os.FileMode
		data []byte
	}
	var prepared []preparedFile
	for _, path := range slices.Sorted(maps.Keys(files)) {
		st := files[path]
		if len(st.accepted) == 0 {
			continue
		}
		edits := slices.Clone(st.accepted)
		slices.SortFunc(edits, func(a, b TextEdit) int {
			return cmp.Or(
				cmp.Compare(a.Start, b.Start),
				cmp.Compare(a.End, b.End),
				cmp.Compare(a.NewText, b.NewText),
			)
		})
		buf := slices.Clone(st.orig)
		for i := len(edits) - 1; i >= 0; i-- {
			e := edits[i]
			buf = slices.Concat(buf[:e.Start], []byte(e.NewText), buf[e.End:])
		}
		fset := token.NewFileSet()
		if _, err := parser.ParseFile(fset, st.realPath, buf, parser.ParseComments); err != nil {
			return findings, 0, 0, fmt.Errorf("apply fix %s: edited file does not parse: %w", st.realPath, err)
		}
		formatted, err := format.Source(buf)
		if err != nil {
			return findings, 0, 0, fmt.Errorf("apply fix %s: format: %w", st.realPath, err)
		}
		prepared = append(prepared, preparedFile{path: st.realPath, perm: st.perm, data: formatted})
	}

	for _, pf := range prepared {
		if err := writeAtomic(pf.path, pf.data, pf.perm); err != nil {
			return findings, 0, modifiedFiles, fmt.Errorf("apply fix %s: %w", pf.path, err)
		}
		modifiedFiles++
	}

	for i, f := range findings {
		if !applied[i] {
			remaining = append(remaining, f)
		}
	}
	return remaining, appliedFixes, modifiedFiles, nil
}

func editsOverlap(a, b TextEdit) bool {
	if a.Start == a.End && b.Start == b.End {
		return a.Start == b.Start
	}
	return a.Start < b.End && b.Start < a.End
}

func writeAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".gotcha-fix-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
