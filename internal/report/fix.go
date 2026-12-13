package report

import (
	"cmp"
	"fmt"
	"go/format"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
)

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
