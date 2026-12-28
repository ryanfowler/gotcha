package report

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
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

// ErrBadFix reports that the edits of a fix overlap, or that they are for a different text.
var ErrBadFix = errors.New("the edits do not fit the file")

// ContentHash returns the hash that a TextEdit has of the content of its file.
func ContentHash(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// fits reports whether text is the content of the file for which the analysis made the edit.
func (e TextEdit) fits(text string) bool {
	return 0 <= e.Start && e.Start <= e.End && e.End <= len(text) && e.FileHash == ContentHash([]byte(text))
}

// DiffLines returns the line hunks that edits make to text. Edits that touch
// the same line give one hunk. The error is ErrBadFix, or nil.
func DiffLines(text string, edits []TextEdit) ([]Hunk, error) {
	edits = slices.Clone(edits)
	slices.SortStableFunc(edits, func(a, b TextEdit) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.End, b.End))
	})
	for i, e := range edits {
		if !e.fits(text) {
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

// FixResult tells what ApplyFixes did.
type FixResult struct {
	Remaining []Finding // the findings whose fix ApplyFixes did not apply
	Applied   int       // the number of applied fixes
	Files     int       // the number of changed files
	Skipped   []string  // the reasons why it could not change some of the files
}

// ApplyFixes applies the first suggested fix of each finding to the files. It applies all
// edits of a fix, or none. It skips a fix that overlaps an earlier one. It also skips a fix
// for a file that it cannot change, or that changed after the analysis: the positions of the
// edits are then those of a different text.
//
// It formats and checks all new files before it replaces the first one. If err is not
// nil, no file changed, or err tells how many did.
func ApplyFixes(findings []Finding) (res FixResult, err error) {
	files := make(fixFiles)
	defer files.release()
	for _, f := range findings {
		if len(f.Fixes) == 0 || len(f.Fixes[0].Edits) == 0 {
			res.Remaining = append(res.Remaining, f)
			continue
		}
		err := files.accept(f.Fixes[0].Edits)
		if err == nil {
			res.Applied++
			continue
		}
		res.Remaining = append(res.Remaining, f)
		if err != errOverlap && !slices.Contains(res.Skipped, err.Error()) {
			res.Skipped = append(res.Skipped, err.Error())
		}
	}

	var changed []*fixFile
	for _, path := range slices.Sorted(maps.Keys(files)) {
		if file := files[path]; len(file.edits) > 0 {
			changed = append(changed, file)
		}
	}
	for _, step := range []func(*fixFile) error{(*fixFile).prepare, (*fixFile).checkCurrent} {
		for _, file := range changed {
			if err := step(file); err != nil {
				return FixResult{}, fmt.Errorf("--fix changed no file: %w", err)
			}
		}
	}
	for _, file := range changed {
		if err := file.replace(); err != nil {
			return FixResult{}, fmt.Errorf("--fix changed only %d of %s: %w", res.Files, Plural(len(changed), "file"), err)
		}
		res.Files++
	}
	return res, nil
}

var errOverlap = errors.New("the fix overlaps an earlier one")

// fixFiles has the files that the fixes edit, by their real paths. Thus a change through a
// symbolic link keeps the link.
type fixFiles map[string]*fixFile

// accept adds the edits of one fix to their files. If there is an error, it adds none.
func (files fixFiles) accept(edits []TextEdit) (err error) {
	var added []*fixFile // the file of each added edit
	defer func() {
		if err != nil {
			for _, file := range added {
				file.edits = file.edits[:len(file.edits)-1]
			}
		}
	}()
	for _, e := range edits {
		path, err := filepath.EvalSymlinks(e.File)
		if err != nil {
			return err
		}
		file := files[path]
		if file == nil {
			file = openFixFile(path)
			files[path] = file
		}
		switch {
		case file.err != nil:
			return file.err
		case !e.fits(file.text):
			return fmt.Errorf("%s changed after the analysis", path)
		case slices.ContainsFunc(file.edits, func(other TextEdit) bool { return editsOverlap(other, e) }):
			return errOverlap
		}
		file.edits = append(file.edits, e)
		added = append(added, file)
	}
	return nil
}

func (files fixFiles) release() {
	for _, file := range files {
		file.release()
	}
}

// fixFile is a file that a fix edits.
type fixFile struct {
	path  string
	err   error // the reason why ApplyFixes cannot change the file
	text  string
	perm  os.FileMode
	edits []TextEdit
	// next gets the new content, and then replaces the file in one step. It is also a lock, because
	// it has the same name in each process: two processes never use the same old text. It is nil
	// if this process does not have the lock.
	next *os.File
}

// openFixFile locks and reads a file. The caller must call release.
func openFixFile(path string) *fixFile {
	file := &fixFile{path: path}
	file.err = func() error {
		// A replacement needs only the permission of the directory. That of the file must also count.
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		file.perm = info.Mode().Perm()
		if file.perm&0o222 == 0 { // the system permits everything to the user root
			return fmt.Errorf("%s is read-only", path)
		}
		lock := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".gotcha-fix")
		file.next, err = os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("another gotcha process changes %s (if there is none, remove %s)", path, lock)
		}
		if err != nil {
			return err
		}
		// Read the file with the lock, and by its name: another process can replace it before that.
		text, err := os.ReadFile(path)
		file.text = string(text)
		return err
	}()
	return file
}

// prepare writes the formatted text with all edits to next.
func (f *fixFile) prepare() error {
	slices.SortFunc(f.edits, func(a, b TextEdit) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.End, b.End))
	})
	var text bytes.Buffer
	at := 0
	for _, e := range f.edits {
		text.WriteString(f.text[at:e.Start] + e.NewText)
		at = e.End
	}
	text.WriteString(f.text[at:])
	if _, err := parser.ParseFile(token.NewFileSet(), f.path, text.Bytes(), parser.ParseComments); err != nil {
		return fmt.Errorf("the edited file does not parse: %w", err)
	}
	formatted, err := format.Source(text.Bytes())
	if err != nil {
		return fmt.Errorf("format %s: %w", f.path, err)
	}
	_, err = f.next.Write(formatted)
	return errors.Join(err, f.next.Chmod(f.perm), f.next.Close())
}

// checkCurrent returns an error if an editor changed the file after openFixFile. An editor
// does not know the lock, and the new content of many files needs time.
func (f *fixFile) checkCurrent() error {
	text, err := os.ReadFile(f.path)
	if err == nil && string(text) != f.text {
		err = fmt.Errorf("%s changed at the same time; run gotcha again", f.path)
	}
	return err
}

// replace gives the file the content of next, and releases the lock in the same step.
func (f *fixFile) replace() error {
	err := os.Rename(f.next.Name(), f.path)
	if err == nil {
		f.next = nil
	}
	return err
}

func (f *fixFile) release() {
	if f.next != nil {
		f.next.Close() // an error if prepare closed it
		os.Remove(f.next.Name())
	}
}

func editsOverlap(a, b TextEdit) bool {
	if a.Start == a.End && b.Start == b.End {
		return a.Start == b.Start
	}
	return a.Start < b.End && b.Start < a.End
}
