package analyzertest

import (
	"cmp"
	"fmt"
	"go/token"
	"slices"

	"golang.org/x/tools/go/analysis"
)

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
