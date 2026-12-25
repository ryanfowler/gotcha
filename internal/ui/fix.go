package ui

import (
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/ryanfowler/gotcha/internal/report"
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

// maxFixFileBytes bounds the size of a file that a preview reads. The edits of
// a fix have byte offsets, so the preview needs the complete file.
const maxFixFileBytes = 16 << 20

var errBadFix = errors.New("the edits do not fit the file")

// handleFix serves GET /api/fix?finding=<n>&fix=<n>. It returns the hunks of a
// suggested fix. The numbers are indexes into the findings of the report and
// into the fixes of the finding. The server changes no file.
//
// The files obey the same restrictions as in handleSource.
func (s *Server) handleFix(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	finding, err1 := strconv.Atoi(q.Get("finding"))
	fix, err2 := strconv.Atoi(q.Get("fix"))
	if err1 != nil || err2 != nil {
		http.Error(w, "finding and fix must be numbers", http.StatusBadRequest)
		return
	}
	if finding < 0 || finding >= len(s.findings) || fix < 0 || fix >= len(s.findings[finding].Fixes) {
		http.Error(w, "the report has no such fix", http.StatusNotFound)
		return
	}
	hunks, err := s.preview(s.findings[finding].Fixes[fix])
	if err != nil {
		writeSourceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(hunks)
}

// preview returns the hunks of a fix, in the order of the files in its edits.
func (s *Server) preview(fix report.SuggestedFix) ([]Hunk, error) {
	var files []string
	edits := make(map[string][]report.TextEdit)
	for _, e := range fix.Edits {
		if _, ok := edits[e.File]; !ok {
			files = append(files, e.File)
		}
		edits[e.File] = append(edits[e.File], e)
	}
	hunks := []Hunk{}
	for _, file := range files {
		f, rel, err := s.open(file)
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(f, maxFixFileBytes+1))
		f.Close()
		if err != nil {
			return nil, err
		}
		if len(data) > maxFixFileBytes {
			return nil, errBadFix
		}
		changed, err := diff(string(data), edits[file])
		if err != nil {
			return nil, err
		}
		for _, h := range changed {
			h.File = rel
			hunks = append(hunks, h)
		}
	}
	return hunks, nil
}

// diff returns the changes that edits make to a text. Edits that touch the same
// line give one hunk. Edits that overlap, or are outside the text, give an error.
func diff(text string, edits []report.TextEdit) ([]Hunk, error) {
	edits = slices.Clone(edits)
	slices.SortStableFunc(edits, func(a, b report.TextEdit) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.End, b.End))
	})
	for i, e := range edits {
		if e.Start < 0 || e.End < e.Start || e.End > len(text) {
			return nil, errBadFix
		}
		// The order of two insertions at one position is not known.
		if i > 0 && (e.Start < edits[i-1].End || e.End == edits[i-1].Start) {
			return nil, errBadFix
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
