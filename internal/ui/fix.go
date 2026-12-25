package ui

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"github.com/ryanfowler/gotcha/internal/report"
)

// Hunk is one changed part of a file in the preview of a suggested fix.
type Hunk = report.Hunk

// maxFixFileBytes bounds the size of a file that a preview reads. The edits of
// a fix have byte offsets, so the preview needs the complete file.
const maxFixFileBytes = 16 << 20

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
			return nil, report.ErrBadFix
		}
		changed, err := report.DiffLines(string(data), edits[file])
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
