package report

import (
	"go/ast"
	"go/token"
	"path/filepath"
	"strings"
)

const ignorePrefix = "//gotcha:ignore"

// IgnoreDirective is one inline //gotcha:ignore comment in a source file.
type IgnoreDirective struct {
	File   string
	Line   int
	Rules  map[string]bool // rule IDs or "all"
	Reason string
}

// IgnoreSet holds all inline //gotcha:ignore directives parsed from source files.
type IgnoreSet struct {
	// byLine maps (clean file path, target line) to directives applying to that line.
	byLine map[fileLine][]*IgnoreDirective
}

type fileLine struct {
	file string
	line int
}

// ParseIgnores extracts //gotcha:ignore directives from the given parsed files.
//
// Syntax:
//
//	//gotcha:ignore <rule>[,<rule>...] [reason]
//	//gotcha:ignore all [reason]
//
// A trailing comment on a line with code applies to that line. A standalone
// comment line applies to the line immediately following its comment group.
func ParseIgnores(fset *token.FileSet, files []*ast.File) *IgnoreSet {
	set := &IgnoreSet{byLine: make(map[fileLine][]*IgnoreDirective)}
	set.AddFiles(fset, files)
	return set
}

// AddFiles parses //gotcha:ignore directives from additional files into set.
func (s *IgnoreSet) AddFiles(fset *token.FileSet, files []*ast.File) {
	if s.byLine == nil {
		s.byLine = make(map[fileLine][]*IgnoreDirective)
	}
	for _, f := range files {
		if f == nil || len(f.Comments) == 0 {
			continue
		}
		var codeLines map[int]bool // set at the first directive: most files have none
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				d, ok := parseIgnoreComment(fset, c)
				if !ok {
					continue
				}
				if codeLines == nil {
					codeLines = collectCodeLines(fset, f)
				}
				clean := filepath.Clean(d.File)
				if codeLines[d.Line] {
					// Trailing comment on a line with code: applies only to this line.
					s.add(clean, d.Line, d)
				} else {
					// Standalone comment: applies to the line right after the comment group.
					s.add(clean, fset.Position(cg.End()).Line+1, d)
				}
			}
		}
	}
}

func (s *IgnoreSet) add(file string, line int, d *IgnoreDirective) {
	key := fileLine{file: file, line: line}
	s.byLine[key] = append(s.byLine[key], d)
}

// Matches reports whether a finding at (file, line) for rule is suppressed.
func (s *IgnoreSet) Matches(file string, line int, rule string) bool {
	if s == nil || len(s.byLine) == 0 {
		return false
	}
	dirs := s.byLine[fileLine{file: filepath.Clean(file), line: line}]
	for _, d := range dirs {
		if d.Rules["all"] || d.Rules[rule] {
			return true
		}
	}
	return false
}

// Filter removes findings suppressed by an inline //gotcha:ignore directive.
func (s *IgnoreSet) Filter(findings []Finding) (kept []Finding, suppressed int) {
	if s == nil || len(s.byLine) == 0 {
		return findings, 0
	}
	kept = make([]Finding, 0, len(findings))
	for _, f := range findings {
		if s.Matches(f.File, f.Line, f.Rule) {
			suppressed++
			continue
		}
		kept = append(kept, f)
	}
	return kept, suppressed
}

func parseIgnoreComment(fset *token.FileSet, c *ast.Comment) (*IgnoreDirective, bool) {
	text := c.Text
	if !strings.HasPrefix(text, ignorePrefix) {
		return nil, false
	}
	rest := text[len(ignorePrefix):]
	if len(rest) == 0 || (rest[0] != ' ' && rest[0] != '\t') {
		return nil, false
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return nil, false
	}
	// Consume comma-separated rule tokens, tolerating spaces after commas
	// (e.g. "goroutine-race, mixed-atomic-access why").
	rules := make(map[string]bool)
	cur := rest
	for cur != "" {
		var tok string
		if idx := strings.IndexAny(cur, " \t"); idx >= 0 {
			tok = cur[:idx]
			cur = strings.TrimSpace(cur[idx+1:])
		} else {
			tok = cur
			cur = ""
		}
		hasTrailingComma := strings.HasSuffix(tok, ",")
		for _, r := range strings.Split(tok, ",") {
			r = strings.TrimSpace(r)
			if r == "" {
				continue
			}
			if r == "all" {
				rules["all"] = true
			} else if _, known := LookupRule(r); known {
				rules[r] = true
			}
		}
		if !hasTrailingComma {
			break
		}
	}
	reason := cur
	if len(rules) == 0 {
		return nil, false
	}
	pos := fset.Position(c.Pos())
	return &IgnoreDirective{
		File:   pos.Filename,
		Line:   pos.Line,
		Rules:  rules,
		Reason: reason,
	}, true
}

// collectCodeLines returns the set of line numbers in f that contain at least
// one non-comment AST token.
func collectCodeLines(fset *token.FileSet, f *ast.File) map[int]bool {
	lines := make(map[int]bool)
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch n.(type) {
		case *ast.Comment, *ast.CommentGroup, *ast.File:
			return true
		}
		if p := n.Pos(); p.IsValid() {
			lines[fset.Position(p).Line] = true
		}
		if e := n.End(); e.IsValid() {
			lines[fset.Position(e).Line] = true
		}
		return true
	})
	return lines
}
