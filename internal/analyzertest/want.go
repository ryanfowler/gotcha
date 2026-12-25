package analyzertest

import (
	"fmt"
	"go/token"
	"go/types"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/scanner"
	"unicode"
	"unicode/utf8"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"
)

// line is a line of a source file.
type line struct {
	file string
	n    int
}

// expectation is one part of a "// want" comment.
type expectation struct {
	name string // the object of the fact, "package", or "" for a diagnostic
	rx   *regexp.Regexp

	// The options of a diagnostic.
	category string // the exact category, or "" for any
	related  []relatedExpectation
}

// relatedExpectation is one "related" option.
type relatedExpectation struct {
	rx     *regexp.Regexp
	onLine bool
	offset int // from the line of the diagnostic, if onLine is true
}

func (e expectation) String() string {
	if e.name != "" {
		return fmt.Sprintf("fact %s:%#q", e.name, e.rx)
	}
	text := fmt.Sprintf("diagnostic %#q", e.rx)
	if e.options() == 0 {
		return text
	}
	var options []string
	if e.category != "" {
		options = append(options, fmt.Sprintf("category:%q", e.category))
	}
	for _, r := range e.related {
		offset := ""
		if r.onLine {
			offset = fmt.Sprintf("%+d", r.offset)
		}
		options = append(options, fmt.Sprintf("related%s:%#q", offset, r.rx))
	}
	return text + " {" + strings.Join(options, " ") + "}"
}

// options returns the number of options.
func (e expectation) options() int {
	n := len(e.related)
	if e.category != "" {
		n++
	}
	return n
}

// matchOptions reports whether a diagnostic at the given line agrees with the
// options. The related options must match different elements of d.Related, in
// the same sequence. Other elements can be before, between, and after them.
func (e expectation) matchOptions(at line, d analysis.Diagnostic) bool {
	if e.category != "" && e.category != d.Category {
		return false
	}
	rest := e.related
	for _, info := range d.Related {
		if len(rest) == 0 {
			break
		}
		if rest[0].rx.MatchString(info.Message) &&
			(!rest[0].onLine || lineOf(info.Pos) == line{at.file, at.n + rest[0].offset}) {
			rest = rest[1:]
		}
	}
	return len(rest) == 0
}

func lineOf(pos token.Pos) line {
	p := fset.Position(pos)
	return line{p.Filename, p.Line}
}

// shortName returns the name of a file without the source directory of the test.
func shortName(dir, file string) string {
	return filepath.ToSlash(strings.TrimPrefix(file, filepath.Join(dir, "src")+string(filepath.Separator)))
}

// check compares the diagnostics and facts of an action with the comments. It
// looks only at the facts of the package itself.
func check(t analysistest.Testing, dir string, u *unit, act *action) {
	if h, ok := t.(interface{ Helper() }); ok {
		h.Helper()
	}
	short := func(file string) string { return shortName(dir, file) }

	want := make(map[line][]expectation)
	for _, f := range u.files {
		for _, group := range f.Comments {
			for _, c := range group.List {
				text := strings.TrimSuffix(c.Text[2:], "*/")
				if _, after, ok := strings.Cut(text, "// want"); ok {
					text = "want" + after
				}
				text, ok := strings.CutPrefix(strings.TrimSpace(text), "want")
				if !ok {
					continue
				}
				if r, _ := utf8.DecodeRuneInString(text); text != "" && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_') {
					continue
				}
				pos := fset.Position(c.Pos())
				delta, expects, err := parseWant(text)
				if err != nil {
					t.Errorf("%s:%d: in 'want' comment: %v", short(pos.Filename), pos.Line, err)
				} else if len(expects) > 0 {
					key := line{pos.Filename, pos.Line + delta}
					want[key] = append(want[key], expects...)
				}
			}
		}
	}

	// match removes the expectation that agrees with a fact or a diagnostic. If
	// more than one agrees, it removes the one with the most options, so that the
	// others stay available to other diagnostics. A fact has a zero diagnostic.
	match := func(at line, name, message string, d analysis.Diagnostic) {
		if h, ok := t.(interface{ Helper() }); ok {
			h.Helper()
		}
		best, details := -1, false
		for i, e := range want[at] {
			details = details || e.options() > 0
			if e.name == name && e.rx.MatchString(message) && e.matchOptions(at, d) &&
				(best < 0 || e.options() > want[at][best].options()) {
				best = i
			}
		}
		if best >= 0 {
			want[at] = slices.Delete(want[at], best, best+1)
			return
		}
		kind := "diagnostic"
		if name != "" {
			kind = "fact of " + name
		} else if details {
			message += " " + describeOptions(d, short)
		}
		t.Errorf("%s:%d: unexpected %s: %s (want %v)", short(at.file), at.n, kind, message, want[at])
	}
	for _, d := range act.diagnostics {
		match(lineOf(d.Pos), "", d.Message, d)
	}
	for key, f := range act.facts {
		name, at := "package", line{n: 1}
		if key.obj != nil {
			name, at = key.obj.Name(), lineOf(key.obj.Pos())
		} else {
			at.file = fset.Position(u.files[0].Pos()).Filename
		}
		match(at, name, factText(u.types, key.obj, f), analysis.Diagnostic{})
	}

	var missing []string
	for at, expects := range want {
		for _, e := range expects {
			missing = append(missing, fmt.Sprintf("%s:%d: no match for %s", short(at.file), at.n, e))
		}
	}
	slices.Sort(missing)
	for _, m := range missing {
		t.Errorf("%s", m)
	}
}

// describeOptions returns the parts of a diagnostic that options can examine.
func describeOptions(d analysis.Diagnostic, short func(string) string) string {
	parts := []string{fmt.Sprintf("category:%q", d.Category)}
	for _, info := range d.Related {
		at := lineOf(info.Pos)
		parts = append(parts, fmt.Sprintf("related:%q at %s:%d", info.Message, short(at.file), at.n))
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

func factText(pkg *types.Package, obj types.Object, f fact) string {
	if obj == nil {
		return fmt.Sprintf("{%v %v}", pkg, f.own) // the format of analysistest
	}
	return fmt.Sprint(f.own)
}

// parseWant parses the text after "want": an optional line offset such as +1,
// then regular expressions in quotes. The name of an object and a colon come
// before the expression of a fact. Options in braces can come after the
// expression of a diagnostic.
func parseWant(text string) (delta int, expects []expectation, err error) {
	var s scanner.Scanner
	s.Init(strings.NewReader(text))
	s.Mode = scanner.ScanIdents | scanner.ScanStrings | scanner.ScanRawStrings | scanner.ScanInts
	s.Error = func(_ *scanner.Scanner, msg string) { err = fmt.Errorf("%s", msg) }
	for tok := s.Scan(); tok != scanner.EOF; tok = s.Scan() {
		name := ""
		switch tok {
		case '+':
			if s.Scan() != scanner.Int {
				return 0, nil, fmt.Errorf("got +%s, want +Int", s.TokenText())
			}
			delta, _ = strconv.Atoi(s.TokenText())
			continue
		case '{':
			if len(expects) == 0 {
				return 0, nil, fmt.Errorf("got options before a regular expression")
			}
			last := &expects[len(expects)-1]
			if last.name != "" || last.options() > 0 {
				return 0, nil, fmt.Errorf("got options after %s, want them after a diagnostic without options", last)
			}
			if err := parseOptions(&s, last); err != nil {
				return 0, nil, err
			}
			continue
		case scanner.Ident:
			name = s.TokenText()
			if s.Scan() != ':' {
				return 0, nil, fmt.Errorf("got %s after %s, want ':'", s.TokenText(), name)
			}
			tok = s.Scan()
		}
		rx, rxErr := parsePattern(&s, tok)
		if rxErr != nil {
			return 0, nil, rxErr
		}
		expects = append(expects, expectation{name: name, rx: rx})
	}
	return delta, expects, err
}

// parseOptions parses the options of a diagnostic, from after the left brace to
// the right brace.
func parseOptions(s *scanner.Scanner, e *expectation) error {
	for tok := s.Scan(); tok != '}'; tok = s.Scan() {
		option := s.TokenText()
		if tok != scanner.Ident || option != "category" && option != "related" {
			return fmt.Errorf("got %q in the options, want category, related, or '}'", option)
		}
		tok = s.Scan()
		var r relatedExpectation
		if option == "related" && (tok == '+' || tok == '-') {
			sign := s.TokenText()
			if s.Scan() != scanner.Int {
				return fmt.Errorf("got related%s%s, want related%sInt", sign, s.TokenText(), sign)
			}
			offset, err := strconv.Atoi(sign + s.TokenText())
			if err != nil {
				return err
			}
			r.onLine, r.offset = true, offset
			tok = s.Scan()
		}
		if tok != ':' {
			return fmt.Errorf("got %q after %s, want ':'", s.TokenText(), option)
		}
		tok = s.Scan()
		if option == "related" {
			rx, err := parsePattern(s, tok)
			if err != nil {
				return err
			}
			r.rx = rx
			e.related = append(e.related, r)
			continue
		}
		category, err := parseString(s, tok)
		if err != nil {
			return err
		}
		if category == "" || e.category != "" {
			return fmt.Errorf("got category:%q, want one category that is not empty", category)
		}
		e.category = category
	}
	if e.options() == 0 {
		return fmt.Errorf("got no options in the braces")
	}
	return nil
}

// parsePattern compiles the current token, which must be a string.
func parsePattern(s *scanner.Scanner, tok rune) (*regexp.Regexp, error) {
	pattern, err := parseString(s, tok)
	if err != nil {
		return nil, err
	}
	return regexp.Compile(pattern)
}

// parseString returns the value of the current token, which must be a string.
func parseString(s *scanner.Scanner, tok rune) (string, error) {
	if tok != scanner.String && tok != scanner.RawString {
		return "", fmt.Errorf("got %s, want a string in quotes", s.TokenText())
	}
	return strconv.Unquote(s.TokenText())
}
