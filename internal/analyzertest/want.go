package analyzertest

import (
	"fmt"
	"go/types"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/scanner"
	"unicode"
	"unicode/utf8"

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
}

func (e expectation) String() string {
	if e.name == "" {
		return fmt.Sprintf("diagnostic %#q", e.rx)
	}
	return fmt.Sprintf("fact %s:%#q", e.name, e.rx)
}

// check compares the diagnostics and facts of an action with the comments. It
// looks only at the facts of the package itself.
func check(t analysistest.Testing, dir string, u *unit, act *action) {
	short := func(file string) string {
		return filepath.ToSlash(strings.TrimPrefix(file, filepath.Join(dir, "src")+string(filepath.Separator)))
	}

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

	match := func(at line, name, message string) {
		for i, e := range want[at] {
			if e.name == name && e.rx.MatchString(message) {
				want[at] = slices.Delete(want[at], i, i+1)
				return
			}
		}
		kind := "diagnostic"
		if name != "" {
			kind = "fact of " + name
		}
		t.Errorf("%s:%d: unexpected %s: %s (want %v)", short(at.file), at.n, kind, message, want[at])
	}
	for _, d := range act.diagnostics {
		pos := fset.Position(d.Pos)
		match(line{pos.Filename, pos.Line}, "", d.Message)
	}
	for key, f := range act.facts {
		name, at := "package", line{n: 1}
		if key.obj != nil {
			pos := fset.Position(key.obj.Pos())
			name, at = key.obj.Name(), line{pos.Filename, pos.Line}
		} else {
			at.file = fset.Position(u.files[0].Pos()).Filename
		}
		match(at, name, factText(u.types, key.obj, f))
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

func factText(pkg *types.Package, obj types.Object, f fact) string {
	if obj == nil {
		return fmt.Sprintf("{%v %v}", pkg, f.own) // the format of analysistest
	}
	return fmt.Sprint(f.own)
}

// parseWant parses the text after "want": an optional line offset such as +1,
// then regular expressions in quotes. The name of an object and a colon come
// before the expression of a fact.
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
		case scanner.Ident:
			name = s.TokenText()
			if s.Scan() != ':' {
				return 0, nil, fmt.Errorf("got %s after %s, want ':'", s.TokenText(), name)
			}
			tok = s.Scan()
		}
		if tok != scanner.String && tok != scanner.RawString {
			return 0, nil, fmt.Errorf("got %s, want a regular expression", s.TokenText())
		}
		pattern, unquoteErr := strconv.Unquote(s.TokenText())
		if unquoteErr != nil {
			return 0, nil, unquoteErr
		}
		rx, rxErr := regexp.Compile(pattern)
		if rxErr != nil {
			return 0, nil, rxErr
		}
		expects = append(expects, expectation{name, rx})
	}
	return delta, expects, err
}
