package analyzertest_test

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// bad is a fact for each function with "Bad" in its name.
type bad struct{ Name string }

func (*bad) AFact()           {}
func (b *bad) String() string { return "bad " + b.Name }

// badCalls reports each call of a function that has the fact bad.
var badCalls = &analysis.Analyzer{
	Name:      "badcalls",
	Doc:       "reports calls of functions with Bad in the name",
	Requires:  []*analysis.Analyzer{engine.Syntax},
	FactTypes: []analysis.Fact{new(bad)},
	Run: func(pass *analysis.Pass) (any, error) {
		for _, obj := range pass.TypesInfo.Defs {
			if fn, ok := obj.(*types.Func); ok && strings.Contains(fn.Name(), "Bad") {
				pass.ExportObjectFact(fn, &bad{fn.Name()})
			}
		}
		for _, f := range pass.Files {
			ast.Inspect(f, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					if fn, ok := pass.TypesInfo.Uses[id].(*types.Func); ok && pass.ImportObjectFact(fn, new(bad)) {
						pass.Reportf(id.Pos(), "use of %s", fn.Name())
					}
				}
				return true
			})
		}
		return nil, nil
	},
}

// recorder keeps the errors that Run reports.
type recorder struct{ errs []string }

func (r *recorder) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}

func run(t *testing.T, a *analysis.Analyzer, p string) []string {
	t.Helper()
	dir := writeFiles(t, map[string]string{
		"p/p.go":     p,
		"dep/dep.go": "package dep\n\nfunc IsBad() {}\n",
	})
	r := new(recorder)
	analyzertest.Run(r, dir, a, "p")
	slices.Sort(r.errs)
	return r.errs
}

// writeFiles writes the files of a GOPATH, and returns its directory.
func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, src := range files {
		file := filepath.Join(dir, "src", name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestRun(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      []string // a part of each error
	}{
		{name: "all match", src: `package p

import "dep"

func Bad() {} // want Bad:"^bad Bad$"

func F() {
	dep.IsBad() // want "use of IsBad"
	// want +1 "use of Bad"
	Bad()
}
`},
		{name: "a diagnostic without a comment", src: "package p\n\nimport \"dep\"\n\nfunc F() { dep.IsBad() }\n",
			want: []string{"p/p.go:5: unexpected diagnostic: use of IsBad"}},
		{name: "a comment without a diagnostic", src: "package p\n\nfunc F() {} // want \"x\"\n",
			want: []string{"p/p.go:3: no match for diagnostic"}},
		{name: "a different diagnostic", src: "package p\n\nimport \"dep\"\n\nfunc F() { dep.IsBad() } // want \"other\"\n",
			want: []string{"p/p.go:5: no match for diagnostic", "p/p.go:5: unexpected diagnostic"}},
		{name: "one comment for two diagnostics", src: "package p\n\nimport \"dep\"\n\nfunc F() { dep.IsBad(); dep.IsBad() } // want \"use\"\n",
			want: []string{"unexpected diagnostic"}},
		{name: "a fact without a comment", src: "package p\n\nfunc Bad() {}\n",
			want: []string{"p/p.go:3: unexpected fact of Bad: bad Bad"}},
		{name: "a comment that is not correct", src: "package p\n\nfunc F() {} // want x\n",
			want: []string{"in 'want' comment"}},
		{name: "ordinary comments starting with want prefix", src: `package p

// wants to check ordinary comments
/* wanted: something else */
// wantFoo should not trigger
// want_bar should not trigger
// want1 should not trigger
// note // wants nothing here
func F() {}
`},
		{name: "valid want comments without space after want", src: `package p

import "dep"

func F() {
	dep.IsBad() // want"use of IsBad"
	dep.IsBad() // want` + "`use of IsBad`" + `
	// want+1 "use of IsBad"
	dep.IsBad()
	dep.IsBad() /* want
"use of IsBad" */
}
`},
		{name: "multiple want comments targeting same line", src: `package p

import "dep"

func F() {
	// want +2 "use of IsBad"
	// want +1 "use of IsBad"
	dep.IsBad(); dep.IsBad()
}

func G() {
	// want +1 "use of IsBad"
	dep.IsBad(); dep.IsBad() // want "use of IsBad"
}
`},
		{name: "multiple want comments targeting same line with missing match", src: `package p

import "dep"

func F() {
	// want +1 "use of IsBad"
	dep.IsBad() // want "second"
}
`, want: []string{"p/p.go:7: no match for diagnostic `second`"}},
		{name: "a type error", src: "package p\n\nvar x int = \"\"\n",
			want: []string{"the package has errors"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := run(t, badCalls, tc.src)
			if !slices.EqualFunc(got, tc.want, strings.Contains) {
				t.Errorf("errors %q, want %q", got, tc.want)
			}
		})
	}
}

// lossy loses its field in gob, because the field is not exported.
type lossy struct{ Kept, lost int }

func (*lossy) AFact() {}

// TestImportedFactIsDecoded checks that another package sees only what the
// encoding of a fact keeps.
func TestImportedFactIsDecoded(t *testing.T) {
	var got lossy
	run(t, &analysis.Analyzer{
		Name:      "lossy",
		Doc:       "exports a fact that gob does not keep",
		FactTypes: []analysis.Fact{new(lossy)},
		Run: func(pass *analysis.Pass) (any, error) {
			switch pass.Pkg.Path() {
			case "dep":
				pass.ExportPackageFact(&lossy{Kept: 1, lost: 2})
			case "p":
				pass.ImportPackageFact(pass.Pkg.Imports()[0], &got)
			}
			return nil, nil
		},
	}, "package p\n\nimport _ \"dep\"\n")
	if want := (lossy{Kept: 1}); got != want {
		t.Errorf("imported %+v, want %+v", got, want)
	}
}

// TestNoFactTypes checks that an analyzer without fact types finds no facts in
// its dependencies.
func TestNoFactTypes(t *testing.T) {
	ran := false
	errs := run(t, &analysis.Analyzer{
		Name: "nofacts",
		Doc:  "looks for facts without fact types",
		Run: func(pass *analysis.Pass) (any, error) {
			ran = true
			dep := pass.Pkg.Imports()[0]
			if pass.ImportPackageFact(dep, new(bad)) || pass.ImportObjectFact(dep.Scope().Lookup("IsBad"), new(bad)) ||
				len(pass.AllObjectFacts())+len(pass.AllPackageFacts()) > 0 {
				t.Error("found a fact")
			}
			return nil, nil
		},
	}, "package p\n\nimport _ \"dep\"\n")
	if !ran || len(errs) > 0 {
		t.Errorf("ran = %t, errors %q", ran, errs)
	}
}

// TestStandardLibraryOnce checks that two runs share the standard library.
func TestStandardLibraryOnce(t *testing.T) {
	runs := make(map[string]int)
	a := &analysis.Analyzer{
		Name:      "count",
		Doc:       "counts the packages",
		FactTypes: []analysis.Fact{new(bad)},
		Run: func(pass *analysis.Pass) (any, error) {
			if path := pass.Pkg.Path(); path == "errors" || path == "p" {
				runs[path]++
			}
			return nil, nil
		},
	}
	for range 2 {
		if errs := run(t, a, "package p\n\nimport _ \"errors\"\n"); len(errs) > 0 {
			t.Fatal(errs)
		}
	}
	if runs["errors"] != 1 || runs["p"] != 2 {
		t.Errorf("runs %v, want errors one time and p two times", runs)
	}
}

// TestUnsafeSkippedByFactAnalyzer checks that a fact-producing analyzer is not
// run on the synthetic "unsafe" package when a tested package imports it.
func TestUnsafeSkippedByFactAnalyzer(t *testing.T) {
	ran := make(map[string]int)
	a := &analysis.Analyzer{
		Name:      "nounsafe",
		Doc:       "records packages analyzed",
		FactTypes: []analysis.Fact{new(bad)},
		Run: func(pass *analysis.Pass) (any, error) {
			ran[pass.Pkg.Path()]++
			if pass.Pkg.Path() == "unsafe" {
				t.Errorf("analyzer ran on unsafe (files=%d)", len(pass.Files))
			}
			return nil, nil
		},
	}
	errs := run(t, a, "package p\n\nimport \"unsafe\"\n\nvar Size = unsafe.Sizeof(0)\n")
	if len(errs) > 0 {
		t.Fatalf("unexpected errors: %q", errs)
	}
	if ran["p"] != 1 {
		t.Errorf("ran[p] = %d, want 1", ran["p"])
	}
	if ran["unsafe"] != 0 {
		t.Errorf("ran[unsafe] = %d, want 0", ran["unsafe"])
	}
}

func TestValidateFixes(t *testing.T) {
	const src = "package p\n\nfunc F() {} // want \"fix\"\n"
	for _, tc := range []struct {
		name      string
		edits     func(pos token.Pos) []analysis.TextEdit
		wantPanic string
	}{
		{
			name: "two zero-length insertions at same pos",
			edits: func(pos token.Pos) []analysis.TextEdit {
				return []analysis.TextEdit{
					{Pos: pos, End: pos, NewText: []byte("a")},
					{Pos: pos, End: pos, NewText: []byte("b")},
				}
			},
			wantPanic: "two edits overlap",
		},
		{
			name: "two zero-length insertions at same pos with NoPos End",
			edits: func(pos token.Pos) []analysis.TextEdit {
				return []analysis.TextEdit{
					{Pos: pos, End: token.NoPos, NewText: []byte("a")},
					{Pos: pos, End: token.NoPos, NewText: []byte("b")},
				}
			},
			wantPanic: "two edits overlap",
		},
		{
			name: "zero-length insertion at start of replacement",
			edits: func(pos token.Pos) []analysis.TextEdit {
				return []analysis.TextEdit{
					{Pos: pos, End: pos, NewText: []byte("a")},
					{Pos: pos, End: pos + 4, NewText: []byte("b")},
				}
			},
		},
		{
			name: "zero-length insertion at end of replacement",
			edits: func(pos token.Pos) []analysis.TextEdit {
				return []analysis.TextEdit{
					{Pos: pos, End: pos + 4, NewText: []byte("a")},
					{Pos: pos + 4, End: pos + 4, NewText: []byte("b")},
				}
			},
		},
		{
			name: "zero-length insertion inside replacement",
			edits: func(pos token.Pos) []analysis.TextEdit {
				return []analysis.TextEdit{
					{Pos: pos, End: pos + 4, NewText: []byte("a")},
					{Pos: pos + 2, End: pos + 2, NewText: []byte("b")},
				}
			},
			wantPanic: "two edits overlap",
		},
		{
			name: "overlapping replacements",
			edits: func(pos token.Pos) []analysis.TextEdit {
				return []analysis.TextEdit{
					{Pos: pos, End: pos + 4, NewText: []byte("a")},
					{Pos: pos + 2, End: pos + 5, NewText: []byte("b")},
				}
			},
			wantPanic: "two edits overlap",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &analysis.Analyzer{
				Name:     "fixcheck",
				Doc:      "reports a diagnostic with suggested fixes",
				Requires: []*analysis.Analyzer{engine.Syntax},
				Run: func(pass *analysis.Pass) (any, error) {
					pos := pass.Files[0].Decls[0].Pos()
					pass.Report(analysis.Diagnostic{
						Pos:     pos,
						Message: "fix",
						SuggestedFixes: []analysis.SuggestedFix{{
							Message:   "test fix",
							TextEdits: tc.edits(pos),
						}},
					})
					return nil, nil
				},
			}
			var panicked any
			var errs []string
			func() {
				defer func() { panicked = recover() }()
				errs = run(t, a, src)
			}()
			if tc.wantPanic != "" {
				if panicked == nil || !strings.Contains(fmt.Sprint(panicked), tc.wantPanic) {
					t.Errorf("panic = %v, want substring %q", panicked, tc.wantPanic)
				}
				return
			}
			if panicked != nil {
				t.Fatalf("unexpected panic: %v", panicked)
			}
			if len(errs) > 0 {
				t.Errorf("unexpected errors: %q", errs)
			}
		})
	}
}

// An analyzer that does not require engine.Syntax must not see the syntax, because
// the driver can free it.
func TestUndeclaredSyntax(t *testing.T) {
	run(t, &analysis.Analyzer{
		Name: "undeclared",
		Doc:  "reads the syntax without a declaration",
		Run: func(pass *analysis.Pass) (any, error) {
			if pass.Files != nil || pass.TypesInfo != nil {
				t.Error("the analyzer sees the syntax")
			}
			return nil, nil
		},
	}, "package p")
}

// related reports each function whose name starts with "Use". The category is
// the rest of the name. The related information is each variable of the package.
var related = &analysis.Analyzer{
	Name:     "related",
	Doc:      "reports functions with a category and related information",
	Requires: []*analysis.Analyzer{engine.Syntax},
	Run: func(pass *analysis.Pass) (any, error) {
		var info []analysis.RelatedInformation
		for _, f := range pass.Files {
			for _, decl := range f.Decls {
				if gen, ok := decl.(*ast.GenDecl); ok && gen.Tok == token.VAR {
					name := gen.Specs[0].(*ast.ValueSpec).Names[0]
					info = append(info, analysis.RelatedInformation{Pos: name.Pos(), Message: "variable " + name.Name})
				}
			}
		}
		for _, f := range pass.Files {
			for _, decl := range f.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && strings.HasPrefix(fn.Name.Name, "Use") {
					pass.Report(analysis.Diagnostic{
						Pos:      fn.Pos(),
						Category: strings.ToLower(strings.TrimPrefix(fn.Name.Name, "Use")),
						Message:  "function",
						Related:  info,
					})
				}
			}
		}
		return nil, nil
	},
}

func TestWantOptions(t *testing.T) {
	for _, tc := range []struct {
		name, expect string
		want         []string // a part of each error
	}{
		{name: "no options", expect: `"function"`},
		{name: "category", expect: `"function" {category:"one"}`},
		{name: "all options", expect: "`function` {category:`one` related-2:`variable a` related:`variable b` related+2:`c$`}"},
		{name: "some of the related information", expect: `"function" {related:"a" related:"c"}`},
		{name: "the category is not a pattern", expect: `"function" {category:"on."}`,
			want: []string{"no match for diagnostic `function` {category:\"on.\"}", `unexpected diagnostic: function {category:"one", related:"variable a" at p/p.go:3,`}},
		{name: "a part of a category", expect: `"function" {category:"on"}`,
			want: []string{"no match", "unexpected"}},
		{name: "a different message", expect: `"function" {related:"other"}`,
			want: []string{"no match for diagnostic `function` {related:`other`}", "unexpected"}},
		{name: "a different line", expect: `"function" {related-1:"variable a"}`,
			want: []string{"{related-1:`variable a`}", "unexpected"}},
		{name: "a different sequence", expect: `"function" {related:"b$" related:"a$"}`,
			want: []string{"no match", "unexpected"}},
		{name: "one element for two options", expect: `"function" {related:"a$" related:"a$"}`,
			want: []string{"no match", "unexpected"}},
		{name: "options before a pattern", expect: `{category:"one"} "function"`,
			want: []string{"options before", "unexpected"}},
		{name: "options of a fact", expect: `UseOne:"x" {category:"one"}`,
			want: []string{"options after fact", "unexpected"}},
		{name: "two sets of options", expect: `"function" {category:"one"} {related:"a"}`,
			want: []string{"options after diagnostic", "unexpected"}},
		{name: "no options in the braces", expect: `"function" {}`,
			want: []string{"no options in the braces", "unexpected"}},
		{name: "an unknown option", expect: `"function" {rule:"one"}`,
			want: []string{`got "rule" in the options`, "unexpected"}},
		{name: "no right brace", expect: `"function" {category:"one"`,
			want: []string{`got "" in the options`, "unexpected"}},
		{name: "two categories", expect: `"function" {category:"one" category:"two"}`,
			want: []string{"want one category", "unexpected"}},
		{name: "an empty category", expect: `"function" {category:""}`,
			want: []string{"want one category", "unexpected"}},
		{name: "a category with an offset", expect: `"function" {category+1:"one"}`,
			want: []string{`got "+" after category`, "unexpected"}},
		{name: "an offset without a number", expect: `"function" {related+x:"a"}`,
			want: []string{"got related+x, want related+Int", "unexpected"}},
		{name: "an offset that is a string", expect: `"function" {related-"1":"a"}`,
			want: []string{`got related-"1", want related-Int`, "unexpected"}},
		{name: "an offset that is not decimal", expect: `"function" {related+0x1:"a"}`,
			want: []string{"invalid syntax", "unexpected"}},
		{name: "a related option without a string", expect: `"function" {related:a}`,
			want: []string{"want a string in quotes", "unexpected"}},
		{name: "a related pattern that is not correct", expect: `"function" {related:"("}`,
			want: []string{"missing closing )", "unexpected"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := run(t, related, "package p\n\nvar a int\nvar b int\nfunc UseOne() {} // want "+tc.expect+"\n\nvar c int\n")
			if !slices.EqualFunc(got, tc.want, strings.Contains) {
				t.Errorf("errors %q, want %q", got, tc.want)
			}
		})
	}
}

// TestWantOptionsSameLine checks that an expectation without options does not
// take the diagnostic of an expectation with options.
func TestWantOptionsSameLine(t *testing.T) {
	const src = "package p\n\nfunc UseOne() {}; func UseTwo() {} // want "
	for _, expect := range []string{
		`"function" "function" {category:"one"}`,
		`"function" "function" {category:"two"}`,
		`"function" {category:"two"} "function" {category:"one"}`,
	} {
		if errs := run(t, related, src+expect+"\n"); len(errs) > 0 {
			t.Errorf("want %s: errors %q", expect, errs)
		}
	}
	// An offset of a related option counts from the line of the diagnostic.
	if errs := run(t, related, "package p\n\nvar a int\n// want +1 \"function\" {related-2:\"a\"}\nfunc UseOne() {}\n"); len(errs) > 0 {
		t.Errorf("errors %q", errs)
	}
}

// renames reports each function in lower case, and offers two alternative fixes.
// A function with the name "wide" also has a fix for its full declaration, which
// overlaps the first fix.
var renames = &analysis.Analyzer{
	Name:     "renames",
	Doc:      "offers new names for functions",
	Requires: []*analysis.Analyzer{engine.Syntax},
	Run: func(pass *analysis.Pass) (any, error) {
		for _, f := range pass.Files {
			if ast.IsGenerated(f) {
				continue // the main package of a test
			}
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Name.IsExported() {
					continue
				}
				id := fn.Name
				pass.Report(analysis.Diagnostic{Pos: id.Pos(), Message: "name", SuggestedFixes: []analysis.SuggestedFix{
					{Message: "upper", TextEdits: []analysis.TextEdit{
						// The edits are not in the sequence of the source.
						{Pos: fn.End(), NewText: []byte("\nvar   _   = 0")},
						{Pos: id.Pos(), End: id.End(), NewText: []byte(strings.ToUpper(id.Name))},
					}},
					{Message: "prefix", TextEdits: []analysis.TextEdit{{Pos: id.Pos(), NewText: []byte("X")}}},
				}})
				if id.Name == "wide" {
					pass.Report(analysis.Diagnostic{Pos: id.Pos(), Message: "name", SuggestedFixes: []analysis.SuggestedFix{
						{Message: "remove", TextEdits: []analysis.TextEdit{{Pos: fn.Pos(), End: fn.End()}}},
					}})
				}
				if id.Name == "broken" {
					pass.Report(analysis.Diagnostic{Pos: id.Pos(), Message: "name", SuggestedFixes: []analysis.SuggestedFix{
						{Message: "break", TextEdits: []analysis.TextEdit{{Pos: fn.Pos(), NewText: []byte("(")}}},
					}})
				}
			}
		}
		return nil, nil
	},
}

func TestRunWithSuggestedFixes(t *testing.T) {
	const (
		src    = "package p\n\nfunc a() {} // want \"name\"\n\nfunc b() {} // want \"name\"\n"
		upper  = "package p\n\nfunc A() {}\n\nvar _ = 0 // want \"name\"\n\nfunc B() {}\n\nvar _ = 0 // want \"name\"\n"
		prefix = "package p\n\nfunc Xa() {} // want \"name\"\n\nfunc Xb() {} // want \"name\"\n"
		clean  = "package p\n\nfunc C() {}\n"
	)
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string // a part of each error
	}{
		{name: "the first fixes", files: map[string]string{"p/p.go": src, "p/p.go.golden": upper}},
		{name: "a golden file that is not formatted", files: map[string]string{
			"p/p.go": src, "p/p.go.golden": strings.ReplaceAll(upper, "var _ = 0", "var  _  =  0")}},
		{name: "a section for each fix", files: map[string]string{
			"p/p.go": src, "p/p.go.golden": "-- upper --\n" + upper + "\n-- prefix --\n" + prefix}},
		{name: "two files", files: map[string]string{
			"p/p.go": src, "p/p.go.golden": upper,
			"p/q.go": "package p\n\nfunc q() {} // want \"name\"\n", "p/q.go.golden": "package p\n\nfunc Q() {}\n\nvar _ = 0 // want \"name\"\n"}},
		{name: "the two forms in one package", files: map[string]string{
			"p/p.go": src, "p/p.go.golden": upper,
			"p/q.go":        "package p\n\nfunc q() {} // want \"name\"\n",
			"p/q.go.golden": "-- upper --\npackage p\n\nfunc Q() {}\n\nvar _ = 0 // want \"name\"\n-- prefix --\npackage p\n\nfunc Xq() {} // want \"name\"\n"}},
		{name: "a test variant", files: map[string]string{
			"p/p.go": src, "p/p.go.golden": upper, "p/p_test.go": clean}},
		{name: "no fix and no golden file", files: map[string]string{"p/p.go": clean}},
		{name: "no fix and an equal golden file", files: map[string]string{"p/p.go": clean, "p/p.go.golden": clean}},
		{name: "no fix and a different golden file", files: map[string]string{"p/p.go": clean, "p/p.go.golden": prefix},
			want: []string{"p/p.go: the fixed source is different from the golden source at line 3"}},
		{name: "a different result", files: map[string]string{"p/p.go": src, "p/p.go.golden": prefix},
			want: []string{"p/p.go: the fixed source is different from the golden source at line 3"}},
		{name: "no golden file", files: map[string]string{"p/p.go": src},
			want: []string{"p/p.go: cannot read the golden file"}},
		{name: "a golden file that is not Go", files: map[string]string{"p/p.go": src, "p/p.go.golden": "x\n"},
			want: []string{"p/p.go: the golden source is not correct"}},
		{name: "a different section", files: map[string]string{
			"p/p.go": src, "p/p.go.golden": "-- upper --\n" + upper + "-- prefix --\n" + upper},
			want: []string{`p/p.go: fix "prefix": the fixed source is different`}},
		{name: "no section for a fix", files: map[string]string{"p/p.go": src, "p/p.go.golden": "-- upper --\n" + upper},
			want: []string{`p/p.go.golden: no section for fix "prefix"`}},
		{name: "no fix for a section", files: map[string]string{
			"p/p.go": src, "p/p.go.golden": "-- upper --\n" + upper + "-- prefix --\n" + prefix + "-- other --\n" + src},
			want: []string{`p/p.go.golden: no fix "other" changes the file`}},
		{name: "two equal sections", files: map[string]string{
			"p/p.go": src, "p/p.go.golden": "-- upper --\n" + upper + "-- prefix --\n" + prefix + "-- prefix --\n" + prefix},
			want: []string{`p/p.go.golden: two sections "prefix"`}},
		{name: "text before the sections", files: map[string]string{
			"p/p.go": src, "p/p.go.golden": "note\n-- upper --\n" + upper + "-- prefix --\n" + prefix},
			want: []string{"p/p.go.golden: text before the first section"}},
		{name: "fixes that overlap", files: map[string]string{
			"p/p.go":        "package p\n\nfunc wide() {} // want \"name\" \"name\"\n",
			"p/p.go.golden": "package p\n\nfunc WIDE() {}\n\nvar _ = 0 // want \"name\" \"name\"\n"},
			want: []string{`p/p.go:3: fix "remove" overlaps another fix`}},
		{name: "a result that is not Go", files: map[string]string{
			"p/p.go": "package p\n\nfunc broken() {} // want \"name\" \"name\"\n", "p/p.go.golden": clean},
			want: []string{"p/p.go: the fixed source is not correct"}},
		{name: "a difference from a want comment", files: map[string]string{
			"p/p.go":        "package p\n\nfunc a() {}\n",
			"p/p.go.golden": "package p\n\nfunc A() {}\n\nvar _ = 0\n"},
			want: []string{"p/p.go:3: unexpected diagnostic: name"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeFiles(t, tc.files)
			r := new(recorder)
			results := analyzertest.RunWithSuggestedFixes(r, dir, renames, "p")
			if len(results) == 0 {
				t.Error("no results")
			}
			slices.Sort(r.errs)
			if !slices.EqualFunc(r.errs, tc.want, strings.Contains) {
				t.Errorf("errors %q, want %q", r.errs, tc.want)
			}
			if got, err := os.ReadFile(filepath.Join(dir, "src/p/p.go")); err != nil || string(got) != tc.files["p/p.go"] {
				t.Errorf("the source changed: %q, %v", got, err)
			}
		})
	}
}

func TestParallelFastLoad(t *testing.T) {
	for i := range 8 {
		t.Run(fmt.Sprintf("worker-%d", i), func(t *testing.T) {
			t.Parallel()
			got := run(t, badCalls, `package p

import (
	"context"
	"dep"
	"errors"
)

var _ = errors.New
var _ context.Context

func F() {
	dep.IsBad() // want "use of IsBad"
}
`)
			if len(got) > 0 {
				t.Errorf("unexpected errors: %q", got)
			}
		})
	}
}
