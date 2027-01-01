package prooftest

import (
	"bytes"
	"cmp"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/ast/astutil"
	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file tests that the form of a program does not change the result of gotcha. Each pair has a program with a defect and the same
// program without it. A rewrite changes the form of both programs, but not what they do. Thus the rule must report each form of the
// first program, and no form of the second one.
//
// The tests in variant_test.go run their programs, and look only for false proofs. This test runs no program, thus it is fast. It looks
// for lost findings, and for false findings of each level that gotcha shows.

// defectPair is a program with a defect, and the program without it.
type defectPair struct {
	name, rule string
	// code has the word FIX in the place where the programs are different.
	code      string
	bad, good string
}

// metamorphicPairs returns the pairs of this test, and those that the repairs give.
func metamorphicPairs() []defectPair {
	pairs := slices.Clone(plainPairs)
	for _, r := range repairs {
		good := strings.NewReplacer("ACT", r.action, "X", r.value).Replace("{ v := X; ACT }")
		code := strings.ReplaceAll(r.code, "DEFER", "")
		if !strings.Contains(r.code, "FIX") {
			good = "defer func() " + good + "()"
			code = strings.ReplaceAll(r.code, "DEFER", "FIX")
		}
		pairs = append(pairs, defectPair{name: r.name, rule: r.rule, code: code, good: good})
	}
	return pairs
}

// unchanged is the name of the form that no rewrite made.
const unchanged = "unchanged"

// form is one form of one program of a pair.
type form struct {
	pair    defectPair
	rewrite string // unchanged for the program itself
	bad     bool
	code    string
	other   string // the code of a second package with the name other, or ""
}

func (f form) kind() string {
	if f.bad {
		return "bad"
	}
	return "good"
}

// dir returns the name of the package of the form.
func (f form) dir() string {
	return f.pair.name + "_" + f.kind() + "_" + f.rewrite
}

// lostFinding tells for which forms of a program with a defect gotcha gives no finding now.
type lostFinding struct {
	pair     string
	rewrites string // the names with spaces between them
}

func (l lostFinding) covers(f form) bool {
	return f.bad && l.pair == f.pair.name && slices.Contains(strings.Fields(l.rewrites), f.rewrite)
}

// falseFinding tells for which forms of a correct program gotcha gives a wrong finding now. It permits one finding for each of these
// forms. If a form has two such findings, the list has two elements.
type falseFinding struct {
	pair     string
	rewrites string // as in lostFinding
	rule     string
	// confidence is the highest level that the finding can have.
	confidence string
}

func (w falseFinding) covers(f form) bool {
	return !f.bad && w.pair == f.pair.name && slices.Contains(strings.Fields(w.rewrites), f.rewrite)
}

// permits reports whether w describes a finding of a form that it covers.
func (w falseFinding) permits(x report.Finding) bool {
	return x.Rule == w.rule && level(x.Confidence) <= level(w.confidence)
}

// level gives the order of the levels of confidence. An unknown level is higher than all the others.
func level(confidence string) int {
	levels := []string{"", report.ConfidenceUnsupported, report.ConfidenceLikely, report.ConfidenceProven}
	if i := slices.Index(levels, confidence); i >= 0 {
		return i
	}
	return len(levels)
}

// compareKnown returns the findings of a correct form that the known ones do not permit, and the known ones without a finding.
func compareKnown(known []falseFinding, f form, findings []report.Finding) (unexpected []report.Finding, unused []falseFinding) {
	for _, w := range known {
		if w.covers(f) {
			unused = append(unused, w)
		}
	}
	// The highest levels come first, because the fewest elements permit them.
	findings = slices.Clone(findings)
	slices.SortStableFunc(findings, func(a, b report.Finding) int { return cmp.Compare(level(b.Confidence), level(a.Confidence)) })
	for _, x := range findings {
		if i := slices.IndexFunc(unused, func(w falseFinding) bool { return w.permits(x) }); i >= 0 {
			unused = slices.Delete(unused, i, i+1)
		} else {
			unexpected = append(unexpected, x)
		}
	}
	return unexpected, unused
}

// TestCompareKnown checks that a known false finding hides no other one.
func TestCompareKnown(t *testing.T) {
	t.Parallel()
	const leak, race, likely, proven = report.RuleResourceLeak, report.RuleGoroutineRace, report.ConfidenceLikely, report.ConfidenceProven
	finding := func(rule, confidence string) report.Finding {
		return report.Finding{Rule: rule, Impact: report.Impact{Confidence: confidence}}
	}
	one := []falseFinding{{"file", "helper value", leak, likely}}
	two := []falseFinding{one[0], one[0]}
	mixed := []falseFinding{{"file", "helper", leak, proven}, one[0]}
	for _, tc := range []struct {
		name               string
		known              []falseFinding
		pair, rewrite      string
		findings           []report.Finding
		unexpected, unused int
	}{
		{"the same", one, "file", "value", []report.Finding{finding(leak, likely)}, 0, 0},
		{"lower level", one, "file", "helper", []report.Finding{finding(leak, report.ConfidenceUnsupported)}, 0, 0},
		{"higher level", one, "file", "helper", []report.Finding{finding(leak, proven)}, 1, 1},
		{"other rule", one, "file", "helper", []report.Finding{finding(race, likely)}, 1, 1},
		{"other rule too", one, "file", "helper", []report.Finding{finding(leak, likely), finding(race, likely)}, 1, 0},
		{"other rewrite", one, "file", "package", []report.Finding{finding(leak, likely)}, 1, 0},
		{"other pair", one, "body", "helper", []report.Finding{finding(leak, likely)}, 1, 0},
		{"no finding", one, "file", "helper", nil, 0, 1},
		{"two findings, one known", one, "file", "helper", []report.Finding{finding(leak, likely), finding(leak, likely)}, 1, 0},
		{"two findings, two known", two, "file", "helper", []report.Finding{finding(leak, likely), finding(leak, likely)}, 0, 0},
		{"one finding, two known", two, "file", "helper", []report.Finding{finding(leak, likely)}, 0, 1},
		{"two levels", mixed, "file", "helper", []report.Finding{finding(leak, likely), finding(leak, proven)}, 0, 0},
	} {
		unexpected, unused := compareKnown(tc.known, form{pair: defectPair{name: tc.pair}, rewrite: tc.rewrite}, tc.findings)
		if len(unexpected) != tc.unexpected || len(unused) != tc.unused {
			t.Errorf("%s: got %d unexpected findings and %d unused elements, want %d and %d", tc.name, len(unexpected), len(unused), tc.unexpected, tc.unused)
		}
	}
}

// TestFormsKeepFindings checks each form of each pair.
func TestFormsKeepFindings(t *testing.T) {
	t.Parallel()
	pairs := metamorphicPairs()
	var forms []form
	// The name of a rule also shows the findings that a run of its module hides. A rule that always shows its findings needs no name.
	rules := slices.Clone(report.Modules)
	always := report.RulesWith(report.ByDefault)
	for _, p := range pairs {
		if !slices.Contains(always, p.rule) && !slices.Contains(rules, p.rule) {
			rules = append(rules, p.rule)
		}
		for _, bad := range []bool{true, false} {
			fix := p.good
			if bad {
				fix = p.bad
			}
			forms = append(forms, form{pair: p, rewrite: unchanged, bad: bad, code: strings.ReplaceAll(p.code, "FIX", fix)})
		}
	}
	forms = append(forms, rewriteForms(t, forms)...)

	files := map[string]string{"go.mod": "module example.com/demo\n\ngo 1.25\n"}
	for _, f := range forms {
		files[f.dir()+"/case.go"] = f.file()
		if f.other != "" {
			files[f.dir()+"/other/other.go"] = withImports("other", f.other, "")
		}
	}
	dir := clitest.WriteModule(t, files)
	rep := clitest.JSONReportIn(t, dir, "--enable="+strings.Join(rules, ","), "./...")
	if len(rep.Missing) > 0 {
		t.Fatalf("some packages have no analysis: %v", rep.Missing)
	}
	found := make(map[string][]report.Finding)
	for _, f := range rep.Findings {
		path, err := filepath.Rel(dir, f.File)
		if err != nil {
			t.Fatal(err)
		}
		name, _, _ := strings.Cut(filepath.ToSlash(path), "/")
		found[name] = append(found[name], f)
	}

	for _, f := range forms {
		if f.bad {
			checkBad(t, f, found[f.dir()])
		} else {
			checkGood(t, f, found[f.dir()])
		}
	}
	logLowerLevels(t, forms, found)
	checkNames(t, forms)
}

// checkBad checks that the rule of a pair reports a form with the defect. A known lost finding is not a requirement: a better analysis
// must not break this test.
func checkBad(t *testing.T, f form, findings []report.Finding) {
	t.Helper()
	known := slices.ContainsFunc(lostFindings, func(l lostFinding) bool { return l.covers(f) })
	switch seen := highest(f, findings) != ""; {
	case seen && known:
		t.Logf("%s has its finding now, remove it from lostFindings", f.dir())
	case !seen && !known:
		t.Errorf("%s: no finding of %s\n%s\n%s", f.dir(), f.pair.rule, f.code, f.other)
	}
}

// checkGood checks that a form without the defect has only known false findings. These are not a requirement either.
func checkGood(t *testing.T, f form, findings []report.Finding) {
	t.Helper()
	unexpected, unused := compareKnown(falseFindings, f, findings)
	for _, x := range unexpected {
		t.Errorf("%s: a finding in correct code: %s:%d: %s [%s, %s]\n%s\n%s", f.dir(), x.File, x.Line, x.Message, x.Rule, x.Confidence, f.code, f.other)
	}
	for _, w := range unused {
		t.Logf("%s has one false finding of %s less now, remove it from falseFindings", f.dir(), w.rule)
	}
}

// highest returns the highest level of a finding of the rule of the pair, or "" if there is no such finding.
func highest(f form, findings []report.Finding) string {
	best := ""
	for _, x := range findings {
		if x.Rule == f.pair.rule && level(x.Confidence) > level(best) {
			best = x.Confidence
		}
	}
	return best
}

// logLowerLevels logs the forms whose finding has a lower level than the finding of the program itself. This is no error: a form can hide
// a step that a proof needs.
func logLowerLevels(t *testing.T, forms []form, found map[string][]report.Finding) {
	t.Helper()
	levels := make(map[string]string)
	for _, f := range forms {
		if f.bad && f.rewrite == unchanged {
			levels[f.pair.name] = highest(f, found[f.dir()])
		}
	}
	lower := make(map[string][]string)
	for _, f := range forms {
		if now := highest(f, found[f.dir()]); f.bad && now != "" && level(now) < level(levels[f.pair.name]) {
			lower[f.pair.name] = append(lower[f.pair.name], f.rewrite+" is "+now)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(lower)) {
		t.Logf("%s is %s, but %s", name, levels[name], strings.Join(lower[name], ", "))
	}
}

// checkNames checks that each name in lostFindings and falseFindings is the name of a form, and that gotcha must find the defect of each
// program without a rewrite.
func checkNames(t *testing.T, forms []form) {
	t.Helper()
	check := func(bad bool, pair, rewrites string) {
		for _, rewrite := range strings.Fields(rewrites) {
			if bad && rewrite == unchanged {
				t.Errorf("the pair %s does not test its rule: a program without a finding has no finding to lose", pair)
			}
			if !slices.ContainsFunc(forms, func(f form) bool { return f.bad == bad && f.pair.name == pair && f.rewrite == rewrite }) {
				t.Errorf("a list of known results has the form %s/%s, but no form has this name", pair, rewrite)
			}
		}
	}
	for _, l := range lostFindings {
		check(true, l.pair, l.rewrites)
	}
	for _, w := range falseFindings {
		check(false, w.pair, w.rewrites)
	}
}

// metamorphicImports has the packages that only this test uses, in addition to pathImports.
var metamorphicImports = []struct{ name, pkg, ref string }{
	{"exec", "os/exec", "_ exec.Cmd"},
	{"gzip", "compress/gzip", "_ gzip.Reader"},
	{"hash", "hash", "_ hash.Hash"},
	{"hex", "encoding/hex", "_ = hex.EncodeToString"},
	{"hmac", "crypto/hmac", "_ = hmac.Equal"},
	{"rand", "math/rand", "_ rand.Rand"},
	{"sha256", "crypto/sha256", "_ = sha256.New"},
}

// withImports returns a source file with the code, and with the imports that it needs. extra is the path of one more package, or "".
// Each import has a use of its own, thus a local variable with the name of a package does no harm.
func withImports(name, code, extra string) string {
	var imports, uses strings.Builder
	if extra != "" {
		fmt.Fprintf(&imports, "import %q\n", extra)
	}
	for _, imp := range slices.Concat(pathImports, metamorphicImports) {
		if usesImport(code, imp.name) {
			fmt.Fprintf(&imports, "import %q\n", imp.pkg)
			fmt.Fprintf(&uses, "var %s\n", imp.ref)
		}
	}
	return fmt.Sprintf("package %s\n\n%s\n%s\n%s", name, &imports, &uses, code)
}

func (f form) file() string {
	extra := ""
	if f.other != "" {
		extra = "example.com/demo/" + f.dir() + "/other"
	}
	return withImports("p", "func Demo() { demo() }\n"+f.code, extra)
}

// rewriteForms returns the other forms of the programs. It leaves out a rewrite that changes nothing.
func rewriteForms(t *testing.T, programs []form) []form {
	t.Helper()
	files := map[string]string{"go.mod": "module example.com/demo\n\ngo 1.25\n"}
	for _, f := range programs {
		files[f.dir()+"/case.go"] = f.file()
	}
	dir := clitest.WriteModule(t, files)
	loaded, err := packages.Load(&packages.Config{
		Dir:  dir,
		Mode: packages.NeedName | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo | packages.NeedImports,
	}, "./...")
	if err != nil {
		t.Fatal(err)
	}
	byDir := make(map[string]*packages.Package)
	for _, pkg := range loaded {
		for _, err := range pkg.Errors {
			t.Fatalf("%s: %v", pkg.PkgPath, err)
		}
		byDir[filepath.Base(pkg.PkgPath)] = pkg
	}
	var forms []form
	for _, f := range programs {
		add := func(rewrite, code, other string) {
			if code != f.code {
				forms = append(forms, form{pair: f.pair, rewrite: rewrite, bad: f.bad, code: code, other: other})
			}
		}
		pkg := byDir[f.dir()]
		for _, v := range rewritten(t, pathCase{name: "x", code: f.code}) {
			name := strings.TrimPrefix(v.name, "x_")
			if name == "inner" && slices.ContainsFunc(pkg.Syntax[0].Decls, func(d ast.Decl) bool { return callsRecover(d) }) {
				continue
			}
			if slices.Contains(sharedRewrites, name) {
				add(name, v.code, "")
			}
		}
		for _, rewrite := range functionRewrites {
			parsed, err := parser.ParseFile(token.NewFileSet(), "", "package p\n"+f.code, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			if !rewrite.apply(parsed) {
				continue
			}
			var b bytes.Buffer
			if err := format.Node(&b, token.NewFileSet(), parsed); err != nil {
				t.Fatal(err)
			}
			add(rewrite.name, strings.TrimPrefix(b.String(), "package p\n"), "")
		}
		for _, rewrite := range callRewrites {
			e := &callEditor{pkg: pkg, text: f.file(), rewrite: rewrite.name}
			rewrite.apply(e)
			if len(e.edits) > 0 {
				text := e.edited()
				_, code, _ := strings.Cut(text, "func Demo() { demo() }\n")
				if rewrite.name == "package" {
					add(rewrite.name, code, e.decls.String())
				} else {
					add(rewrite.name, code+e.decls.String(), "")
				}
			}
		}
	}
	return forms
}

// sharedRewrites are the elements of rewrites that this test uses. The others give forms that are rare in real code, or two rewrites together.
var sharedRewrites = []string{"negated", "captured", "inner", "named"}

// functionRewrites change the functions of a file. They report false if they change nothing.
var functionRewrites = []struct {
	name  string
	apply func(*ast.File) bool
}{
	{"extracted", extractBodies},
	{"copied", copyParameters},
}

// extractBodies moves the body of each function into a new function or method with the same parameters.
func extractBodies(f *ast.File) bool {
	var added []ast.Decl
	eachFunc(f, func(fn *ast.FuncDecl) {
		if fn.Body == nil || callsRecover(fn) {
			return
		}
		// The prefix keeps the new function from being a test function too.
		body := &ast.FuncDecl{Recv: fn.Recv, Name: ast.NewIdent("bodyOf" + fn.Name.Name), Type: fn.Type, Body: fn.Body}
		call := &ast.CallExpr{Fun: ast.NewIdent(body.Name.Name)}
		if fn.Recv != nil {
			if len(fn.Recv.List[0].Names) == 0 {
				return
			}
			call.Fun = &ast.SelectorExpr{X: fn.Recv.List[0].Names[0], Sel: body.Name}
		}
		for i, field := range fn.Type.Params.List {
			if len(field.Names) == 0 {
				field.Names = []*ast.Ident{ast.NewIdent("_")}
			}
			for j, name := range field.Names {
				if name.Name == "_" {
					name.Name = fmt.Sprintf("unused%d_%d", i, j)
				}
				call.Args = append(call.Args, ast.NewIdent(name.Name))
			}
			if _, ok := field.Type.(*ast.Ellipsis); ok {
				call.Ellipsis = 1
			}
		}
		if fn.Type.Results == nil {
			fn.Body = block(&ast.ExprStmt{X: call})
		} else {
			fn.Body = block(&ast.ReturnStmt{Results: []ast.Expr{call}})
		}
		added = append(added, body)
	})
	f.Decls = append(f.Decls, added...)
	return len(added) > 0
}

// copyParameters gives each function a second variable for its receiver and for each parameter.
func copyParameters(f *ast.File) bool {
	changed := false
	eachFunc(f, func(fn *ast.FuncDecl) {
		if fn.Body == nil {
			return
		}
		fields := fn.Type.Params.List
		if fn.Recv != nil {
			fields = append(slices.Clone(fn.Recv.List), fields...)
		}
		var list []ast.Stmt
		for _, field := range fields {
			for _, name := range field.Names {
				if name.Name != "_" {
					use := &ast.AssignStmt{Lhs: []ast.Expr{ast.NewIdent("_")}, Tok: token.ASSIGN, Rhs: []ast.Expr{ast.NewIdent(name.Name)}}
					list = append(list, define(name.Name, ast.NewIdent(name.Name)), use)
				}
			}
		}
		if len(list) > 0 {
			fn.Body = block(block(append(list, fn.Body.List...)...))
			changed = true
		}
	})
	return changed
}

// callsRecover reports whether a declaration calls recover itself, and not in a function literal. Such a function only works if a defer
// statement calls it directly. Thus no rewrite can put a function between the two.
func callsRecover(decl ast.Decl) bool {
	found := false
	ast.Inspect(decl, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			id, ok := call.Fun.(*ast.Ident)
			found = found || ok && id.Name == "recover"
		}
		_, literal := n.(*ast.FuncLit)
		return !literal
	})
	return found
}

// callRewrites change the calls of a file. They need the types.
var callRewrites = []struct {
	name  string
	apply func(*callEditor)
}{
	// A function or method with a name gets its own function: s.mu.Lock() becomes call0(&s.mu).
	{"helper", func(e *callEditor) { e.wrapCalls() }},
	// The same, but the new function is in a different package. This is only possible for the functions of the standard library.
	{"package", func(e *callEditor) { e.wrapCalls() }},
	// s.mu.Lock() becomes call0 := s.mu.Lock; call0().
	{"value", func(e *callEditor) {
		e.eachCallStatement(func(s ast.Stmt, call *ast.CallExpr, name string) {
			e.replace(s.Pos(), s.Pos(), name+" := "+e.source(call.Fun)+"\n")
			e.replace(call.Fun.Pos(), call.Fun.End(), name)
		})
	}},
	// s.mu.Lock() becomes (*sync.Mutex).Lock(&s.mu).
	{"expression", func(e *callEditor) { e.useMethodExpressions() }},
	// s.mu.Lock() becomes call0 := &s.mu; call0.Lock().
	{"pointer", func(e *callEditor) {
		e.eachCallStatement(func(s ast.Stmt, call *ast.CallExpr, name string) {
			if x := call.Fun.(*ast.SelectorExpr).X; e.needsAddress(call) {
				e.replace(s.Pos(), s.Pos(), name+" := &"+e.source(x)+"\n")
				e.replace(x.Pos(), x.End(), name)
			}
		})
	}},
}

type edit struct {
	from, to int
	text     string
}

// callEditor changes the text of a file with types.
type callEditor struct {
	pkg     *packages.Package
	text    string
	rewrite string
	edits   []edit
	decls   strings.Builder // the new functions
	count   int
}

func (e *callEditor) offset(p token.Pos) int { return e.pkg.Fset.Position(p).Offset }

func (e *callEditor) source(n ast.Node) string { return e.text[e.offset(n.Pos()):e.offset(n.End())] }

func (e *callEditor) replace(from, to token.Pos, text string) {
	e.edits = append(e.edits, edit{e.offset(from), e.offset(to), text})
}

func (e *callEditor) edited() string {
	slices.SortStableFunc(e.edits, func(a, b edit) int { return cmp.Compare(a.from, b.from) })
	var b strings.Builder
	last := 0
	for _, x := range e.edits {
		b.WriteString(e.text[last:x.from] + x.text)
		last = x.to
	}
	return b.String() + e.text[last:]
}

// callee returns the function or method that a call names, or nil. It is nil for a call that a rewrite cannot change.
func (e *callEditor) callee(call *ast.CallExpr) *types.Func {
	var id *ast.Ident
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		id = fun
	case *ast.SelectorExpr:
		id = fun.Sel
		// In a method expression such as (*os.File).Close, the operand is a type.
		if sel := e.pkg.TypesInfo.Selections[fun]; sel != nil && sel.Kind() != types.MethodVal {
			return nil
		}
		// A replacement of this call must not contain the replacement of a different one.
		if containsCall(fun.X) {
			return nil
		}
	default:
		return nil
	}
	fn, _ := e.pkg.TypesInfo.Uses[id].(*types.Func)
	if fn == nil || fn.Pkg() == nil || fn.Signature().TypeParams() != nil || fn.Signature().RecvTypeParams() != nil {
		return nil
	}
	return fn
}

func containsCall(x ast.Node) bool {
	found := false
	ast.Inspect(x, func(n ast.Node) bool {
		_, ok := n.(*ast.CallExpr)
		found = found || ok
		return true
	})
	return found
}

// needsAddress reports whether a method call takes the address of its operand.
func (e *callEditor) needsAddress(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || e.pkg.TypesInfo.Selections[sel] == nil {
		return false
	}
	_, pointer := e.pkg.TypesInfo.TypeOf(sel.X).Underlying().(*types.Pointer)
	recv := e.callee(call).Signature().Recv().Type()
	_, wants := recv.Underlying().(*types.Pointer)
	return wants && !pointer
}

// eachCallStatement calls visit for each statement in a list that is a call with a selector, or that uses the results of one.
func (e *callEditor) eachCallStatement(visit func(s ast.Stmt, call *ast.CallExpr, name string)) {
	eachFunc(e.pkg.Syntax[0], func(fn *ast.FuncDecl) {
		astutil.Apply(fn, func(c *astutil.Cursor) bool {
			s, ok := c.Node().(ast.Stmt)
			if !ok || c.Index() < 0 {
				return true
			}
			var x ast.Expr
			switch s := s.(type) {
			case *ast.ExprStmt:
				x = s.X
			case *ast.DeferStmt:
				x = s.Call
			case *ast.GoStmt:
				x = s.Call
			case *ast.AssignStmt:
				if len(s.Rhs) == 1 {
					x = s.Rhs[0]
				}
			case *ast.ReturnStmt:
				if len(s.Results) == 1 {
					x = s.Results[0]
				}
			}
			call, ok := x.(*ast.CallExpr)
			if !ok {
				return true
			}
			if _, ok := call.Fun.(*ast.SelectorExpr); ok && e.callee(call) != nil {
				visit(s, call, fmt.Sprintf("call%d", e.count))
				e.count++
			}
			return true
		}, nil)
	})
}

// wrapCalls replaces each call of a function or method with a call of a new function.
func (e *callEditor) wrapCalls() {
	toOther := e.rewrite == "package"
	eachFunc(e.pkg.Syntax[0], func(decl *ast.FuncDecl) {
		ast.Inspect(decl, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			fn := e.callee(call)
			if fn == nil || toOther && fn.Pkg() == e.pkg.Types {
				return true
			}
			sig := fn.Signature()
			if len(call.Args) == 1 {
				if _, ok := e.pkg.TypesInfo.TypeOf(call.Args[0]).(*types.Tuple); ok {
					return true
				}
			}
			if fn.Pkg() == e.pkg.Types && e.recovers(fn) {
				return true
			}
			own := false
			text := func(t types.Type) string {
				return types.TypeString(t, func(pkg *types.Package) string {
					if pkg == e.pkg.Types {
						own = true
						return ""
					}
					return pkg.Name()
				})
			}
			var params, args []string
			callee, first := e.source(call.Fun), ""
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && e.pkg.TypesInfo.Selections[sel] != nil {
				typ := e.pkg.TypesInfo.TypeOf(sel.X)
				first = e.source(sel.X)
				if e.needsAddress(call) {
					typ, first = types.NewPointer(typ), "&"+first
				}
				params = append(params, "x "+text(typ))
				callee = "x." + sel.Sel.Name
			}
			for i := range sig.Params().Len() {
				typ, name := sig.Params().At(i).Type(), fmt.Sprintf("a%d", i)
				if sig.Variadic() && i == sig.Params().Len()-1 {
					params = append(params, name+" ..."+text(typ.(*types.Slice).Elem()))
					args = append(args, name+"...")
				} else {
					params = append(params, name+" "+text(typ))
					args = append(args, name)
				}
			}
			var results []string
			for v := range sig.Results().Variables() {
				results = append(results, text(v.Type()))
			}
			if toOther && own {
				return true
			}
			name, give := fmt.Sprintf("call%d", e.count), ""
			if toOther {
				name = fmt.Sprintf("Call%d", e.count)
			}
			e.count++
			if len(results) > 0 {
				give = "return "
			}
			fmt.Fprintf(&e.decls, "\nfunc %s(%s) (%s) { %s%s(%s) }\n", name, strings.Join(params, ", "), strings.Join(results, ", "), give, callee, strings.Join(args, ", "))
			if toOther {
				name = "other." + name
			}
			if first != "" && len(call.Args) > 0 {
				first += ", "
			}
			e.replace(call.Fun.Pos(), call.Lparen+1, name+"("+first)
			return true
		})
	})
}

// useMethodExpressions replaces each call of a method with a call of a method expression. It does not change a call of a promoted
// method or of an interface method: gotcha does not follow their method expressions.
func (e *callEditor) useMethodExpressions() {
	eachFunc(e.pkg.Syntax[0], func(decl *ast.FuncDecl) {
		ast.Inspect(decl, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			fn := e.callee(call)
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if fn == nil || !ok {
				return true
			}
			selection := e.pkg.TypesInfo.Selections[sel]
			if selection == nil || len(selection.Index()) != 1 || types.IsInterface(selection.Recv()) {
				return true
			}
			recv := fn.Signature().Recv().Type()
			_, wantsPointer := recv.(*types.Pointer)
			_, hasPointer := selection.Recv().Underlying().(*types.Pointer)
			operand := e.source(sel.X)
			switch {
			case wantsPointer && !hasPointer:
				operand = "&" + operand
			case !wantsPointer && hasPointer:
				operand = "*" + operand
			}
			if len(call.Args) > 0 {
				operand += ", "
			}
			typ := types.TypeString(recv, func(pkg *types.Package) string {
				if pkg == e.pkg.Types {
					return ""
				}
				return pkg.Name()
			})
			e.replace(call.Fun.Pos(), call.Lparen+1, "("+typ+")."+sel.Sel.Name+"("+operand)
			return true
		})
	})
}

// recovers reports whether a function of the file calls recover.
func (e *callEditor) recovers(fn *types.Func) bool {
	found := false
	eachFunc(e.pkg.Syntax[0], func(decl *ast.FuncDecl) {
		found = found || e.pkg.TypesInfo.Defs[decl.Name] == fn && callsRecover(decl)
	})
	return found
}
