package prooftest

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/ast/astutil"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file makes many programs from a few ones, and looks for a proof of a defect that does not occur. Such a proof usually comes
// from code with an unusual form: a comparison with the constant on the left, or a helper that gets a value in a struct.
//
// A rewrite changes the form of a program, but not what the program does. A repair prevents a defect, and each form of the repair
// hides the step in a different way.

// rewrites has functions that change the form of the functions of a file.
var rewrites = []struct {
	name  string
	apply func(*ast.File)
}{
	{"swapped", swapComparisons},
	{"negated", negateBranches},
	{"variable", func(f *ast.File) {
		eachBranch(f, func(s *ast.IfStmt) ast.Stmt {
			list := []ast.Stmt{define("holds", s.Cond), &ast.IfStmt{Cond: ast.NewIdent("holds"), Body: s.Body, Else: s.Else}}
			if s.Init != nil {
				list = slices.Insert(list, 0, s.Init)
			}
			return &ast.BlockStmt{List: list}
		})
	}},
	{"asked", func(f *ast.File) {
		eachBranch(f, func(s *ast.IfStmt) ast.Stmt {
			ask := &ast.FuncType{Params: &ast.FieldList{}, Results: &ast.FieldList{List: []*ast.Field{{Type: ast.NewIdent("bool")}}}}
			s.Cond = &ast.CallExpr{Fun: &ast.FuncLit{Type: ask, Body: block(&ast.ReturnStmt{Results: []ast.Expr{s.Cond}})}}
			return s
		})
	}},
	{"switched", func(f *ast.File) {
		eachBranch(f, func(s *ast.IfStmt) ast.Stmt {
			if hasBreak(s) {
				return s
			}
			other := &ast.CaseClause{}
			if s.Else != nil {
				other.Body = []ast.Stmt{s.Else}
			}
			return &ast.SwitchStmt{Init: s.Init, Body: block(&ast.CaseClause{List: []ast.Expr{s.Cond}, Body: s.Body.List}, other)}
		})
	}},
	{"morgan", func(f *ast.File) {
		eachExpr(f, func(x ast.Expr) ast.Expr {
			b, ok := x.(*ast.BinaryExpr)
			if !ok || b.Op != token.LOR && b.Op != token.LAND {
				return x
			}
			op := token.LOR
			if b.Op == op {
				op = token.LAND
			}
			return not(&ast.BinaryExpr{X: not(b.X), Op: op, Y: not(b.Y)})
		})
	}},
	{"captured", captureVariables},
	{"inner", moveInside},
	{"deferring", func(f *ast.File) {
		eachFunc(f, func(fn *ast.FuncDecl) {
			empty := &ast.FuncLit{Type: &ast.FuncType{Params: &ast.FieldList{}}, Body: block()}
			fn.Body.List = slices.Insert(fn.Body.List, 0, ast.Stmt(&ast.DeferStmt{Call: &ast.CallExpr{Fun: empty}}))
		})
	}},
	{"named", nameResults},
	// Two rewrites together.
	{"capturednegated", func(f *ast.File) { captureVariables(f); negateBranches(f) }},
	{"namedcaptured", func(f *ast.File) { nameResults(f); captureVariables(f) }},
	{"swappedinner", func(f *ast.File) { swapComparisons(f); moveInside(f) }},
}

func swapComparisons(f *ast.File) {
	mirror := map[token.Token]token.Token{
		token.EQL: token.EQL, token.NEQ: token.NEQ, token.LSS: token.GTR, token.GTR: token.LSS, token.LEQ: token.GEQ, token.GEQ: token.LEQ,
	}
	eachExpr(f, func(x ast.Expr) ast.Expr {
		if b, ok := x.(*ast.BinaryExpr); ok && mirror[b.Op] != token.ILLEGAL {
			return &ast.BinaryExpr{X: b.Y, Op: mirror[b.Op], Y: b.X}
		}
		return x
	})
}

func negateBranches(f *ast.File) {
	eachBranch(f, func(s *ast.IfStmt) ast.Stmt {
		first := block()
		if s.Else != nil {
			first = block(s.Else)
		}
		return &ast.IfStmt{Init: s.Init, Cond: not(s.Cond), Body: first, Else: s.Body}
	})
}

// captureVariables lets a closure have each new variable, so that the variable is in memory.
func captureVariables(f *ast.File) {
	astutil.Apply(f, nil, func(c *astutil.Cursor) bool {
		assign, ok := c.Node().(*ast.AssignStmt)
		if !ok || assign.Tok != token.DEFINE || c.Index() < 0 {
			return true
		}
		if _, ok := assign.Rhs[0].(*ast.TypeAssertExpr); ok && c.Name() != "List" {
			return true
		}
		for _, lhs := range assign.Lhs {
			if name := lhs.(*ast.Ident).Name; name != "_" {
				use := &ast.AssignStmt{Lhs: []ast.Expr{ast.NewIdent("_")}, Tok: token.ASSIGN, Rhs: []ast.Expr{ast.NewIdent(name)}}
				c.InsertAfter(&ast.ExprStmt{X: &ast.CallExpr{Fun: &ast.FuncLit{Type: &ast.FuncType{Params: &ast.FieldList{}}, Body: block(use)}}})
			}
		}
		return true
	})
}

// moveInside moves the body of each function into a function literal.
func moveInside(f *ast.File) {
	eachFunc(f, func(fn *ast.FuncDecl) {
		call := &ast.CallExpr{Fun: &ast.FuncLit{Type: &ast.FuncType{Params: &ast.FieldList{}, Results: fn.Type.Results}, Body: fn.Body}}
		if fn.Type.Results == nil {
			fn.Body = block(&ast.ExprStmt{X: call})
			return
		}
		fn.Body = block(&ast.ReturnStmt{Results: []ast.Expr{call}})
		types := &ast.FieldList{}
		for _, field := range fn.Type.Results.List {
			for range max(1, len(field.Names)) {
				types.List = append(types.List, &ast.Field{Type: field.Type})
			}
		}
		fn.Type.Results = types
	})
}

// nameResults gives a name to each result, and sets the results before the return statements.
func nameResults(f *ast.File) {
	eachFunc(f, func(fn *ast.FuncDecl) {
		results := fn.Type.Results
		if results == nil || len(results.List[0].Names) > 0 {
			return
		}
		var names []ast.Expr
		for i, field := range results.List {
			name := ast.NewIdent(fmt.Sprintf("result%d", i))
			field.Names = []*ast.Ident{name}
			names = append(names, name)
		}
		astutil.Apply(fn.Body, func(c *astutil.Cursor) bool {
			if ret, ok := c.Node().(*ast.ReturnStmt); ok {
				c.Replace(block(&ast.AssignStmt{Lhs: names, Tok: token.ASSIGN, Rhs: ret.Results}, &ast.ReturnStmt{}))
				return false
			}
			_, inner := c.Node().(*ast.FuncLit)
			return !inner
		}, nil)
	})
}

func eachFunc(f *ast.File, change func(*ast.FuncDecl)) {
	for _, decl := range f.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && !strings.EqualFold(fn.Name.Name, "demo") {
			change(fn)
		}
	}
}

func eachBranch(f *ast.File, change func(*ast.IfStmt) ast.Stmt) {
	astutil.Apply(f, nil, func(c *astutil.Cursor) bool {
		if s, ok := c.Node().(*ast.IfStmt); ok {
			c.Replace(change(s))
		}
		return true
	})
}

func eachExpr(f *ast.File, change func(ast.Expr) ast.Expr) {
	astutil.Apply(f, nil, func(c *astutil.Cursor) bool {
		if x, ok := c.Node().(ast.Expr); ok {
			c.Replace(change(x))
		}
		return true
	})
}

func hasBreak(s ast.Stmt) bool {
	found := false
	ast.Inspect(s, func(n ast.Node) bool {
		branch, ok := n.(*ast.BranchStmt)
		found = found || ok && branch.Tok == token.BREAK
		return true
	})
	return found
}

func block(list ...ast.Stmt) *ast.BlockStmt { return &ast.BlockStmt{List: list} }

func not(x ast.Expr) ast.Expr { return &ast.UnaryExpr{Op: token.NOT, X: &ast.ParenExpr{X: x}} }

func define(name string, value ast.Expr) ast.Stmt {
	return &ast.AssignStmt{Lhs: []ast.Expr{ast.NewIdent(name)}, Tok: token.DEFINE, Rhs: []ast.Expr{value}}
}

// rewritten returns the variants of a case. It leaves out a rewrite that changes nothing.
func rewritten(t *testing.T, tc pathCase) []pathCase {
	t.Helper()
	source := "package p\n" + tc.code
	print := func(f *ast.File) string {
		var b bytes.Buffer
		if err := format.Node(&b, token.NewFileSet(), f); err != nil {
			t.Fatal(err)
		}
		return strings.TrimPrefix(b.String(), "package p\n")
	}
	parse := func() *ast.File {
		f, err := parser.ParseFile(token.NewFileSet(), "", source, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		return f
	}
	same := print(parse())
	var variants []pathCase
	for _, rewrite := range rewrites {
		f := parse()
		rewrite.apply(f)
		if code := print(f); code != same {
			variants = append(variants, pathCase{name: tc.name + "_" + rewrite.name, rule: tc.rule, shows: tc.shows, code: code})
		}
	}
	return variants
}

// TestRewrittenPathsOccur is TestPathsOccur for the variants of the cases without a defect.
func TestRewrittenPathsOccur(t *testing.T) {
	t.Parallel()
	var variants []pathCase
	for _, tc := range pathCases {
		if tc.shows == "" {
			variants = append(variants, rewritten(t, tc)...)
		}
	}
	noProofs(t, variants)
}

// noProofs tests cases. A case in which nothing occurs has no proof. A different case has one, if it is not unproven.
func noProofs(t *testing.T, cases []pathCase) {
	t.Helper()
	runs := newPathRuns(t, cases)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if shows, out := runs.shows(t, tc.name); shows != tc.shows {
				t.Fatalf("the case shows %q, want %q:\n%s\n%s", shows, tc.shows, out, tc.code)
			}
			if tc.shows == "" {
				runs.falseProofs(t, tc.name)
			} else if !slices.ContainsFunc(runs.findings[tc.name], func(f report.Finding) bool {
				return f.Rule == tc.rule && (f.Confidence == report.ConfidenceProven) == tc.isProven()
			}) {
				t.Errorf("no finding of %s with the right confidence: %+v", tc.rule, runs.findings[tc.name])
			}
			if t.Failed() {
				t.Log(tc.code)
			}
		})
	}
}

// repair is a program with a defect, and a step that prevents it.
type repair struct {
	name, rule string
	shows      string // without the step, as in pathCase
	unproven   bool   // as in pathCase
	// code has the word FIX in the place of the step. If the step can be a deferred call, it also has the word DEFER in the place of
	// the defer statement.
	code string
	// value is an expression of the type typ. The step is action, and v has the value there.
	value, typ, action string
	// exits tells that the end of the process in the place of FIX also prevents the defect.
	exits bool
	forms func(name string) bool // nil for all the forms
}

// calledForms selects the forms in which a different function does the step. A function that has the test of its own constant is no
// real program: one side of the test has no use.
func calledForms(name string) bool {
	return !slices.Contains([]string{"alias", "appended", "channel", "always", "iterator", "loop", "switch"}, name)
}

// repairForms has the forms of a step. In the texts, X is the value, T is its type, and ACT is the action.
var repairForms = []struct {
	name, decls, step string
	// deferred is the step as a defer statement, or "".
	deferred string
}{
	{"inline", ``, `func() { v := X; ACT }()`, `defer func() { v := X; ACT }()`},
	{"helper", `func fix(v T) { ACT }`, `fix(X)`, `defer fix(X)`},
	{"nested", "func fix(v T) { second(v) }\nfunc second(v T) { ACT }", `fix(X)`, `defer fix(X)`},
	{"local", ``, `fix := func(v T) { ACT }; fix(X)`, `fix := func(v T) { ACT }; defer fix(X)`},
	{"captured", ``, `fix := func() { v := X; ACT }; fix()`, `fix := func() { v := X; ACT }; defer fix()`},
	{"global", `var fix = func(v T) { ACT }`, `fix(X)`, `defer fix(X)`},
	{"field", "type holder struct{ v T }\nfunc fix(h holder) { v := h.v; ACT }", `fix(holder{X})`, `defer fix(holder{X})`},
	{"method", "type holder struct{ v T }\nfunc (h holder) fix() { v := h.v; ACT }", `holder{X}.fix()`, `defer holder{X}.fix()`},
	{"pointer", "type holder struct{ v T }\nfunc (h *holder) fix() { v := h.v; ACT }", `(&holder{X}).fix()`, `defer (&holder{X}).fix()`},
	{"later", "type holder struct{ v T }\nfunc (h *holder) fix() { v := h.v; ACT }", `h := &holder{}; h.v = X; h.fix()`, `h := &holder{}; h.v = X; defer h.fix()`},
	{"value", "type holder struct{ v T }\nfunc (h holder) fix() { v := h.v; ACT }", `fix := holder{X}.fix; fix()`, `fix := holder{X}.fix; defer fix()`},
	{"expression", "type holder struct{ v T }\nfunc (h holder) fix() { v := h.v; ACT }", `holder.fix(holder{X})`, `defer holder.fix(holder{X})`},
	{"embedded", "type holder struct{ v T }\nfunc (h holder) fix() { v := h.v; ACT }\ntype outer struct{ holder }", `outer{holder{X}}.fix()`, `defer outer{holder{X}}.fix()`},
	{"interface", "type fixer interface{ fix() }\ntype holder struct{ v T }\nfunc (h holder) fix() { v := h.v; ACT }", `var h fixer = holder{X}; h.fix()`, `var h fixer = holder{X}; defer h.fix()`},
	{"any", `func fix(a any) { v, _ := a.(T); ACT }`, `fix(X)`, `defer fix(X)`},
	{"slice", `func fix(list []T) { for _, v := range list { ACT } }`, `fix([]T{X})`, `defer fix([]T{X})`},
	{"variadic", `func fix(list ...T) { for _, v := range list { ACT } }`, `fix(X)`, `defer fix(X)`},
	{"map", `func fix(all map[string]T) { v := all["a"]; ACT }`, `fix(map[string]T{"a": X})`, `defer fix(map[string]T{"a": X})`},
	{"appended", ``, `var all []T; all = append(all, X); for _, v := range all { ACT }`, `var all []T; defer func() { for _, v := range all { ACT } }(); all = append(all, X)`},
	{"functions", ``, `var all []func(); all = append(all, func() { v := X; ACT }); for _, f := range all { f() }`, `var all []func(); defer func() { for _, f := range all { f() } }(); all = append(all, func() { v := X; ACT })`},
	{"channel", ``, `items := make(chan T, 1); items <- X; v := <-items; ACT`, `items := make(chan T, 1); items <- X; defer func() { v := <-items; ACT }()`},
	{"alias", ``, `copied := X; p := &copied; v := *p; ACT`, `copied := X; p := &copied; defer func() { v := *p; ACT }()`},
	{"address", `func fix(p *T) { v := *p; ACT }`, `copied := X; fix(&copied)`, `copied := X; defer fix(&copied)`},
	{"generic", `func fix[V any](v V, f func(V)) { f(v) }`, `fix(X, func(v T) { ACT })`, `defer fix(X, func(v T) { ACT })`},
	{"callback", `func fix(f func()) { f() }`, `fix(func() { v := X; ACT })`, `defer fix(func() { v := X; ACT })`},
	{"returned", `func fix(v T) func() { return func() { ACT } }`, `fix(X)()`, `defer fix(X)()`},
	{"shared", "var kept T\nfunc fix() { v := kept; ACT }", `kept = X; fix()`, `kept = X; defer fix()`},
	{"goroutine", `func fix(v T, end chan bool) { ACT; close(end) }`, `fixed := make(chan bool); go fix(X, fixed); <-fixed`, ``},
	{"once", ``, `var once sync.Once; once.Do(func() { v := X; ACT })`, `var once sync.Once; defer once.Do(func() { v := X; ACT })`},
	{"always", `var always = len(os.Args) > 0`, `if always { v := X; ACT }`, `if always { defer func() { v := X; ACT }() }`},
	{"answer", `func fix(v T) bool { ACT; return true }`, `if !fix(X) { panic("no fix") }`, ``},
	{"error", `func fix(v T) error { ACT; return nil }`, `if err := fix(X); err != nil { panic(err) }`, ``},
	{"iterator", ``, `for v := range func(yield func(T) bool) { yield(X) } { ACT }`, ``},
	{"loop", ``, `for range 1 { v := X; ACT }`, ``},
	{"switch", ``, `switch v := X; { default: ACT }`, ``},
}

const lockedStore = `
type store struct {
	mu sync.Mutex
	n  int
}

func (s *store) count() { s.mu.Lock(); defer s.mu.Unlock(); s.n++ }
`

var repairs = []repair{
	{
		exits: true, name: "file", shows: "file", rule: report.RuleResourceLeak, value: "f", typ: "*os.File", action: "v.Close()",
		code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	DEFER
	if _, err := io.ReadAll(f); err != nil {
		FIX
		return err
	}
	return f.Close()
}
`,
	},
	{
		name: "body", shows: "file", rule: report.RuleHTTPBodyLeak, value: "resp", typ: "*http.Response", action: "v.Body.Close()",
		code: `
func demo() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(make([]byte, 1<<20)) }))
	get(server.URL)
	server.CloseClientConnections()
	server.Close()
	http.DefaultClient.CloseIdleConnections()
	time.Sleep(50 * time.Millisecond)
}

func get(url string) (int, error) {
	resp, err := http.Get(url)
	if err != nil {
		return 0, err
	}
	DEFER
	FIX
	return resp.StatusCode, nil
}
`,
	},
	{
		exits: true, name: "unlock", shows: "deadlock", rule: report.RuleMissingUnlock, value: "&s.mu", typ: "*sync.Mutex", action: "v.Unlock()",
		code: lockedStore + `
func demo() { s := &store{}; s.remove("missing"); s.remove("missing") }

func (s *store) remove(name string) error {
	s.mu.Lock()
	if err := os.Remove(name); err != nil {
		FIX
		return err
	}
	s.mu.Unlock()
	return nil
}
`,
	},
	{
		name: "unlockowner", shows: "deadlock", rule: report.RuleMissingUnlock, value: "s", typ: "*store", action: "v.mu.Unlock()",
		code: lockedStore + `
func demo() { s := &store{}; s.remove("missing"); s.remove("missing") }

func (s *store) remove(name string) error {
	s.mu.Lock()
	if err := os.Remove(name); err != nil {
		FIX
		return err
	}
	s.mu.Unlock()
	return nil
}
`,
	},
	{
		name: "unlocklater", shows: "deadlock", rule: report.RuleMissingUnlock, value: "s", typ: "*store", action: "v.mu.Unlock()",
		code: lockedStore + `
func demo() { s := &store{}; s.remove("missing"); s.remove("missing") }

func (s *store) remove(name string) error {
	s.mu.Lock()
	if err := os.Remove(name); err != nil {
		DEFER
		return err
	}
	s.mu.Unlock()
	return nil
}
`,
	},
	{
		exits: true, name: "lockagain", shows: "deadlock", rule: report.RuleSelfDeadlock, value: "&s.mu", typ: "*sync.Mutex", action: "v.Unlock()",
		code: lockedStore + `
func demo() { (&store{}).remove("missing") }

func (s *store) remove(name string) {
	s.mu.Lock()
	if os.Remove(name) != nil {
		FIX
		s.count()
		return
	}
	s.mu.Unlock()
}
`,
	},
	{
		exits: true, name: "lockagainowner", shows: "deadlock", rule: report.RuleSelfDeadlock, value: "s", typ: "*store", action: "v.mu.Unlock()",
		code: lockedStore + `
func demo() { (&store{}).remove("missing") }

func (s *store) remove(name string) {
	s.mu.Lock()
	if os.Remove(name) != nil {
		FIX
		s.count()
		return
	}
	s.mu.Unlock()
}
`,
	},
	{
		name: "lockagainpointer", shows: "deadlock", rule: report.RuleSelfDeadlock, value: "s.mu", typ: "*sync.Mutex", action: "v.Unlock()",
		code: `
type store struct {
	mu *sync.Mutex
	n  int
}

func (s *store) count() { s.mu.Lock(); defer s.mu.Unlock(); s.n++ }

func demo() { (&store{mu: new(sync.Mutex)}).remove("missing") }

func (s *store) remove(name string) {
	s.mu.Lock()
	if os.Remove(name) != nil {
		FIX
		s.count()
		return
	}
	s.mu.Unlock()
}
`,
	},
	{
		name: "lockagainpointerowner", shows: "deadlock", rule: report.RuleSelfDeadlock, value: "s", typ: "*store", action: "v.mu.Unlock()",
		code: `
type store struct {
	mu *sync.Mutex
	n  int
}

func (s *store) count() { s.mu.Lock(); defer s.mu.Unlock(); s.n++ }

func demo() { (&store{mu: new(sync.Mutex)}).remove("missing") }

func (s *store) remove(name string) {
	s.mu.Lock()
	if os.Remove(name) != nil {
		FIX
		s.count()
		return
	}
	s.mu.Unlock()
}
`,
	},
	{
		name: "unlockpointer", shows: "deadlock", rule: report.RuleMissingUnlock, value: "s.mu", typ: "*sync.Mutex", action: "v.Unlock()",
		code: `
type store struct{ mu *sync.Mutex }

func demo() { s := &store{mu: new(sync.Mutex)}; s.remove("missing"); s.remove("missing") }

func (s *store) remove(name string) {
	s.mu.Lock()
	if os.Remove(name) != nil {
		FIX
		return
	}
	s.mu.Unlock()
}
`,
	},
	{
		name: "locknew", shows: "deadlock", rule: report.RuleSelfDeadlock, value: "s.mu", typ: "*sync.Mutex", action: "*v = sync.Mutex{}",
		code: `
type store struct{ mu *sync.Mutex }

func (s *store) count() { s.mu.Lock(); s.mu.Unlock() }

func demo() { (&store{mu: new(sync.Mutex)}).remove("missing") }

func (s *store) remove(name string) {
	s.mu.Lock()
	if os.Remove(name) != nil {
		FIX
		s.count()
		return
	}
	s.mu.Unlock()
}
`,
	},
	{
		name: "lockagainembedded", shows: "deadlock", rule: report.RuleSelfDeadlock, value: "sync.Locker(s)", typ: "sync.Locker", action: "v.Unlock()",
		code: `
type store struct {
	sync.Mutex
	n int
}

func (s *store) count() { s.Lock(); defer s.Unlock(); s.n++ }

func demo() { (&store{}).remove("missing") }

func (s *store) remove(name string) {
	s.Lock()
	if os.Remove(name) != nil {
		FIX
		s.count()
		return
	}
	s.Unlock()
}
`,
	},
	{
		exits: true, name: "lockloop", shows: "deadlock", rule: report.RuleSelfDeadlock, value: "&s.mu", typ: "*sync.Mutex", action: "v.Unlock()",
		code: lockedStore + `
func demo() { (&store{}).remove("missing", "gone") }

func (s *store) remove(names ...string) {
	for _, name := range names {
		s.mu.Lock()
		if os.Remove(name) != nil {
			FIX
			continue
		}
		s.mu.Unlock()
	}
}
`,
	},
	{
		name: "unlockagain", shows: "panic", rule: report.RuleDoubleUnlock, value: "&s.mu", typ: "*sync.Mutex", action: "v.Lock()",
		code: lockedStore + `
func demo() { (&store{}).add() }

func (s *store) add() {
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
	FIX
	s.mu.Unlock()
}
`,
	},
	{
		name: "otherunlock", shows: "panic", rule: report.RuleMismatchedUnlock, value: "&s.mu", typ: "*sync.RWMutex", action: "v.RUnlock(); v.Lock()",
		code: `
type store struct {
	mu sync.RWMutex
	n  int
}

func demo() { (&store{}).get() }

func (s *store) get() int {
	s.mu.RLock()
	n := s.n
	FIX
	s.mu.Unlock()
	return n
}
`,
	},
	{
		exits: true, name: "timeout", shows: "goroutine", rule: report.RuleGoroutineLeak, value: "ch", typ: "chan int", action: "<-v",
		code: `
func demo() { wait(func() int { time.Sleep(50 * time.Millisecond); return 1 }) }

func wait(work func() int) int {
	ch := make(chan int)
	go func() { ch <- work() }()
	select {
	case v := <-ch:
		return v
	case <-time.After(time.Millisecond):
		FIX
		return 0
	}
}
`,
	},
	{
		exits: true, name: "failedload", shows: "goroutine", rule: report.RuleGoroutineLeak, value: "jobs", typ: "chan string", action: "close(v)",
		code: `
func demo() { load("missing") }

func load(name string) error {
	jobs := make(chan string)
	go func() {
		for job := range jobs {
			fmt.Println(job)
		}
	}()
	data, err := os.ReadFile(name)
	if err != nil {
		FIX
		return err
	}
	jobs <- string(data)
	close(jobs)
	return nil
}
`,
	},
	{
		name: "closelater", shows: "goroutine", rule: report.RuleGoroutineLeak, value: "jobs", typ: "chan string", action: "close(v)",
		code: `
func demo() { load("missing") }

func load(name string) error {
	jobs := make(chan string)
	DEFER
	go func() {
		for job := range jobs {
			fmt.Println(job)
		}
	}()
	data, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	jobs <- string(data)
	return nil
}
`,
	},
	{
		name: "write", shows: "race", rule: report.RuleGoroutineRace, value: "end", typ: "chan int", action: "<-v",
		code: `
func demo() { count() }

func count() int {
	n, end := 0, make(chan int)
	go func() { n++; close(end) }()
	FIX
	n++
	time.Sleep(10 * time.Millisecond)
	return n
}
`,
	},
	{
		name: "writefirst", shows: "race", rule: report.RuleGoroutineRace, value: "ready", typ: "chan int", action: "<-v",
		code: `
func demo() { count() }

func count() int {
	n, ready := 0, make(chan int)
	go func() {
		FIX
		n++
	}()
	n++
	close(ready)
	time.Sleep(10 * time.Millisecond)
	return 0
}
`,
	},
	{
		name: "writelocked", shows: "race", rule: report.RuleGoroutineRace, value: "&mu", typ: "*sync.Mutex", action: "v.Lock()",
		code: `
func demo() { count() }

func count() {
	var mu sync.Mutex
	n := 0
	go func() {
		mu.Lock()
		n++
		mu.Unlock()
	}()
	time.Sleep(10 * time.Millisecond)
	FIX
	n++
}
`,
	},
	{
		name: "writegroup", shows: "race", rule: report.RuleGoroutineRace, value: "&wg", typ: "*sync.WaitGroup", action: "v.Wait()",
		code: `
func demo() { count() }

func count() int {
	var wg sync.WaitGroup
	n := 0
	wg.Add(1)
	go func() { defer wg.Done(); n++ }()
	FIX
	n++
	time.Sleep(10 * time.Millisecond)
	return n
}
`,
	},
	{
		exits: true, name: "closeagain", shows: "panic", rule: report.RuleDoubleClose, value: "&done", typ: "*chan int", action: "*v = make(chan int, 1)",
		code: `
func demo() { remove("missing") }

func remove(name string) {
	done := make(chan int, 1)
	close(done)
	if os.Remove(name) != nil {
		FIX
		close(done)
	}
}
`,
	},
	{
		exits: true, name: "sendclosed", shows: "panic", rule: report.RuleSendAfterClose, value: "&done", typ: "*chan int", action: "*v = make(chan int, 1)",
		code: `
func demo() { remove("missing") }

func remove(name string) {
	done := make(chan int, 1)
	close(done)
	if os.Remove(name) != nil {
		FIX
		done <- 1
	}
}
`,
	},
	{
		name: "useafterput", shows: "race", rule: report.RulePoolUseAfterPut, value: "&b", typ: "**buffer", action: "*v = new(buffer)",
		code: `
type buffer struct{ n int }

var pool = sync.Pool{New: func() any { return new(buffer) }}

func demo() {
	for range 100 {
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() { count("missing") })
		}
		wg.Wait()
	}
}

func count(name string) int {
	b := pool.Get().(*buffer)
	b.n++
	pool.Put(b)
	if err := os.Remove(name); err != nil {
		FIX
		return b.n
	}
	return 0
}
`,
	},
	{
		name: "addingoroutine", shows: "early", rule: report.RuleWGAddInGoroutine, value: "started", typ: "chan int", action: "<-v",
		code: `
func demo() { run(make(chan int, 1)) }

func run(result chan int) {
	var wg sync.WaitGroup
	started := make(chan int)
	go func() {
		time.Sleep(10 * time.Millisecond)
		wg.Add(1)
		close(started)
		defer wg.Done()
		result <- 1
	}()
	FIX
	wg.Wait()
	if len(result) == 0 {
		fmt.Println("SHOWS early")
	}
	time.Sleep(20 * time.Millisecond)
}
`,
	},
	{
		name: "sendwhileclosed", shows: "race", rule: report.RuleCloseRace, value: "sent", typ: "chan int", action: "<-v",
		code: `
func demo() { run() }

func run() {
	ch, sent := make(chan int, 1), make(chan int)
	go func() { ch <- 1; close(sent) }()
	time.Sleep(10 * time.Millisecond)
	FIX
	close(ch)
}
`,
	},
	{
		name: "latelog", shows: "panic", rule: report.RuleTestEnd, value: "end", typ: "chan int", action: "<-v",
		code: `
func demo() {
	all := func(_, _ string) (bool, error) { return true, nil }
	os.Args = os.Args[:1]
	testing.Main(all, []testing.InternalTest{{Name: "TestLog", F: TestLog}, {Name: "TestOther", F: func(*testing.T) { time.Sleep(50 * time.Millisecond) }}}, nil, nil)
}

func TestLog(t *testing.T) {
	end := make(chan int)
	DEFER
	go func() {
		time.Sleep(10 * time.Millisecond)
		t.Error("late")
		close(end)
	}()
	FIX
}
`,
	},
	{
		name: "writestring", shows: "panic", rule: report.RuleReadonlyMutation, value: "&b", typ: "*[]byte", action: `*v = []byte("own")`,
		code: `
func demo() {
	s := "text"
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	FIX
	b[0] = 'T'
}
`,
	},
	{
		exits: true, name: "nilerror", shows: "panic", rule: report.RuleNilUse, value: "&err", typ: "*error", action: `*v = errors.New("no file")`,
		code: `
func demo() { size("missing") }

func size(name string) string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	info, statErr := os.Stat(dir + "/" + name)
	if statErr != nil {
		FIX
		return err.Error()
	}
	return info.Name()
}
`,
	},
	{
		name: "nilresult", shows: "panic", unproven: true, rule: report.RuleNilResultUse, value: "c", typ: "*config", action: "if v == nil { os.Exit(0) }",
		code: nilConfig + `
func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	FIX
	fmt.Println(c.text)
}
`,
	},
	{
		name: "nilresultset", shows: "panic", unproven: true, rule: report.RuleNilResultUse, value: "&c", typ: "**config", action: `*v = &config{"new"}`,
		code: nilConfig + `
func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	FIX
	fmt.Println(c.text)
}
`,
	},
	{
		name: "aftererror", shows: "panic", rule: report.RuleUseAfterError, value: "err", typ: "error", action: "if v != nil { os.Exit(0) }",
		code: `
func demo() { size("missing") }

func size(name string) string {
	info, err := os.Stat(name)
	if err != nil {
		fmt.Println(err)
	}
	FIX
	return info.Name()
}
`,
	},
	{
		exits: true, name: "aftererrorbranch", shows: "panic", rule: report.RuleUseAfterError, value: "true", typ: "bool", action: "if v { os.Exit(0) }",
		code: `
func demo() { size("missing") }

func size(name string) string {
	info, err := os.Stat(name)
	if err != nil {
		fmt.Println(err)
		FIX
	}
	return info.Name()
}
`,
	},
	{
		name: "aftererrorvalue", shows: "panic", rule: report.RuleUseAfterError, value: "info", typ: "os.FileInfo", action: "if v == nil { os.Exit(0) }",
		code: `
func demo() { size("missing") }

func size(name string) string {
	info, err := os.Stat(name)
	if err != nil {
		fmt.Println(err)
	}
	FIX
	return info.Name()
}
`,
	},
	{
		name: "beforecheck", shows: "panic", rule: report.RuleEarlyUse, value: "err", typ: "error", action: "if v != nil { os.Exit(0) }",
		code: `
func demo() { size("missing") }

func size(name string) (string, error) {
	info, err := os.Stat(name)
	FIX
	text := info.Name()
	if err != nil {
		return "", err
	}
	return text, nil
}
`,
	},
	{
		name: "deferredresult", shows: "panic", unproven: true, rule: report.RuleNilResultUse, value: "&err", typ: "*error", action: `if *v == nil { *v = errors.New("missing") }`,
		code: `
type config struct{ text string }

func demo() { show("missing") }

func load(name string) (c *config, err error) {
	DEFER
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}

func show(name string) {
	c, err := load(name)
	if err != nil {
		return
	}
	fmt.Println(c.text)
}
`,
	},
	{
		name: "requestturn", shows: "race", rule: report.RuleRequestRace, value: "s.turn", typ: "chan bool", action: "v <- true",
		code: requests + `
func demo() {
	s := &server{turn: make(chan bool, 1)}
	http.HandleFunc("/count", s.count)
	send("/count")
}

func (s *server) count(w http.ResponseWriter, r *http.Request) {
	FIX
	s.n++
	select {
	case <-s.turn:
	default:
	}
}
`,
	},
	{
		name: "requestcaller", shows: "race", rule: report.RuleRequestRace, value: "s.turn", typ: "chan bool", action: "v <- true",
		code: requests + `
func demo() {
	s := &server{turn: make(chan bool, 1)}
	http.HandleFunc("/count", s.count)
	send("/count")
}

func (s *server) count(w http.ResponseWriter, r *http.Request) {
	FIX
	s.add()
	select {
	case <-s.turn:
	default:
	}
}

func (s *server) add() { s.n++ }
`,
	},
	{
		name: "requestlock", shows: "race", rule: report.RuleRequestRace, value: "s", typ: "*server", action: "v.mu.Lock(); v.held = true",
		code: requests + `
func demo() {
	s := &server{}
	http.HandleFunc("/count", s.count)
	send("/count")
}

func (s *server) count(w http.ResponseWriter, r *http.Request) {
	FIX
	s.n++
	if s.held {
		s.held = false
		s.mu.Unlock()
	}
}
`,
	},
	{
		name: "requestread", shows: "race", rule: report.RuleGoroutineRace, value: "s", typ: "*server", action: "v.mu.Lock(); v.held = true",
		code: requests + `
func demo() {
	s := &server{}
	http.HandleFunc("/get", s.get)
	http.HandleFunc("/set", s.set)
	http.HandleFunc("/peek", s.peek)
	send("/get", "/set", "/peek")
}

func (s *server) get(w http.ResponseWriter, r *http.Request) { s.mu.Lock(); defer s.mu.Unlock(); _ = s.n }
func (s *server) set(w http.ResponseWriter, r *http.Request) { s.mu.Lock(); s.n = 1; s.mu.Unlock() }

func (s *server) peek(w http.ResponseWriter, r *http.Request) {
	FIX
	_ = s.n
	if s.held {
		s.held = false
		s.mu.Unlock()
	}
}
`,
	},
	{
		name: "requestorder", shows: "deadlock", rule: report.RuleLockOrder, value: "s.turn", typ: "chan bool", action: "v <- true",
		code: requests + `
func demo() {
	s := &server{turn: make(chan bool, 1)}
	http.HandleFunc("/first", s.first)
	http.HandleFunc("/second", s.second)
	send("/first", "/second")
}

func (s *server) first(w http.ResponseWriter, r *http.Request) {
	FIX
	s.mu.Lock()
	time.Sleep(time.Millisecond)
	s.other.Lock()
	s.other.Unlock()
	s.mu.Unlock()
	select {
	case <-s.turn:
	default:
	}
}

func (s *server) second(w http.ResponseWriter, r *http.Request) {
	FIX
	s.other.Lock()
	time.Sleep(time.Millisecond)
	s.mu.Lock()
	s.mu.Unlock()
	s.other.Unlock()
	select {
	case <-s.turn:
	default:
	}
}
`,
	},
}

// requests has a server, and sends many requests to it at the same time.
const requests = `
type server struct {
	mu, other sync.Mutex
	turn      chan bool // a semaphore
	held      bool      // mu is locked, and its owner can release it
	n         int
}

func send(paths ...string) {
	server := httptest.NewServer(nil)
	defer server.Close()
	var all sync.WaitGroup
	for _, path := range paths {
		for range 4 {
			all.Go(func() {
				for range 20 {
					if resp, err := http.Get(server.URL + path); err == nil {
						resp.Body.Close()
					}
				}
			})
		}
	}
	all.Wait()
}
`

const nilConfig = `
type config struct{ text string }

func demo() { show("missing") }

func load(name string) (*config, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &config{string(data)}, nil
}
`

// variants returns the program with each form of the repair.
func (r repair) variants() []pathCase {
	var cases []pathCase
	for _, form := range repairForms {
		if r.forms != nil && !r.forms(form.name) {
			continue
		}
		fill := strings.NewReplacer("ACT", r.action, "X", r.value, "T", r.typ).Replace
		add := func(suffix, now, deferred string) {
			code := strings.NewReplacer("FIX", now, "DEFER", deferred).Replace(r.code)
			cases = append(cases, pathCase{name: r.name + "_" + form.name + suffix, rule: r.rule, code: code + "\n" + fill(form.decls) + "\n"})
		}
		if strings.Contains(r.code, "FIX") {
			add("", fill(form.step), "")
		}
		if strings.Contains(r.code, "DEFER") && form.deferred != "" {
			add("_deferred", "", fill(form.deferred))
		}
	}
	// The package variable of this form has a data race if several goroutines run the program.
	return slices.DeleteFunc(cases, func(tc pathCase) bool {
		return strings.HasSuffix(tc.name, "_shared") && (r.name == "useafterput" || strings.HasPrefix(r.name, "request"))
	})
}

// TestRepairedPaths looks for proofs in programs with a repair. The programs without the repair have a proof.
func TestRepairedPaths(t *testing.T) {
	t.Parallel()
	var cases []pathCase
	for _, r := range repairs {
		cases = append(cases, r.variants()...)
		if r.exits {
			exit := r
			exit.code, exit.forms = strings.ReplaceAll(r.code, "DEFER", ""), calledForms
			exit.name, exit.value, exit.typ, exit.action = r.name+"exit", "true", "bool", "if v { os.Exit(0) }"
			cases = append(cases, exit.variants()...)
		}
		cases = append(cases, pathCase{name: r.name, rule: r.rule, shows: r.shows, unproven: r.unproven, code: strings.NewReplacer("FIX", "", "DEFER", "").Replace(r.code)})
	}
	noProofs(t, cases)
}

// TestDeferredResultRepairs tests that a deferred call that surely sets the named error prevents each finding, also a likely one. The other
// forms hide the address of the error in an object or in an unknown function, and keep a likely finding.
func TestDeferredResultRepairs(t *testing.T) {
	t.Parallel()
	r := repairs[slices.IndexFunc(repairs, func(r repair) bool { return r.name == "deferredresult" })]
	r.forms = func(name string) bool {
		return slices.Contains([]string{"inline", "helper", "nested", "local", "captured"}, name)
	}
	cases := append(r.variants(), pathCase{name: "unrepaired", code: strings.ReplaceAll(r.code, "DEFER", "")})
	if len(cases) != 6 {
		t.Fatalf("%d cases, want 6", len(cases))
	}
	files := make(map[string]string)
	for _, tc := range cases {
		files[tc.name+"/case.go"] = tc.file()
	}
	var got []string
	for _, f := range clitest.JSONReportIn(t, clitest.WriteModule(t, files), "--enable="+r.rule, "./...").Findings {
		got = append(got, filepath.Base(filepath.Dir(f.File)))
	}
	if want := []string{"unrepaired"}; !slices.Equal(got, want) {
		t.Errorf("findings in %q, want %q", got, want)
	}
}
