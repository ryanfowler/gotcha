package report

import (
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
)

func TestRuleImpacts(t *testing.T) {
	for _, rule := range Rules {
		i := rule.Impact()
		if !slices.Contains(Consequences, i.Consequence) {
			t.Errorf("%s has the consequence %q", rule.ID, i.Consequence)
		}
		if i.Trigger == "" {
			t.Errorf("%s has no trigger", rule.ID)
		}
		if proven := i.Confidence == ConfidenceProven; proven != (len(i.Assumptions) == 0) {
			t.Errorf("%s is %s with %d assumptions", rule.ID, i.Confidence, len(i.Assumptions))
		}
		if (rule.Assumes == "") == (rule.Shows == "") {
			t.Errorf("%s must have either an assumption, or the reason why its evidence is sufficient", rule.ID)
		}
		if rule.Provable && rule.Assumes == "" {
			t.Errorf("%s has no assumption that the program can show", rule.ID)
		}
		if rule.Selection != ByDefault && i.Confidence == ConfidenceProven {
			t.Errorf("%s can report correct code, and thus cannot be proven", rule.ID)
		}
	}
}

// TestShowRuns checks what two runs of the program change: only the assumption of a rule that is about
// such runs. Another assumption of the analyzer stays.
func TestShowRuns(t *testing.T) {
	const extra, open, answered = "The slice has spare capacity.", "The two runs use the same element.", "Another goroutine calls Lock."
	race, _ := LookupRule(RuleUnlockedFieldAccess)
	leak, _ := LookupRule(RuleMissingSignal)
	if !race.Provable || leak.Provable || leak.Assumes == "" {
		t.Fatal("the test needs a rule with a provable assumption, and one with another assumption")
	}
	for _, tc := range []struct {
		name  string
		rule  RuleInfo
		extra []string
		open  []string
		want  []string // none for a proven finding
	}{
		{"all shown", race, nil, nil, nil},
		{"an open condition", race, nil, []string{open}, []string{open}},
		{"another assumption", race, []string{extra}, nil, []string{extra}},
		{"both", race, []string{extra}, []string{open}, []string{extra, open}},
		{"not about runs", leak, nil, nil, []string{leak.Assumes}},
		{"about another assumption", leak, []string{answered}, nil, []string{leak.Assumes}},
	} {
		f := Finding{Rule: tc.rule.ID, Impact: tc.rule.Impact()}
		for _, what := range tc.extra {
			f.Assume(what)
		}
		about := ""
		if slices.Contains(tc.extra, answered) {
			about = answered
		}
		f.ShowRuns("Two requests.", about, tc.open)
		if f.Trigger != "Two requests." || (f.Confidence == ConfidenceProven) != (len(tc.want) == 0) || !slices.Equal(f.Assumptions, tc.want) {
			t.Errorf("%s: got %+v, want the assumptions %q", tc.name, f.Impact, tc.want)
		}
	}
}

func TestExposure(t *testing.T) {
	const src = `package main

import "net/http"

func main() { run() }
func run() { /*command*/ }
func init() { register() }
func register() { /*startup*/ http.HandleFunc("/", serve) }
func serve(w http.ResponseWriter, r *http.Request) { store() }
func store() { /*request-handler*/ }
func Start() { go loop(); go func() { /*library*/ }() }
func loop() { step() }
func step() { /*background*/ }
func Lit() { http.HandleFunc("/x", func(http.ResponseWriter, *http.Request) { /*request-handler*/ }) }
func unused() { /*library*/ }
`
	fset := token.NewFileSet()
	checkExposures(t, fset, src, importer.ForCompiler(fset, "source", nil))
}

// TestExposureOfFrameworks checks the handlers of the servers that are not in the standard library.
func TestExposureOfFrameworks(t *testing.T) {
	fset := token.NewFileSet()
	deps := make(sourceImporter)
	for path, src := range map[string]string{
		"context":                     "package context; type Context interface{ Err() error }",
		"github.com/gin-gonic/gin":    "package gin; type Context struct{}",
		"github.com/labstack/echo/v4": "package echo; type Context interface{ Path() string }",
		"github.com/labstack/echo/v5": "package echo; type Context struct{}",
		"github.com/gofiber/fiber/v2": "package fiber; type Ctx struct{}",
		"github.com/gofiber/fiber/v3": "package fiber; type Ctx interface{ Path() string }",
		"github.com/valyala/fasthttp": "package fasthttp; type RequestCtx struct{}; type Client struct{}",
		"google.golang.org/grpc":      "package grpc; type UnaryServerInfo struct{}; type CallOption interface{}",
		"example.com/pb":              "package pb; type Req struct{}; type UnimplementedStoreServer struct{}; func (UnimplementedStoreServer) Get(any, *Req) (*Req, error) { return nil, nil }",
	} {
		file, err := parser.ParseFile(fset, path+".go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		if deps[path], err = new(types.Config).Check(path, fset, []*ast.File{file}, nil); err != nil {
			t.Fatal(err)
		}
	}
	checkExposures(t, fset, `package main

import (
	"context"

	"example.com/pb"
	"github.com/gin-gonic/gin"
	echo4 "github.com/labstack/echo/v4"
	echo5 "github.com/labstack/echo/v5"
	fiber2 "github.com/gofiber/fiber/v2"
	fiber3 "github.com/gofiber/fiber/v3"
	"github.com/valyala/fasthttp"
	"google.golang.org/grpc"
)

func Gin(c *gin.Context) { /*request-handler*/ helper() }
func helper() { /*request-handler*/ }
func Echo4(c echo4.Context) error { /*request-handler*/ return nil }
func Echo5(c *echo5.Context) error { /*request-handler*/ return nil }
func Fiber2(c *fiber2.Ctx) error { /*request-handler*/ return nil }
func Fiber3(c fiber3.Ctx) error { /*request-handler*/ return nil }
func Fast(ctx *fasthttp.RequestCtx) { /*request-handler*/ }
func Middleware() any { return func(*gin.Context) { /*request-handler*/ } }
func Interceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo) { /*request-handler*/ }
func Call(c *fasthttp.Client, o grpc.CallOption) { /*library*/ }

type server struct{ pb.UnimplementedStoreServer }

func (s *server) Get(ctx context.Context, r *pb.Req) (*pb.Req, error) { /*request-handler*/ return r, nil }
func (s *server) Load(ctx context.Context, r *pb.Req) (*pb.Req, error) { /*library*/ return r, nil }

type client struct{ server *server }

func (c *client) Get(ctx context.Context, r *pb.Req) (*pb.Req, error) { /*library*/ return r, nil }
`, deps)
}

// sourceImporter holds packages by their paths.
type sourceImporter map[string]*types.Package

func (i sourceImporter) Import(path string) (*types.Package, error) {
	if pkg := i[path]; pkg != nil {
		return pkg, nil
	}
	return nil, fmt.Errorf("no package %s", path)
}

// checkExposures compares the exposure at each comment of a file with the text of the comment.
func checkExposures(t *testing.T, fset *token.FileSet, src string, deps types.Importer) {
	t.Helper()
	file, err := parser.ParseFile(fset, "p.go", src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: deps}
	pkg, err := conf.Check("main", fset, []*ast.File{file}, info)
	if err != nil {
		t.Fatal(err)
	}
	pass := &analysis.Pass{Fset: fset, Files: []*ast.File{file}, Pkg: pkg, TypesInfo: info}
	for _, group := range file.Comments {
		want := strings.Trim(group.Text(), "/* \n")
		if got := exposure(pass, []token.Pos{group.Pos()}); got != want {
			t.Errorf("%s: exposure %q, want %q", fset.Position(group.Pos()), got, want)
		}
	}
}

func TestRaceConsequence(t *testing.T) {
	str, num := types.Typ[types.String], types.Typ[types.Int]
	for _, c := range []struct {
		typ  types.Type
		want string
	}{
		{num, ConsequenceWrong},
		{types.NewPointer(num), ConsequenceWrong},
		{types.NewMap(str, num), ConsequenceWrong},
		{str, ConsequenceCorruption},
		{types.NewSlice(num), ConsequenceCorruption},
		{types.NewInterfaceType(nil, nil), ConsequenceCorruption},
	} {
		if got := RaceConsequence(c.typ); got != c.want {
			t.Errorf("%s: %s, want %s", c.typ, got, c.want)
		}
	}
	if Worse(ConsequenceLeak, ConsequenceCrash) != ConsequenceCrash || Worse("", ConsequenceLeak) != ConsequenceLeak || Worse(ConsequenceCrash, "") != ConsequenceCrash {
		t.Error("Worse does not return the more severe consequence")
	}
}

func TestMetaAnalyzerWithoutSyntax(t *testing.T) {
	const src = `package main

import "net/http"

func serve(w http.ResponseWriter, r *http.Request) {
	fn := func() { helper() }
	fn()
}
func helper() { _ = 1 }
func Start() {
	go func() { _ = 2 }()
	go bg()
}
func bg() { _ = 3 }
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	testFile, err := parser.ParseFile(fset, "p_test.go", "package main\nfunc helperTest() { _ = 4 }\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	pkg, err := (&types.Config{Importer: importer.ForCompiler(fset, "source", nil)}).Check("main", fset, []*ast.File{file, testFile}, info)
	if err != nil {
		t.Fatal(err)
	}
	metaPass := &analysis.Pass{Fset: fset, Files: []*ast.File{file, testFile}, Pkg: pkg, TypesInfo: info}
	res, err := MetaAnalyzer.Run(metaPass)
	if err != nil {
		t.Fatal(err)
	}
	// Downstream pass has no Files or TypesInfo, only MetaAnalyzer's result.
	emitPass := &analysis.Pass{
		Fset:     fset,
		Pkg:      pkg,
		ResultOf: map[*analysis.Analyzer]any{MetaAnalyzer: res},
		Report:   func(analysis.Diagnostic) {},
	}
	// Nested FuncLit in HTTP handler -> request-handler
	helperDecl := file.Decls[2].(*ast.FuncDecl)
	f := Emit(emitPass, RuleGoroutineRace, helperDecl.Body.List[0].Pos(), "helper", "msg", nil)
	if f.Func != "main.helper" || f.Exposure != ExposureRequest {
		t.Errorf("helper: Func=%q Exposure=%q, want main.helper / %q", f.Func, f.Exposure, ExposureRequest)
	}
	// Own background literal inside Start -> library (not background)
	startDecl := file.Decls[3].(*ast.FuncDecl)
	goLit := startDecl.Body.List[0].(*ast.GoStmt).Call.Fun.(*ast.FuncLit)
	f = Emit(emitPass, RuleGoroutineRace, goLit.Body.List[0].Pos(), "Start", "msg", nil)
	if f.Func != "main.Start" || f.Exposure != ExposureLibrary {
		t.Errorf("own go lit: Func=%q Exposure=%q, want main.Start / %q", f.Func, f.Exposure, ExposureLibrary)
	}
	// Named goroutine function -> background
	bgDecl := file.Decls[4].(*ast.FuncDecl)
	f = Emit(emitPass, RuleGoroutineRace, bgDecl.Body.List[0].Pos(), "bg", "msg", nil)
	if f.Func != "main.bg" || f.Exposure != ExposureBackground {
		t.Errorf("bg: Func=%q Exposure=%q, want main.bg / %q", f.Func, f.Exposure, ExposureBackground)
	}
	// Test file -> test
	testDecl := testFile.Decls[0].(*ast.FuncDecl)
	f = Emit(emitPass, RuleGoroutineRace, testDecl.Body.List[0].Pos(), "helperTest", "msg", nil)
	if f.Exposure != ExposureTest {
		t.Errorf("test file: Exposure=%q, want %q", f.Exposure, ExposureTest)
	}
	// Nil/empty metadata edge cases
	var nilMeta *PackageMeta
	if nilMeta.declaredAt(helperDecl.Pos()) != "" || nilMeta.exposure(nil) != "" {
		t.Error("nil PackageMeta should return empty results")
	}
	if res.(*PackageMeta).exposure(nil) != "" {
		t.Error("empty positions should return empty exposure")
	}
}
