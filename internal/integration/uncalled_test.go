package integration

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// uncalledProgram is a program with the same defect in many functions, whose text is BUG. The name of each function tells who can call it:
// "no" is for no code, "unboxed" is for no code, but other code names the type, and "test" is for code in tests only.
var uncalledProgram = map[string]string{
	"internal/lib/lib.go": `package lib

import (
	"os"
	_ "unsafe"
)

func Direct() { BUG }

func Value() { BUG }

func noCall() { BUG }

func NoExportedCall() { BUG }

func noCycle() { noCycle2() }

func noCycle2() { BUG; noCycle() }

func testOnly() { BUG }

func inInit() { BUG }

func init() { inInit() }

func inVariable() int { BUG; return 0 }

var N = inVariable()

func linked() { BUG }

//go:linkname pushed example.com/other.pushed
func pushed() { BUG }

func inAssembly() { BUG }

func assembly()

//go:wasmexport web
func inWeb() { BUG }

//export device
func inDevice() { BUG }

func TypeParameter[T any]() { BUG }

func noTypeParameter[T any]() { BUG }

type List[T any] struct{}

func (List[T]) InList() { BUG }

type Ring[T any] struct{}

func (Ring[T]) otherFile() { BUG }

func (List[T]) UnboxedInList() { BUG }

func OtherSystem() { BUG }

func OtherModule() { BUG }

type Object struct{}

func (Object) MethodValue() { BUG }

func (Object) OtherTag() { BUG }

func New() Object { return Object{} }

type Unboxed struct{}

func (Unboxed) UnboxedMethod() { BUG }

type Boxed struct{}

func (Boxed) Interface() { BUG }

func (Boxed) noInterface() { BUG }

func (Boxed) sealed() { BUG }

func Do(x interface{ sealed() }) { x.sealed() }

type Constraint struct{}

func (Constraint) InGeneric() { BUG }

type Part struct{}

func (Part) Template() { BUG }

func (Boxed) Part() Part { return Part{} }

type Field struct{}

func (*Field) UnmarshalJSON([]byte) error { decode(); return nil }

func decode() { BUG }

type Public struct{}

func (Public) Result() { BUG }

type Embedded struct{}

func (Embedded) Promoted() { BUG }

type Alias struct{}

func (Alias) OfAlias() { BUG }

type Seq struct{}

func (Seq) All(yield func(int) bool) { inRange(); yield(1) }

func inRange() { BUG }

var _ = os.Args
`,
	"internal/lib/lib_windows.go": "package lib\n\nfunc init() { new(Ring[int]).otherFile() }\n",
	"internal/lib/lib.s":          "TEXT ·assembly(SB),0,$8\n\tCALL ·inAssembly(SB)\n\tRET\n",
	"internal/lib/lib_test.go":    "package lib\n\nimport \"testing\"\n\nfunc TestOnly(t *testing.T) { testOnly() }\n",
	"internal/link/link.go": `package link

import _ "unsafe"

//go:linkname call example.com/demo/internal/lib.linked
func call()

func init() { call() }
`,
	"internal/link/link.s": "",
	"public/public.go": `package public

import "example.com/demo/internal/lib"

func Library() { BUG }

type T struct{}

func (T) noMethodOfLibrary() { BUG }

func New() lib.Public { return lib.Public{} }

type hidden struct{ lib.Embedded }

func NewHidden() hidden { return hidden{} }

type Name = lib.Alias
`,
	"plugin/plugin.go": "package main\n\nfunc Plugin() { BUG }\n",
	"main.go": `package main

import (
	"encoding/json"
	"os"
	"text/template"

	"example.com/demo/internal/lib"
	_ "example.com/demo/internal/link"
)

var value = lib.Value

type box struct{ F lib.Field }

func NoCallOfMain() { BUG }

func generic[T interface{ InGeneric() }](x T) { x.InGeneric() }

func main() {
	lib.Direct()
	_ = lib.Unboxed{}
	lib.TypeParameter[int]()
	new(lib.List[string]).InList()
	value()
	func() { BUG }()
	method := lib.New().MethodValue
	method()
	generic(lib.Constraint{})
	var x interface{ Interface() } = lib.Boxed{}
	x.Interface()
	lib.Do(lib.Boxed{})
	template.Must(template.New("").Parse("{{.Part.Template}}")).Execute(os.Stdout, x)
	json.Unmarshal(nil, new(box))
	for range (lib.Seq{}).All {
	}
}
`,
	"main_windows.go": "package main\n\nimport \"example.com/demo/internal/lib\"\n\nfunc init() { lib.OtherSystem(); noCall() }\n\nfunc noCall() {}\n",
	"tool.go": `//go:build ignore

package main

import "example.com/demo/internal/lib"

func main() { run(lib.New()) }

func run(x interface{ OtherTag() }) { x.OtherTag() }
`,
	"internal/nested/go.mod":    "module example.com/demo/internal/nested\n\ngo 1.24\n",
	"internal/nested/nested.go": "package nested\n\nimport \"example.com/demo/internal/lib\"\n\nfunc init() { lib.OtherModule() }\n",
}

// TestUncalled tests that a defect in a function that no code calls is not a finding of the program.
func TestUncalled(t *testing.T) {
	t.Parallel()
	files := make(map[string]string)
	for name, code := range uncalledProgram {
		files[name] = strings.ReplaceAll(code, "BUG", "var m map[int]int; m[1] = 1")
	}
	dir := clitest.WriteModule(t, files)
	for _, tc := range []struct {
		name string
		args []string
		dir  string   // the directory that gotcha reads
		dead []string // the start of the names of the functions that no code calls
	}{
		{"the program", []string{"./..."}, "", []string{"no", "unboxed", "test"}},
		{"one package", []string{"./internal/lib"}, "internal/lib/", []string{"no", "test"}},
		{"with tests", []string{"--include-tests", "./..."}, "", []string{"no", "unboxed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			args := append([]string{"--enable=all", "--confidence=unsupported"}, tc.args...)
			found := make(map[string]bool)
			for _, f := range clitest.JSONReportIn(t, dir, args...).Findings {
				if f.Rule != report.RuleNilMapWrite {
					continue
				}
				name := strings.ToLower(f.Symbol[strings.LastIndex(f.Symbol, ".")+1:])
				found[name] = true
				called := !slices.ContainsFunc(tc.dead, func(start string) bool { return strings.HasPrefix(name, start) })
				if got := f.Confidence != report.ConfidenceUnsupported; got != called {
					t.Errorf("%s: finding %t, want %t", f.Symbol, got, called)
				}
			}
			bugs := 0
			for name, code := range uncalledProgram {
				if strings.HasPrefix(name, tc.dir) {
					bugs += strings.Count(code, "BUG")
				}
			}
			if len(found) != bugs {
				t.Errorf("%d functions have a finding, want %d", len(found), bugs)
			}
		})
	}
}

// TestUnusedInTests tests functions in _test.go files. The name of a function starts with "no" if no code uses it.
func TestUnusedInTests(t *testing.T) {
	t.Parallel()
	const tests = `package lib

import (
	"testing"
	_ "unsafe"
)

func noUse() { BUG }

func noUseOfLiteral() { func() { BUG }() }

func noUseButItself(n int) { BUG; noUseButItself(n + 1) }

func noUseOfGeneric[T any](T) { BUG }

func generic[T any](T) { BUG }

func called() { BUG }

func asValue() { BUG }

func inOtherFile() { BUG }

func inVariable() int { BUG; return 0 }

var _ = inVariable()

//go:linkname linked example.com/other.linked
func linked() { BUG }

func init() { BUG }

func Exported() { BUG }

type suite struct{}

func (suite) method() { BUG }

func (suite) called() { BUG }

func TestUses(t *testing.T) {
	called()
	generic(1)
	t.Cleanup(asValue)
}
`
	otherFile := "package lib\n\nimport \"testing\"\n\nfunc TestOther(t *testing.T) { inOtherFile() }\n"
	bug := func(code string) string { return strings.ReplaceAll(code, "BUG", "var m map[int]int; m[1] = 1") }
	dir := clitest.WriteModule(t, map[string]string{
		"lib/lib.go": "package lib\n", "lib/lib_test.go": bug(tests), "lib/other_test.go": otherFile,
		"system/lib.go": "package system\n", "system/lib_test.go": bug("package system\n\nfunc otherSystem() { BUG }\n"),
		"system/lib_plan9_test.go": "package system\n\nfunc init() { otherSystem() }\n",
	})
	found := 0
	for _, f := range clitest.JSONReportIn(t, dir, "--enable=all", "--include-tests", "--confidence=unsupported", "./...").Findings {
		if f.Rule != report.RuleNilMapWrite {
			continue
		}
		found++
		name := f.Symbol[strings.LastIndex(f.Symbol, ".")+1:]
		if got := f.Confidence == report.ConfidenceUnsupported; got != strings.HasPrefix(name, "no") {
			t.Errorf("%s: the confidence is %s", f.Symbol, f.Confidence)
		}
	}
	if want := strings.Count(tests, "BUG") + 1; found != want {
		t.Errorf("%d functions have a finding, want %d", found, want)
	}
}

// TestUncalledLayout tests calls that gotcha can lose because of the names or the places of the packages.
func TestUncalledLayout(t *testing.T) {
	const bug = "func Bug() { var m map[int]int; m[1] = 1 }\n"
	for _, tc := range []struct {
		name  string
		files map[string]string
		link  string // the link "link" to this directory
		dir   string // the working directory
	}{
		{"a module with a name of the standard library", map[string]string{
			"go.mod":              "module container\n\ngo 1.24\n",
			"main.go":             "package main\n\nimport \"container/internal/one\"\n\nfunc main() { one.Run() }\n",
			"internal/one/one.go": "package one\n\nimport \"container/internal/lib\"\n\nfunc Run() { lib.Bug() }\n",
			"internal/lib/lib.go": "package lib\n\n" + bug,
		}, "", "."},
		{"a module in an internal directory", map[string]string{
			"go.mod": "module example.com/demo/internal/tools\n\ngo 1.24\n",
			"lib.go": "package lib\n\n" + bug,
		}, "", "."},
		{"a subdirectory of the module", map[string]string{
			"main.go":             "package main\n\nimport \"example.com/demo/internal/lib\"\n\nfunc main() { lib.Bug() }\n",
			"internal/lib/lib.go": "package lib\n\n" + bug,
		}, "", "internal/lib"},
		{"a link to the module", map[string]string{
			"a/go.mod":              "module example.com/demo\n\ngo 1.24\n",
			"a/main.go":             "package main\n\nimport \"example.com/demo/internal/lib\"\n\nfunc main() { lib.Bug() }\n",
			"a/internal/lib/lib.go": "package lib\n\n" + bug,
		}, "a", "link/internal/lib"},
		{"a link to a package", map[string]string{
			"a/go.mod":              "module example.com/demo\n\ngo 1.24\n",
			"a/main.go":             "package main\n\nimport \"example.com/demo/link\"\n\nfunc main() { b.Run() }\n",
			"a/internal/lib/lib.go": "package lib\n\n" + bug,
			"b/b.go":                "package b\n\nimport \"example.com/demo/internal/lib\"\n\nfunc Run() { lib.Bug() }\n",
		}, "../b", "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := clitest.WriteModule(t, tc.files)
			if tc.link != "" {
				at := filepath.Join(dir, "link")
				if strings.HasPrefix(tc.link, "..") {
					at = filepath.Join(dir, tc.dir, "link")
				}
				if err := os.Symlink(tc.link, at); err != nil {
					t.Skip(err)
				}
			}
			t.Setenv("PWD", filepath.Join(dir, tc.dir)) // the go command keeps a link of the working directory
			found := clitest.JSONReportIn(t, filepath.Join(dir, tc.dir), "--enable=all", "--confidence=unsupported", "./...").Findings
			found = slices.DeleteFunc(found, func(f report.Finding) bool { return f.Rule != report.RuleNilMapWrite })
			if len(found) != 1 || found[0].Confidence == report.ConfidenceUnsupported {
				t.Errorf("got %+v, want one finding with a call", found)
			}
		})
	}
}

// methodProgram has the same defect in many methods, whose text is BUG. A name with "Alone" at its end is for a method that code can call
// only with reflection: its type becomes an interface value, and no code uses the name. A name with "Dead" at its end is for a method that also
// reflection cannot find.
var methodProgram = map[string]string{
	"internal/lib/lib.go": `package lib

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"text/template"
)

// Store declares a method that no code calls.
type Store interface {
	Get()
	DeclaredAlone()
}

type DB struct{}

func (*DB) Get() { BUG }

func (*DB) DeclaredAlone() { BUG }

func (*DB) NotDeclaredAlone() { BUG }

func (*DB) TestedAlone() { BUG }

func (*DB) MethodValue() { BUG }

func (*DB) MethodExpression() { BUG }

func (*DB) ValueOfInterface() { BUG }

func (*DB) OtherPackage() { BUG }

func (*DB) OtherSystem() { BUG }

func (*DB) ServeHTTP(http.ResponseWriter, *http.Request) { BUG }

func (*DB) String() string { BUG; return "" }

func (*DB) Error() string { BUG; return "" }

func (*DB) Direct() { BUG }

func (*DB) Literal() { go func() { BUG }() }

func (*DB) LiteralAlone() { go func() { BUG }() }

type Base struct{}

func (Base) Promoted() { BUG }

func (Base) PromotedAlone() { BUG }

type Outer struct{ Base }

func (Outer) Get() {}

func (Outer) DeclaredAlone() {}

type List[T any] struct{}

func (*List[T]) Get() {}

func (*List[T]) DeclaredAlone() {}

func (*List[T]) InList() { BUG }

func (*List[T]) InListAlone() { BUG }

func Use(s Store) {
	s.Get()
	fmt.Println(s)
	template.Must(template.New("").Parse("{{.NotDeclaredAlone}}")).Execute(os.Stdout, s)
}

// Plain is an interface whose values do not come to other interfaces. The functions of package fmt only read a value.
type Plain interface {
	Name() string
	DeclaredDead()
}

type File struct{}

func (*File) Name() string { BUG; return "" }

func (*File) DeclaredDead() { BUG }

func (*File) NotDeclaredDead() { BUG }

func (*File) LiteralDead() { go func() { BUG }() }

func Show(p Plain) { fmt.Println(p.Name(), p) }

// Holder has a field that comes to a template.
type Holder struct{ Part Part }

type Part interface{ Size() int }

type Piece struct{}

func (Piece) Size() int { return 1 }

func (Piece) InHolderAlone() { BUG }

func Execute(h Holder) { h.Part.Size(); template.New("").Execute(os.Stdout, h) }

// Service has a field that is not exported, so a template cannot call the methods of its value. The embedded type gives its methods to Service.
type Service struct {
	engine
	hidden Hidden
	piece  *Private
}

type Hidden interface{ Size() int }

type engine struct{}

func (engine) InEmbeddedAlone() { BUG }

type Private struct{}

func (*Private) Size() int { return 1 }

func (*Private) InPrivateDead() { BUG }

func Run(s Service) { s.hidden.Size(); s.piece.Size(); template.New("").Execute(os.Stdout, s) }

func NewService(p *Private) Service { return Service{hidden: p, piece: p} }

// Named has a method, but no code calls it.
type Named interface{ InOtherDead() }

// Other is a type that a file for a different system uses. The name of the constructor there does not show that reflection gets a value.
type Other struct{}

func NewOther() *Other { return new(Other) }

func (*Other) Used() { BUG }

func (*Other) InOtherDead() { BUG }

// Closer comes to an interface of a library.
type Closer struct{}

func (Closer) Close() error { return nil }

func (Closer) CloserAlone() { BUG }

func Close(c io.Closer) { c.Close() }
`,
	"internal/lib/lib_test.go":  "package lib\n\nimport \"testing\"\n\nfunc Test(t *testing.T) { new(DB).TestedAlone() }\n",
	"internal/other/windows.go": "//go:build windows\n\npackage other\n\nimport \"example.com/demo/internal/lib\"\n\nfunc init() { new(lib.DB).OtherSystem(); lib.NewOther().Used() }\n",
	"public/public.go":          "package public\n\nimport \"os\"\n\ntype T struct{}\n\nfunc (T) Exported() { BUG }\n\nvar _ any = T{}\n",
	"main.go": `package main

import (
	"example.com/demo/internal/lib"
	_ "example.com/demo/public"
)

func main() {
	db := new(lib.DB)
	lib.Use(db)
	db.Direct()
	db.Literal()
	value := db.MethodValue
	value()
	expression := (*lib.DB).MethodExpression
	expression(db)
	var x interface{ ValueOfInterface() } = db
	value = x.ValueOfInterface
	value()
	var y interface{ OtherPackage() } = db
	y.OtherPackage()
	var outer lib.Outer
	lib.Use(outer)
	outer.Promoted()
	list := new(lib.List[int])
	lib.Use(list)
	list.InList()
	lib.Show(new(lib.File))
	lib.Execute(lib.Holder{Part: lib.Piece{}})
	lib.Close(lib.Closer{})
	lib.Run(lib.NewService(new(lib.Private)))
	new(lib.Other).Used()
	var other lib.Named = lib.NewOther()
	println(other)
}
`,
}

// TestMethodWithoutCall tests that a defect has no proof if only reflection can call its method. The finding stays, but not in a usual report
// if no code can call the method.
func TestMethodWithoutCall(t *testing.T) {
	t.Parallel()
	files, bugs := make(map[string]string), 0
	for name, code := range methodProgram {
		files[name] = strings.ReplaceAll(code, "BUG", `if f, err := os.Open("a"); err == nil { println(f.Name()) }`)
		bugs += strings.Count(code, "BUG")
	}
	dir := clitest.WriteModule(t, files)
	for _, args := range [][]string{{"./..."}, {"--include-tests", "./..."}} {
		found := 0
		for _, f := range clitest.JSONReportIn(t, dir, append([]string{"--enable=all", "--confidence=unsupported"}, args...)...).Findings {
			if f.Rule != report.RuleResourceLeak {
				continue
			}
			found++
			method, _, _ := strings.Cut(f.Symbol, "$")
			alone := strings.HasSuffix(method, "Alone") && !(len(args) > 1 && strings.HasSuffix(method, "TestedAlone"))
			if dead := strings.HasSuffix(method, "Dead"); dead != (f.Confidence == report.ConfidenceUnsupported) {
				t.Errorf("%v: %s: %s is %s", args, f.File, f.Symbol, f.Confidence)
			} else if dead {
				continue
			}
			if got := slices.Contains(f.Assumptions, "Some code calls this method; gotcha found no call."); got != alone || (f.Confidence == report.ConfidenceProven) == alone {
				t.Errorf("%v: %s: %s is %s with %q", args, f.File, f.Symbol, f.Confidence, f.Assumptions)
			}
		}
		if found != bugs {
			t.Errorf("%v: %d findings, want %d", args, found, bugs)
		}
	}
}

// TestMethodCalledByBroken tests that a method keeps its finding if a package with errors calls it through an interface of a different package.
// The package with errors does not import the package of the type.
func TestMethodCalledByBroken(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"internal/api/api.go":       "package api\n\ntype Runner interface{ Stop() }\n\nvar Current Runner\n",
		"internal/impl/impl.go":     "package impl\n\ntype T struct{}\n\nfunc (T) Stop() " + nilMapBug,
		"internal/broken/broken.go": "package broken\n\nimport \"example.com/demo/internal/api\"\n\nfunc Start() { api.Current.Stop(); undefined() }\n",
		"main.go":                   "package main\n\nimport (\n\t\"example.com/demo/internal/api\"\n\t\"example.com/demo/internal/impl\"\n)\n\nfunc main() { api.Current = impl.T{} }\n",
	}
	if got := nilMapWrites(t, files, true); !slices.Equal(got, []string{"Stop"}) {
		t.Errorf("findings in %v, want one in Stop", got)
	}
}

// TestUncalledStarter tests that a race needs a call of a function that starts its runs. The code of the race itself has a call, or other
// modules can call it.
func TestUncalledStarter(t *testing.T) {
	t.Parallel()
	const lib = `package lib

import "net/http"

type state struct{ last string }

var latest state

func Handle(w http.ResponseWriter, r *http.Request) { latest.last = r.URL.Path }

func Write(p *int) { *p = 1 }

func routes() {
	http.HandleFunc("/", Handle)
	http.ListenAndServe(":80", nil)
}

func start(p *int) int {
	go Write(p)
	return *p
}

func Client() int { return 1 }
`
	for _, tc := range []struct {
		name, code string
		races      []string // the rules with a visible finding
	}{
		{"no call", "", nil},
		{"calls in a function main without a command", "func main() { routes(); start(new(int)) }\n", nil},
		{"calls in a function with a name like init", "func initAll() { routes(); start(new(int)) }\n", nil},
		{"calls in init", "func init() { go routes(); start(new(int)) }\n", []string{report.RuleGoroutineRace, report.RuleGoroutineRace, report.RuleRequestRace}},
		{"calls for other modules", "func Run() { start(new(int)); routes() }\n", []string{report.RuleGoroutineRace, report.RuleGoroutineRace, report.RuleRequestRace}},
		{"a second start with a call", "func Run() { http.HandleFunc(\"/run\", Handle) }\n\nfunc Again(p *int) int { go Write(p); return *p }\n",
			[]string{report.RuleGoroutineRace, report.RuleGoroutineRace, report.RuleRequestRace}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{
				"lib/lib.go": lib + "\n" + tc.code,
				"main.go":    "package main\n\nimport \"example.com/demo/lib\"\n\nfunc main() { println(lib.Client()) }\n",
			})
			var races []string
			for _, f := range clitest.JSONReportIn(t, dir, "./...").Findings {
				if f.Rule == report.RuleGoroutineRace || f.Rule == report.RuleRequestRace {
					races = append(races, f.Rule)
				}
			}
			slices.Sort(races)
			if !slices.Equal(races, tc.races) {
				t.Errorf("got the races %v, want %v", races, tc.races)
			}
		})
	}
}
