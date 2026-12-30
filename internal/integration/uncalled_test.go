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
// "no" is for no code, "unboxed" is for no code, but other code names the type, "unmade" is for a method of a type without objects, and "test"
// is for code in tests only.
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

type Unmade struct{ n int }

func (x *Unmade) UnmadeInCalledCode() { x.n++; BUG }

func (x *Unmade) UnmadeInLiteral() { x.n++; func() { BUG }() }

func (x *Unmade) WithNilVariable() { BUG }

func (x *Unmade) WithNilConstant() { BUG }

func (x *Unmade) WithNilResult() { BUG }

func (x *Unmade) UsesFieldLater() { BUG; x.n++ }

func NoMaker() *Unmade { return &Unmade{} }

type Holder struct {
	Unmade    *Unmade
	Decoded   *Decoded
	Prototype *Prototype
	Made      *Made
	OtherFile *OtherFile
	Argument  *Argument
}

type Decoded struct{ n int }

func (x *Decoded) InDecoded() { x.n++; BUG }

type Prototype struct{ n int }

func (x *Prototype) InPrototype() { x.n++; BUG }

type Made struct{ n int }

func (x *Made) MadeByGeneric() { x.n++; BUG }

func Make[T any]() *T { return new(T) }

type OtherFile struct{ n int }

func (x *OtherFile) MadeInOtherFile() { x.n++; BUG }

type Argument struct{ n int }

func (x *Argument) MadeInList() { x.n++; BUG }

type Old struct{ n int }

type Converted Old

func (x *Converted) AfterConversion() { x.n++; BUG }

type Zero struct{ n int }

func (x *Zero) InLocalVariable() { x.n++; BUG }

type Inner struct{ n int }

func (x *Inner) InStruct() { x.n++; BUG }

var Global Outer

type Outer struct{ In Inner2 }

type Inner2 struct{ n int }

func (x *Inner2) InGlobal() { x.n++; BUG }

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

func noUnmade() *lib.Unmade { return nil }

type helper struct{ n int }

func (*helper) InOwnPackage() { BUG }

func register(prototype interface{ InPrototype() }) {}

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
	var decoded struct{ Holder *struct{ Decoded *lib.Decoded } }
	json.Unmarshal(nil, &decoded)
	var h lib.Holder
	h.Unmade.UnmadeInCalledCode()
	h.Unmade.UnmadeInLiteral()
	h.Unmade.UsesFieldLater()
	var unmade *lib.Unmade
	unmade.WithNilVariable()
	(*lib.Unmade)(nil).WithNilConstant()
	noUnmade().WithNilResult()
	var own *helper
	own.InOwnPackage()
	h.Decoded.InDecoded()
	register((*lib.Prototype)(nil))
	h.Prototype.InPrototype()
	maker := lib.Make[lib.Made]
	h.Made = maker()
	h.Made.MadeByGeneric()
	h.OtherFile.MadeInOtherFile()
	h.Argument = &make([]lib.Argument, 1)[0]
	h.Argument.MadeInList()
	(*lib.Converted)(new(lib.Old)).AfterConversion()
	var zero lib.Zero
	zero.InLocalVariable()
	outer := struct{ In lib.Inner }{}
	outer.In.InStruct()
	lib.Global.In.InGlobal()
	for range (lib.Seq{}).All {
	}
}
`,
	"main_windows.go": "package main\n\nimport \"example.com/demo/internal/lib\"\n\nfunc init() { lib.OtherSystem(); noCall(); _ = lib.OtherFile{} }\n\nfunc noCall() {}\n",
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
		{"the program", []string{"./..."}, "", []string{"no", "unboxed", "unmade", "test"}},
		{"one package", []string{"./internal/lib"}, "internal/lib/", []string{"no", "test"}},
		{"with tests", []string{"--include-tests", "./..."}, "", []string{"no", "unboxed", "unmade"}},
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
