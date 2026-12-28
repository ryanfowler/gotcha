package outcome

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// The doubt names the line of the condition, also if an earlier statement gives its value. The comment "here" marks this line.
func TestDoubtNamesTheCondition(t *testing.T) {
	t.Parallel()
	const start = `package p

func find(name string) (string, bool, error) { return name, name != "", nil }

func use(name string, list map[string]bool) error {
	text, ok, err := find(name)
	if err != nil {
		return err
	}
`
	for name, body := range map[string]string{
		"not":          "if !ok { // here\nprintln(text)\n}",
		"plain":        "if ok { // here\nprintln(text)\n}",
		"else":         "if ok { // here\nprintln(text)\n} else {\nprintln(name)\n}",
		"first part":   "if !ok || // here\ntext == name {\nprintln(text)\n}",
		"second part":  "if text == name &&\n!ok { // here\nprintln(text)\n}",
		"third part":   "if (text == name || name == \"a\") &&\n!ok { // here\nprintln(text)\n}",
		"in an if":     "if text == name {\nif !ok { // here\nprintln(text)\n}\n}",
		"before an if": "if !ok { // here\nif text == name {\nprintln(text)\n}\n}",
		"case":         "switch {\ncase text == name:\nprintln(name)\ncase !ok: // here\nprintln(text)\n}",
		"loop":         "for !ok { // here\nprintln(text)\n}",
		"lookup":       "_, known := list[name]\nprintln(name, ok)\nif !known { // here\nprintln(text)\n}",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			src := start + body + "\nreturn nil\n}\n"
			want := 0
			for i, line := range strings.Split(src, "\n") {
				if strings.Contains(line, "// here") {
					want = i + 1
				}
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "p.go", src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			pkg, _, err := ssautil.BuildPackage(&types.Config{}, fset, types.NewPackage("p", "p"), []*ast.File{file}, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range pkg.Func("use").Blocks {
				branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
				if !ok || branch.Cond.Pos().IsValid() {
					continue
				}
				if got := fset.Position(testOfBranch(branch).pos).Line; got != want {
					t.Errorf("the condition is at line %d, want %d:\n%s", got, want, src)
				}
				return
			}
			t.Error("no condition without a position")
		})
	}
}

// TestDoubtAboutNegation checks that the doubt is about the condition in the code. A branch does not have the negation of it.
func TestDoubtAboutNegation(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		code  string
		holds bool // the result of the condition in the code for which the marked code runs
	}{
		{"if s.on { mark() }", true},
		{"if !s.on { mark() }", true},
		{"if !(s.on) { return }; mark()", false},
		{"if s.on { return }; mark()", false},
		{"if s.n == 1 { mark() }", true},
		{"if !(s.n == 1) { mark() }", true},
		{"if !s.isOn() { mark() }", true},
		{"if !s.isOn() { return }; mark()", false},
		{"for !s.on { mark() }", true},
		{"switch { case !s.on: mark() }", true},
		{"off := !s.on; if off { mark() }", true},
		{"one := s.n == 1\nif !one { mark() }", false}, // the condition has the position of the comparison
	} {
		src := "package p\ntype state struct { on bool; n int }\nfunc (s *state) isOn() bool { return s.on }\nfunc mark() {}\nfunc use(s *state) {\n" + c.code + "\n}\n"
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "p.go", src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		pkg, _, err := ssautil.BuildPackage(&types.Config{}, fset, types.NewPackage("p", "p"), []*ast.File{file}, 0)
		if err != nil {
			t.Fatal(err)
		}
		engine.AnyInstr(pkg.Func("use"), func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if !ok || call.Call.StaticCallee() != pkg.Func("mark") {
				return false
			}
			engine.Conditions(call, func(branch *ssa.If, holds bool) {
				want := fmt.Sprintf("The condition at p.go:6 can be %t at this time.", c.holds)
				if got := Doubt(fset, &Open{Branch: branch, Holds: holds}); got != want {
					t.Errorf("%s: got %q, want %q", c.code, got, want)
				}
			})
			return true
		})
	}
}
