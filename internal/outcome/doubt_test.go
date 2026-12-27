package outcome

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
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
				if got := fset.Position(posOfTest(branch)).Line; got != want {
					t.Errorf("the condition is at line %d, want %d:\n%s", got, want, src)
				}
				return
			}
			t.Error("no condition without a position")
		})
	}
}
