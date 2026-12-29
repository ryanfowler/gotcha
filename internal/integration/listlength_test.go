package integration

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestLengthOfList checks that a default run reports a wrong constant index only if the code shows a source that can give a list with
// such a length.
func TestLengthOfList(t *testing.T) {
	const use = "\n\nfunc last(list []string) string {\n\tif len(list) < 2 {\n\t\treturn \"\"\n\t}\n\treturn list[2]\n}\n"
	const command = `

type command struct {
	Name string
	Args func(name string, args []string) error
	Run  func(name string, args []string)
	Help func()
}

func (c *command) execute(args []string) {
	if c.Args == nil || c.Args(c.Name, args) == nil {
		c.Run(c.Name, args)
	}
}
`
	run := func(fields string) string {
		return "func main() {\n\tc := &command{Name: \"a\", " + fields + "Run: func(name string, args []string) {\n\t\tif len(args) > 0 {\n\t\t\tprintln(args[1])\n\t\t}\n\t}}\n\tc.execute(os.Args)\n}" + command
	}
	direct := func(list string) string { return "func main() { println(last(" + list + ")) }" + use }
	for _, tc := range []struct {
		name, code string
		supported  bool
	}{
		{"a text in parts", direct(`strings.Split(os.Getenv("A"), ".")`), true},
		{"the arguments of the program", direct("os.Args[1:]"), true},
		{"a short list", direct(`[]string{"a", "b"}`), true},
		{"a long list", direct(`[]string{"a", "b", "c"}`), false},
		{"a field", "type config struct{ names []string }\n\nfunc main() { println(last((&config{}).names)) }" + use, false},
		{"a function that gives parts", "func parts() []string { return strings.Fields(os.Getenv(\"A\")) }\n\n" + direct("parts()"), true},
		{"a list that the code makes", "func names() (list []string) {\n\tfor _, e := range os.Environ() {\n\t\tlist = append(list, e)\n\t}\n\treturn list\n}\n\n" + direct("names()"), true},
		{"an unknown function", "var names func() []string\n\n" + direct("names()"), false},
		{"a callback", run(""), true},
		{"a callback with a different function", run("Help: func() {}, "), true},
		{"a callback after a check", run("Args: func(name string, args []string) error {\n\t\tif len(args) == 1 {\n\t\t\treturn os.ErrInvalid\n\t\t}\n\t\treturn nil\n\t}, "), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clitest.Module(t, map[string]string{"main.go": "package main\n\nimport (\n\t\"os\"\n\t\"strings\"\n)\n\nvar _ = strings.Split\nvar _ = os.Args\n\n" + tc.code})
			count := func(args ...string) (n int) {
				for _, f := range clitest.JSONReport(t, append(args, "./...")...).Findings {
					if f.Rule == report.RuleIndexPastCheck {
						n++
					}
				}
				return n
			}
			if n := count(); (n == 1) != tc.supported {
				t.Errorf("a default run gives %d findings", n)
			}
			if n := count("--confidence=unsupported"); n != 1 {
				t.Errorf("%d findings with the unsupported ones", n)
			}
		})
	}
}
