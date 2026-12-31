package integration

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

const nilMapBug = "{ var m map[int]int; m[1] = 1 }\n"

// nilMapWrites returns the functions of the module files in which the report has a finding of nil-map-write. broken tells whether a package
// of the module has errors.
func nilMapWrites(t *testing.T, files map[string]string, broken bool, args ...string) []string {
	t.Helper()
	rep := clitest.JSONReportIn(t, clitest.WriteModule(t, files), append(args, "--enable=all", "./...")...)
	if got := len(rep.Missing) > 0; got != broken {
		t.Fatalf("missing packages %v, want some: %t", rep.Missing, broken)
	}
	var names []string
	for _, f := range rep.Findings {
		if f.Rule == report.RuleNilMapWrite {
			names = append(names, f.Symbol[strings.LastIndex(f.Symbol, ".")+1:])
		}
	}
	slices.Sort(names)
	return names
}

// TestHelperOfTests tests that a file with a type for tests is test code, and that a file which uses other parts of package testing is not.
func TestHelperOfTests(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, code string
		command    string // the code in main
		isTestCode bool
	}{
		{"testing.T", "func Bug(t *testing.T) " + nilMapBug, "", true},
		{"testing.TB in a field", "type Server struct{ t testing.TB }\n\nfunc (Server) Bug() " + nilMapBug, "", true},
		{"testing.B", "func Setup(b *testing.B) {}\n\nfunc Bug() " + nilMapBug, "", true},
		{"testing.M", "func Main(m *testing.M) {}\n\nfunc Bug() " + nilMapBug, "", true},
		{"testing.Testing", "func Bug() { if testing.Testing() { return }; var m map[int]int; m[1] = 1 }", "", false},
		{"testing.Short", "var short = testing.Short\n\nfunc Bug() " + nilMapBug, "", false},
		{"testing.AllocsPerRun", "var N = testing.AllocsPerRun\n\nfunc Bug() " + nilMapBug, "", false},
		{"testing.Benchmark", "func Speed() { testing.Benchmark(func(b *testing.B) { for b.Loop() {} }) }\n\nfunc Bug() " + nilMapBug, "", false},
		{"the value of a variable", "func Setup(t *testing.T) {}\n\nvar N = func() int { var m map[int]int; m[1] = 1; return 0 }()", "", false},
		{"a command uses the function", "func Setup(t *testing.T) {}\n\nfunc Bug() " + nilMapBug, "lib.Bug()", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files := map[string]string{
				"lib/lib.go": "package lib\n\nimport \"testing\"\n\n" + tc.code,
				"main.go":    "package main\n\nimport \"example.com/demo/lib\"\n\nvar _ = lib.Used\n\nfunc main() { " + tc.command + " }\n",
				"lib/use.go": "package lib\n\nfunc Used() {}\n",
			}
			if got := len(nilMapWrites(t, files, false)) == 0; got != tc.isTestCode {
				t.Errorf("no finding: %t, want %t", got, tc.isTestCode)
			}
			if len(nilMapWrites(t, files, false, "--include-tests")) != 1 {
				t.Error("no finding with --include-tests")
			}
		})
	}
	t.Run("package main", func(t *testing.T) {
		t.Parallel()
		files := map[string]string{"main.go": "package main\n\nimport \"testing\"\n\nfunc check(t *testing.T) {}\n\nfunc main() " + nilMapBug}
		if got := nilMapWrites(t, files, false); len(got) != 1 {
			t.Errorf("findings in %v, want one in main", got)
		}
	})
}

// TestHelperOfLibrary tests that the findings in a file for tests stay if the program has no command, which can show what production code uses.
func TestHelperOfLibrary(t *testing.T) {
	t.Parallel()
	files := map[string]string{"lib.go": "package lib\n\nimport \"testing\"\n\nfunc Setup(t testing.TB) {}\n\nfunc Bug() " + nilMapBug}
	if got := nilMapWrites(t, files, false); !slices.Equal(got, []string{"Bug"}) {
		t.Errorf("findings in %v, want one in Bug", got)
	}
}

// TestHelperOfBroken tests that a function in a file for tests keeps its finding if a command with errors uses it.
func TestHelperOfBroken(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"lib/lib.go": "package lib\n\nimport \"testing\"\n\nfunc Setup(t *testing.T) " + nilMapBug + "\nfunc Bug() " + nilMapBug,
		"main.go":    "package main\n\nimport \"example.com/demo/lib\"\n\nfunc main() { lib.Bug(); undefined() }\n",
		"b/main.go":  "package main\n\nfunc main() {}\n",
	}
	if got, want := nilMapWrites(t, files, true), []string{"Bug"}; !slices.Equal(got, want) {
		t.Errorf("findings in %v, want %v", got, want)
	}
}

// TestUncalledWithOtherNames tests that the names in a package with errors count only for the packages that it can use. A method that it can
// call through an interface, or find with reflection, needs no import.
func TestUncalledWithOtherNames(t *testing.T) {
	t.Parallel()
	const method = "type T struct{}\n\nfunc (T) Run() { bug%s() }\n\nfunc bug%[1]s() " + nilMapBug
	files := map[string]string{
		"internal/other/other.go":   fmt.Sprintf("package other\n\n"+method, "Other"),
		"internal/used/used.go":     fmt.Sprintf("package used\n\n"+method, "Used"),
		"internal/hidden/hidden.go": "package hidden\n\nimport \"example.com/demo/internal/used\"\n\nvar V used.T\n",
		"internal/linked/linked.go": "package linked\n\nfunc Linked() " + nilMapBug,
		"internal/shown/shown.go":   "package shown\n\ntype R struct{}\n\nfunc (*R) Show() string { var m map[int]int; m[1] = 1; return \"\" }\n",
		"internal/iface/iface.go": "package iface\n\nimport \"example.com/demo/internal/shown\"\n\n" +
			"type Runner interface {\n\tExecute()\n\tGet() *shown.R\n}\n\nvar all []Runner\n\n" +
			"func Register(r Runner) { all = append(all, r) }\n\nfunc All() []Runner { return all }\n",
		"internal/given/given.go": "package given\n\nimport \"example.com/demo/internal/shown\"\n\ntype T struct{}\n\n" +
			"func (T) Execute() " + nilMapBug + "\nfunc (T) Get() *shown.R { return new(shown.R) }\n",
		"internal/broken/broken.go": "package broken\n\nimport (\n\t\"io\"\n\t\"text/template\"\n\n\t\"example.com/demo/internal/hidden\"\n\t\"example.com/demo/internal/iface\"\n)\n\n" +
			"func Start(t *template.Template) {\n\thidden.V.Run()\n\tfor _, r := range iface.All() {\n\t\tr.Execute()\n\t\tt.ExecuteTemplate(io.Discard, \"\", r.Get())\n\t}\n\tundefined()\n}\n",
		"internal/broken/link.go": "package broken\n\nimport _ \"unsafe\"\n\n//go:linkname linked example.com/demo/internal/linked.Linked\nfunc linked()\n",
		"main.go": "package main\n\nimport (\n\t\"example.com/demo/internal/given\"\n\t\"example.com/demo/internal/iface\"\n\t_ \"example.com/demo/internal/other\"\n)\n\n" +
			"func main() { iface.Register(given.T{}) }\n",
	}
	if got, want := nilMapWrites(t, files, true), []string{"Execute", "Linked", "Show", "bugUsed"}; !slices.Equal(got, want) {
		t.Errorf("findings in %v, want %v", got, want)
	}
}

// TestUncalledWithErrors tests that a package with errors counts as code whose names gotcha knows, but not what they do.
func TestUncalledWithErrors(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"internal/lib/lib.go": "package lib\n\n" +
			"func NoCall() " + nilMapBug +
			"func OfBroken() " + nilMapBug +
			"func Of() { indirect() }\n\nfunc indirect() " + nilMapBug +
			"func OfMain() " + nilMapBug +
			"type T struct{}\n\nfunc New() T { return T{} }\n\nfunc (T) Method() " + nilMapBug +
			"func (T) String() string { var m map[int]int; m[1] = 1; return \"\" }\n",
		"broken/broken.go": "package broken\n\nimport (\n\t\"fmt\"\n\n\t\"example.com/demo/internal/lib\"\n)\n\n" +
			"func Run() { lib.OfBroken(); lib.Of(); lib.New().Method(); fmt.Println(lib.New()); undefined() }\n",
		"main.go": "package main\n\nimport \"example.com/demo/internal/lib\"\n\nfunc main() { lib.OfMain() }\n",
	}
	if got, want := nilMapWrites(t, files, true), []string{"Method", "OfBroken", "OfMain", "String", "indirect"}; !slices.Equal(got, want) {
		t.Errorf("findings in %v, want %v", got, want)
	}
}
