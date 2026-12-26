package reach

import "testing"

// TestCommands checks that a library for command lines runs the function of a command one time.
func TestCommands(t *testing.T) {
	libraries := map[string]string{
		"github.com/spf13/cobra/cobra.go": `package cobra

type Command struct {
	Run    func(cmd *Command, args []string)
	RunE   func(cmd *Command, args []string) error
	Finish func()
}

func (c *Command) Execute() error { return c.RunE(c, nil) }
`,
		"github.com/peterbourgon/ff/v3/ffcli/ffcli.go": "package ffcli\n\ntype Command struct{ Exec func() error }\n",
		"github.com/alecthomas/kong/kong.go":           "package kong\n\nfunc Parse(v any) {}\n",
	}
	for _, tc := range []struct {
		name, code string
		want       bool // main.app is one object
	}{
		{"a function literal", `import "github.com/spf13/cobra"
func command() *cobra.Command {
	return &cobra.Command{RunE: func(cmd *cobra.Command, args []string) error { start(); return nil }}
}
func main() { command().Execute() }`, true},
		{"a function in a package variable", `import "github.com/spf13/cobra"
var command = &cobra.Command{Run: run}
func run(cmd *cobra.Command, args []string) { start() }
func main() { command.Execute() }`, true},
		{"a method value", `import "github.com/spf13/cobra"
type options struct{}
func (o *options) run(cmd *cobra.Command, args []string) { start() }
func main() { o := &options{}; c := &cobra.Command{Run: o.run}; c.Execute() }`, true},
		{"a version in the path", `import "github.com/peterbourgon/ff/v3/ffcli"
var command = ffcli.Command{Exec: func() error { start(); return nil }}
func main() {}`, true},
		{"a method that kong finds", `import "github.com/alecthomas/kong"
type serve struct{}
func (*serve) Run() error { start(); return nil }
func main() { kong.Parse(&struct{ Serve serve }{}) }`, true},
		{"another field", `import "github.com/spf13/cobra"
var command = &cobra.Command{Finish: func() { start() }}
func main() { command.Execute() }`, false},
		{"two commands", `import "github.com/spf13/cobra"
var first, second = &cobra.Command{Run: run}, &cobra.Command{Run: run}
func run(cmd *cobra.Command, args []string) { start() }
func main() { first.Execute(); second.Execute() }`, false},
		{"a call of the function", `import "github.com/spf13/cobra"
var command = &cobra.Command{Run: run}
func run(cmd *cobra.Command, args []string) { start() }
func main() { run(nil, nil); command.Execute() }`, false},
		{"another value", `import "github.com/spf13/cobra"
var command = &cobra.Command{Run: run}
var again = run
func run(cmd *cobra.Command, args []string) { start() }
func main() { command.Execute() }`, false},
		{"a loop in the command", `import "github.com/spf13/cobra"
var command = &cobra.Command{Run: func(cmd *cobra.Command, args []string) { for range 2 { start() } }}
func main() { command.Execute() }`, false},
		{"a method Run without kong", `type serve struct{}
func (*serve) Run() error { start(); return nil }
func main() { go (&serve{}).Run(); go (&serve{}).Run() }`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"main/main.go": "package main\n\n" + tc.code + "\n",
				"main/app.go": "package main\n\ntype app struct{ n int }\n\nvar current *app\n\nfunc start() { current = &app{} }\n"}
			for name, code := range libraries {
				files[name] = code
			}
			if got := Join([]*Summary{analyzeSummary(t, files, "main")}).oneObject("main.app"); got != tc.want {
				t.Errorf("one object is %v, want %v", got, tc.want)
			}
		})
	}
}
