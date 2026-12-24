package leaks

import (
	"go/token"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// opensPath matches the functions whose first argument is the path of a file.
	opensPath = regexp.MustCompile(`^(os\.(Chdir|Chmod|Create|Lstat|Mkdir|MkdirAll|Open|OpenFile|ReadDir|ReadFile|Remove|RemoveAll|Rename|Stat|WriteFile)|io/ioutil\.(ReadDir|ReadFile|WriteFile)|path/filepath\.(Walk|WalkDir|Glob))$`)
	// homePath matches a path that only a shell can expand.
	homePath = regexp.MustCompile(`^(~|\$HOME|\$\{HOME\})/`)
	// shellOperator matches an argument that has a meaning only for a shell.
	shellOperator = regexp.MustCompile(`^(&&|\|\||\||2>&1|&>|[12]?>>?|[12&]?>>? ?/dev/null)$`)
	// readsSyntax matches the programs that interpret such an argument, or run a shell with it.
	readsSyntax = regexp.MustCompile(`(^|/)(\w*sh|adb|awk|cmd|cmd\.exe|docker|dpkg|echo|env|e?grep|expr|find|kubectl|lxc|nsenter|parallel|podman|powershell(\.exe)?|printf|rg|script|sed|ssh|su|sudo|test|tmux|tr|wsl(\.exe)?|xargs|\[)$`)
	// commandWord matches the name of a program.
	commandWord = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
)

// checkShellSyntax reports a text that only a shell understands, in a call that does not use a shell:
//
//	os.Open("~/.config/app.json")               // a directory with the name "~"
//	exec.Command("ps", "aux", "|", "grep", "x") // ps gets the argument "|"
func (c *checker) checkShellSyntax() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		switch {
		case opensPath.MatchString(name):
			if path := c.textStart(call.Call.Args[0]); homePath.MatchString(path) {
				c.reportShellSyntax(fn, call, path, "the package os does not replace it with the home directory, so the call uses a directory with this name below the current one; use os.UserHomeDir")
			}
		case name == "os/exec.Command" || name == "os/exec.CommandContext":
			if text := c.shellArgument(argsOf(&call.Call)); text != "" {
				c.reportShellSyntax(fn, call, text, "exec.Command does not use a shell, so the program gets this text as an argument without a change")
			}
		}
	})
}

// shellArgument returns the argument of a command that only a shell understands, or "".
func (c *checker) shellArgument(args []ssa.Value) string {
	if len(args) > 0 && typeName(args[0].Type()) == "context.Context" {
		args = args[1:]
	}
	if len(args) == 0 {
		return ""
	}
	program, ok := stringConst(args[0])
	if !ok || readsSyntax.MatchString(program) {
		return ""
	}
	if homePath.MatchString(program) {
		return program
	}
	args = args[1:]
	runsShell := slices.ContainsFunc(args, func(arg ssa.Value) bool {
		text, _ := stringConst(arg)
		return text == "-c" || readsSyntax.MatchString(text)
	})
	for i, arg := range args {
		text := c.textStart(arg)
		if homePath.MatchString(text) && !runsShell {
			return text
		}
		if !shellOperator.MatchString(text) || i == 0 && text != "|" && text != "&&" {
			continue
		}
		// An option such as -F or --delimiter can have the argument "|".
		if before := c.textStart(args[max(i-1, 0)]); i > 0 && (strings.HasPrefix(before, "--") || len(before) == 2 && before[0] == '-') {
			continue
		}
		if strings.Contains(text, ">") {
			if !runsShell {
				return text
			}
		} else if i+1 < len(args) && commandWord.MatchString(c.textStart(args[i+1])) {
			return text
		}
	}
	return ""
}

// textStart returns the constant start of a text, also of a path that filepath.Join makes, and of the default value of a
// flag. It returns "" if the start is not constant.
func (c *checker) textStart(v ssa.Value) string {
	end := "" // of the first element of a path
	for range engine.MaxSteps {
		v = engine.Origin(v)
		if text, ok := stringConst(v); ok {
			return text + end
		}
		switch x := v.(type) {
		case *ssa.BinOp:
			if x.Op != token.ADD {
				return ""
			}
			v = x.X
		case *ssa.UnOp:
			made := c.flagOf(x)
			if made == nil || len(made.Call.Args) < 2 || c.changesFlag(made) {
				return ""
			}
			v = made.Call.Args[1]
		case *ssa.Call:
			callee := calleeOf(&x.Call)
			if callee == nil {
				return ""
			}
			switch callee.FullName() {
			case "path.Join", "path/filepath.Join":
				args := argsOf(&x.Call)
				if len(args) < 2 {
					return ""
				}
				v, end = args[0], "/"
			case "path/filepath.Clean", "path/filepath.Dir", "path/filepath.FromSlash", "strings.TrimSpace", "fmt.Sprintf":
				v = x.Call.Args[0]
			default:
				return ""
			}
		default:
			return ""
		}
	}
	return ""
}

// changesFlag reports whether the package can give the flag a different value, for example a path with the home directory.
func (c *checker) changesFlag(flag *ssa.Call) bool {
	changes := func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Store:
			return c.flagBehind(x.Addr) == flag
		case ssa.CallInstruction:
			return slices.ContainsFunc(x.Common().Args, func(arg ssa.Value) bool { return c.flagBehind(arg) == flag })
		}
		return false
	}
	return slices.ContainsFunc(c.prog.Funcs, func(fn *ssa.Function) bool {
		return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool { return slices.ContainsFunc(b.Instrs, changes) })
	})
}

func (c *checker) reportShellSyntax(fn *ssa.Function, call *ssa.Call, text, why string) {
	c.emit(fn, report.RuleShellSyntax, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"a call without a shell gets the syntax of a shell",
		"only a shell understands "+strconv.Quote(text)+"; "+why,
		[]report.Evidence{{Pos: call.Pos(), Label: "no shell reads the text here", Kind: report.StepConflict}})
}
