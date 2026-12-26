package misuse

import (
	"go/token"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// opensPath matches the functions whose first argument is the path of a file.
	opensPath = engine.NewFuncSet(map[string]string{
		"os": "Chdir Chmod Create Lstat Mkdir MkdirAll Open OpenFile ReadDir ReadFile Remove RemoveAll Rename Stat " +
			"WriteFile",
		"io/ioutil":     "ReadDir ReadFile WriteFile",
		"path/filepath": "Walk WalkDir Glob",
	})
	// homePath matches a path that only a shell can expand.
	homePath = inspect.NameWords{MatchCase: true, Starts: inspect.Words("~/ $HOME/ ${HOME}/")}
	// shellOperators has the arguments that have a meaning only for a shell.
	shellOperators = inspect.Words("&& || | 2>&1 &> > >> 1> 1>> 2> 2>>")
	// syntaxReaders has programs that interpret such an argument, or run a shell with it.
	syntaxReaders = inspect.Words("adb awk cmd cmd.exe docker dpkg echo env grep egrep expr find kubectl lxc nsenter parallel podman " +
		"powershell powershell.exe printf rg script sed su sudo test tmux tr wsl wsl.exe xargs [")
)

// isShellOperator reports whether text has a meaning only for a shell, such as | or 2>/dev/null.
func isShellOperator(text string) bool {
	operator, silent := strings.CutSuffix(text, "/dev/null")
	if !silent {
		return slices.Contains(shellOperators, text)
	}
	operator = strings.TrimSuffix(operator, " ")
	return strings.HasSuffix(operator, ">") && (operator == "&>>" || slices.Contains(shellOperators, operator))
}

// readsSyntax reports whether program interprets the arguments of a shell, or is a shell. program can be a path.
func readsSyntax(program string) bool {
	name := program[strings.LastIndexByte(program, '/')+1:]
	return slices.Contains(syntaxReaders, name) || strings.HasSuffix(name, "sh") && inspect.MadeOf(name, inspect.WordBytes)
}

// isCommandWord reports whether text is probably the name of a program.
func isCommandWord(text string) bool {
	return inspect.MadeOf(text, inspect.LowerLetters+inspect.Digits+"_-") && inspect.IsLower(text[0])
}

var execCommands = engine.NewFuncSet(map[string]string{"os/exec": "Command CommandContext"})

// CheckShellSyntax reports a text that only a shell understands, in a call that does not use a shell:
//
//	os.Open("~/.config/app.json")               // a directory with the name "~"
//	exec.Command("ps", "aux", "|", "grep", "x") // ps gets the argument "|"
func CheckShellSyntax(c *inspect.Checker) {
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, name string) {
		switch {
		case opensPath.Has(name):
			if path := textStart(c, call.Call.Args[0]); homePath.Matches(path) {
				reportShellSyntax(c, fn, call, path, "the package os does not replace it with the home directory, so the call uses a directory with this name below the current one; use os.UserHomeDir")
			}
		case name == "os/exec.Command" || name == "os/exec.CommandContext":
			if text := shellArgument(c, inspect.ArgsOf(&call.Call)); text != "" {
				reportShellSyntax(c, fn, call, text, "exec.Command does not use a shell, so the program gets this text as an argument without a change")
			}
		}
	}, opensPath, execCommands)
}

// shellArgument returns the argument of a command that only a shell understands, or "".
func shellArgument(c *inspect.Checker, args []ssa.Value) string {
	if len(args) > 0 && inspect.TypeIs(args[0].Type(), "context.Context") {
		args = args[1:]
	}
	if len(args) == 0 {
		return ""
	}
	program, ok := inspect.StringConst(args[0])
	if !ok || readsSyntax(program) {
		return ""
	}
	if homePath.Matches(program) {
		return program
	}
	args = args[1:]
	runsShell := slices.ContainsFunc(args, func(arg ssa.Value) bool {
		text, _ := inspect.StringConst(arg)
		return text == "-c" || readsSyntax(text)
	})
	for i, arg := range args {
		text := textStart(c, arg)
		if homePath.Matches(text) && !runsShell {
			return text
		}
		if !isShellOperator(text) || i == 0 && text != "|" && text != "&&" {
			continue
		}
		// An option such as -F or --delimiter can have the argument "|".
		if before := textStart(c, args[max(i-1, 0)]); i > 0 && (strings.HasPrefix(before, "--") || len(before) == 2 && before[0] == '-') {
			continue
		}
		if strings.Contains(text, ">") {
			if !runsShell {
				return text
			}
		} else if i+1 < len(args) && isCommandWord(textStart(c, args[i+1])) {
			return text
		}
	}
	return ""
}

// textStart returns the constant start of a text, also of a path that filepath.Join makes, and of the default value of a
// flag. It returns "" if the start is not constant.
func textStart(c *inspect.Checker, v ssa.Value) string {
	end := "" // of the first element of a path
	for range engine.MaxSteps {
		v = engine.Origin(v)
		if text, ok := inspect.StringConst(v); ok {
			return text + end
		}
		switch x := v.(type) {
		case *ssa.BinOp:
			if x.Op != token.ADD {
				return ""
			}
			v = x.X
		case *ssa.UnOp:
			made := flagOf(c, x)
			if made == nil || len(made.Call.Args) < 2 || changesFlag(c, made) {
				return ""
			}
			v = made.Call.Args[1]
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			if callee == nil {
				return ""
			}
			switch callee.FullName() {
			case "path.Join", "path/filepath.Join":
				args := inspect.ArgsOf(&x.Call)
				if len(args) < 2 {
					return ""
				}
				v, end = args[0], "/"
			case "path/filepath.Clean", "path/filepath.FromSlash", "strings.TrimSpace", "fmt.Sprintf":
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
func changesFlag(c *inspect.Checker, flag *ssa.Call) bool {
	return inspect.Memo(c, func() changedFlags { return findChangedFlags(c) })[flag]
}

// changedFlags holds the calls that make a flag whose value the package can change.
type changedFlags map[*ssa.Call]bool

func findChangedFlags(c *inspect.Checker) changedFlags {
	found := make(changedFlags)
	for _, fn := range c.Prog.Funcs {
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.Store:
				found[flagBehind(c, x.Addr)] = true
			case ssa.CallInstruction:
				for _, arg := range x.Common().Args {
					found[flagBehind(c, arg)] = true
				}
			}
			return false
		})
	}
	return found
}

func reportShellSyntax(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, text, why string) {
	c.Emit(fn, report.RuleShellSyntax, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"a call without a shell gets the syntax of a shell",
		"only a shell understands "+strconv.Quote(text)+"; "+why,
		[]report.Evidence{{Pos: call.Pos(), Label: "no shell reads the text here", Kind: report.StepConflict}})
}
