package leaks

import (
	"go/token"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// opensPath matches the functions whose first argument is the path of a file.
	opensPath = newFuncSet(map[string]string{
		"os": "Chdir Chmod Create Lstat Mkdir MkdirAll Open OpenFile ReadDir ReadFile Remove RemoveAll Rename Stat " +
			"WriteFile",
		"io/ioutil":     "ReadDir ReadFile WriteFile",
		"path/filepath": "Walk WalkDir Glob",
	})
	// homePath matches a path that only a shell can expand.
	homePath = nameWords{matchCase: true, starts: words("~/ $HOME/ ${HOME}/")}
	// shellOperators has the arguments that have a meaning only for a shell.
	shellOperators = words("&& || | 2>&1 &> > >> 1> 1>> 2> 2>>")
	// syntaxReaders has programs that interpret such an argument, or run a shell with it.
	syntaxReaders = words("adb awk cmd cmd.exe docker dpkg echo env grep egrep expr find kubectl lxc nsenter parallel podman " +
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
	return slices.Contains(syntaxReaders, name) || strings.HasSuffix(name, "sh") && madeOf(name, wordBytes)
}

// isCommandWord reports whether text is probably the name of a program.
func isCommandWord(text string) bool {
	return madeOf(text, lowerLetters+digits+"_-") && isLower(text[0])
}

// checkShellSyntax reports a text that only a shell understands, in a call that does not use a shell:
//
//	os.Open("~/.config/app.json")               // a directory with the name "~"
//	exec.Command("ps", "aux", "|", "grep", "x") // ps gets the argument "|"
func (c *checker) checkShellSyntax() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		switch {
		case opensPath.has(name):
			if path := c.textStart(call.Call.Args[0]); homePath.matches(path) {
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
	if len(args) > 0 && typeIs(args[0].Type(), "context.Context") {
		args = args[1:]
	}
	if len(args) == 0 {
		return ""
	}
	program, ok := stringConst(args[0])
	if !ok || readsSyntax(program) {
		return ""
	}
	if homePath.matches(program) {
		return program
	}
	args = args[1:]
	runsShell := slices.ContainsFunc(args, func(arg ssa.Value) bool {
		text, _ := stringConst(arg)
		return text == "-c" || readsSyntax(text)
	})
	for i, arg := range args {
		text := c.textStart(arg)
		if homePath.matches(text) && !runsShell {
			return text
		}
		if !isShellOperator(text) || i == 0 && text != "|" && text != "&&" {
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
		} else if i+1 < len(args) && isCommandWord(c.textStart(args[i+1])) {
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
func (c *checker) changesFlag(flag *ssa.Call) bool {
	if c.changedFlags == nil {
		c.changedFlags = make(map[*ssa.Call]bool)
		for _, fn := range c.prog.Funcs {
			anyInstr(fn, func(instr ssa.Instruction) bool {
				switch x := instr.(type) {
				case *ssa.Store:
					c.changedFlags[c.flagBehind(x.Addr)] = true
				case ssa.CallInstruction:
					for _, arg := range x.Common().Args {
						c.changedFlags[c.flagBehind(arg)] = true
					}
				}
				return false
			})
		}
	}
	return c.changedFlags[flag]
}

func (c *checker) reportShellSyntax(fn *ssa.Function, call *ssa.Call, text, why string) {
	c.emit(fn, report.RuleShellSyntax, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"a call without a shell gets the syntax of a shell",
		"only a shell understands "+strconv.Quote(text)+"; "+why,
		[]report.Evidence{{Pos: call.Pos(), Label: "no shell reads the text here", Kind: report.StepConflict}})
}
