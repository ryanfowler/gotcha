package security

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	makesCommand   = inspect.NewFuncSet(map[string]string{"os/exec": "Command CommandContext"})
	unixShells     = inspect.Words("sh bash dash zsh ash ksh")
	windowsShells  = inspect.Words("cmd powershell pwsh")
	windowsOptions = inspect.Words("/c /k -c -command")
	// runsNext has the words of a script that run the program after them.
	runsNext = inspect.Words("exec sudo nohup setsid eval time env then do else")
)

// commandFlow follows a text of a request into a command for a shell.
var commandFlow = requestFlow{
	gives:  givesRequestText,
	builds: sqlFlow.builds,
	uses: func(_ *ssa.Call, name string) bool {
		return makesCommand.Has(name) || name == "errors.New"
	},
}

// CheckRequestCommands reports the commands for a shell that contain a text of a request:
//
//	exec.Command("sh", "-c", "ping -c 1 "+r.FormValue("host"))
//
// The rule is silent if the code possibly examines the text. It is also silent if the client selects the program,
// because the purpose of this code is to run each command.
func CheckRequestCommands(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !makesCommand.Has(name) {
			return
		}
		var script strings.Builder
		var sources []ssa.Value
		for _, part := range scriptOf(inspect.ArgsOf(&call.Call)) {
			script.WriteString(commandFlow.render(part, &sources, 0) + " ")
		}
		if len(sources) == 0 || selectsProgram(script.String()) {
			return
		}
		for _, source := range sources {
			if commandFlow.examines(source) {
				continue
			}
			c.Emit(fn, report.RuleRequestInCommand, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"a client can add a command to this shell command",
				"the command for the shell contains "+requestTextName(source)+", so a client can add a different command; start the program without a shell, and give the text as an argument",
				[]report.Evidence{
					{Pos: source.Pos(), Label: "the text of the request comes from here"},
					{Pos: call.Pos(), Label: "the shell interprets the text here", Kind: report.StepConflict},
				})
			return
		}
	})
}

// scriptOf returns the arguments of exec.Command that a shell interprets as its script.
func scriptOf(args []ssa.Value) []ssa.Value {
	for i, arg := range args {
		shell, ok := inspect.StringConst(arg)
		if !ok {
			continue // the context
		}
		startsScript, all := isUnixOption, false
		if isWindowsShell(shell) {
			startsScript, all = isWindowsOption, true
		} else if !isUnixShell(shell) {
			return nil
		}
		previous := ""
		for j := i + 1; j+1 < len(args); j++ {
			text, ok := inspect.StringConst(args[j])
			switch {
			case !ok:
				return nil
			case startsScript(text) && all:
				return args[j+1:]
			case startsScript(text):
				return args[j+1 : j+2] // the other arguments are $0, $1, and so on
			case !all && !strings.HasPrefix(text, "-") && !strings.HasSuffix(previous, "o"):
				return nil // the shell runs a file, and the other arguments are for this file
			}
			previous = text
		}
		return nil
	}
	return nil
}

// isUnixShell reports whether program is a shell. program can be a path.
func isUnixShell(program string) bool {
	return slices.Contains(unixShells, program[strings.LastIndexByte(program, '/')+1:])
}

// isUnixOption reports whether option tells a shell that a script follows, as in -c or -lc.
func isUnixOption(option string) bool {
	return len(option) > 1 && option[0] == '-' && inspect.MadeOf(option[1:], inspect.LowerLetters) && strings.HasSuffix(option, "c")
}

func isWindowsShell(program string) bool {
	name := strings.ToLower(program[strings.LastIndexAny(program, `/\`)+1:])
	return slices.Contains(windowsShells, strings.TrimSuffix(name, ".exe"))
}

func isWindowsOption(option string) bool {
	return slices.Contains(windowsOptions, strings.ToLower(option))
}

// selectsProgram reports whether the client selects a program that script runs, as in "cd /tmp && " + r.FormValue("cmd").
// script is the result of render.
func selectsProgram(script string) bool {
	for i := range len(script) {
		if script[i] != clientText[0] {
			continue
		}
		before := strings.TrimRight(script[:i], " \t\r\n'\"")
		gap := script[len(before):i]
		if before == "" || strings.ContainsRune(";&|(`", rune(before[len(before)-1])) || strings.Contains(gap, "\n") {
			return true
		}
		if strings.TrimLeft(gap, " \t\r") == gap {
			continue // the text is a part of a word or of a quoted argument
		}
		words := strings.FieldsFunc(before, func(r rune) bool { return strings.ContainsRune(" \t\r\n'\";&|(`", r) })
		last, previous := words[len(words)-1], ""
		if len(words) > 1 {
			previous = words[len(words)-2]
		}
		if slices.Contains(runsNext, last[strings.LastIndexByte(last, '/')+1:]) || previous == "timeout" ||
			isUnixShell(previous) && isUnixOption(last) {
			return true
		}
	}
	return false
}
