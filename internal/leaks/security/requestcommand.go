package security

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	makesCommand = engine.NewFuncSet(map[string]string{"os/exec": "Command CommandContext"})
	// runsRemotely matches the methods that give a command to a shell on a different computer.
	runsRemotely   = engine.NewFuncSet(map[string]string{"(*golang.org/x/crypto/ssh.Session)": "Run Start Output CombinedOutput"})
	unixShells     = inspect.Words("sh bash dash zsh ash ksh")
	windowsShells  = inspect.Words("cmd powershell pwsh")
	windowsOptions = inspect.Words("/c /k -c -command")
	// startsOther has the programs that start the program in their arguments.
	startsOther = inspect.Words("sudo doas env nohup nice timeout chroot nsenter unshare setsid")
	// startsInContainer has the programs that start a program in a container with the commands exec and run.
	startsInContainer = inspect.Words("docker podman nerdctl kubectl oc lxc incus")
	// runsNext has the words of a script that run the program after them.
	runsNext = inspect.Words("exec sudo nohup setsid eval time env then do else")
)

// commandFlow follows a text of a request into a command for a shell.
var commandFlow = requestFlow{
	gives:  givesRequestText,
	builds: sqlFlow.builds,
	uses: func(_ *ssa.Call, name string, _ ssa.Value) bool {
		return makesCommand.Has(name) || runsRemotely.Has(name) || name == "errors.New"
	},
}

// CheckRequestCommands reports the commands for a shell that contain a text of a request:
//
//	exec.Command("sh", "-c", "ping -c 1 "+r.FormValue("host"))
//	session.Run("systemctl restart " + r.FormValue("service")) // with golang.org/x/crypto/ssh
//
// The rule is silent if the code possibly examines the text. It is also silent if the client selects the program,
// because the purpose of this code is to run each command.
func CheckRequestCommands(c *inspect.Checker) {
	eachPlaced(c, &commandSink, func(fn *ssa.Function, call *ssa.Call, text placedText) {
		why, label := "the command for the shell contains "+requestTextName(text.source), "the shell interprets the text here"
		if text.inside {
			callee := engine.CalleeOf(&call.Call).Name()
			why = fmt.Sprintf("%s puts %s into the command for a shell at %s", callee, requestTextName(text.source), text.at)
			label = callee + " gives the text to a shell"
		}
		c.Emit(fn, report.RuleRequestInCommand, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"a client can add a command to this shell command",
			why+", so a client can add a different command; start the program without a shell, or refuse a text with other characters than letters, digits, and hyphens",
			[]report.Evidence{
				{Pos: text.source.Pos(), Label: "the text of the request comes from here"},
				{Pos: call.Pos(), Label: label, Kind: report.StepConflict},
			})
	})
}

var (
	commandSink = textSink{
		place:         facts.InCommand,
		flow:          commandFlow,
		packages:      []string{"os/exec", "golang.org/x/crypto/ssh"},
		full:          []facts.TextPlace{facts.AsCommand},
		runsArguments: true,
		inCall: func(t *textUses, flow requestFlow, call *ssa.Call, name string) (sources []ssa.Value) {
			for _, s := range t.scripts(flow, call, name) {
				if !selectsProgram(s.text) && (flow.parameter == nil || !selectsProgram(withoutPrefixes(s.text))) {
					sources = append(sources, s.sources...)
				}
			}
			return sources
		},
		inArgument: func(flow requestFlow, call *ssa.Call, param int) (sources []ssa.Value) {
			flow.render(inspect.ArgumentOf(call, param), &sources)
			return sources
		},
	}
	// fullCommandSink finds the functions that run each command, such as func run(command string). The function scripts
	// knows these functions, so this sink does not need inArgument.
	fullCommandSink = textSink{
		place:         facts.AsCommand,
		flow:          commandFlow,
		packages:      commandSink.packages,
		full:          []facts.TextPlace{facts.AsCommand},
		runsArguments: true,
		inCall: func(t *textUses, flow requestFlow, call *ssa.Call, name string) []ssa.Value {
			for _, s := range t.scripts(flow, call, name) {
				if s.text == clientText {
					return s.sources
				}
			}
			return nil
		},
	}
)

// A shellScript is a command for a shell.
type shellScript struct {
	text    string      // the result of render
	sources []ssa.Value // the texts of a request in it
}

// scripts returns the commands that call gives to a shell.
func (t *textUses) scripts(flow requestFlow, call *ssa.Call, name string) (scripts []shellScript) {
	add := func(parts ...ssa.Value) {
		var s shellScript
		texts := make([]string, len(parts))
		for i, part := range parts {
			texts[i] = flow.render(part, &s.sources)
		}
		s.text = strings.Join(texts, " ")
		scripts = append(scripts, s)
	}
	if runsRemotely.Has(name) {
		add(call.Call.Args[1])
	}
	for _, line := range t.commandLines(call) {
		if parts := scriptOf(line); len(parts) > 0 {
			add(parts...)
		}
	}
	if fact := t.of(engine.CalleeOf(&call.Call)); fact != nil {
		for _, use := range fact.Uses {
			if arg := inspect.ArgumentOf(call, use.Param); arg != nil && use.Place == facts.AsCommand {
				add(arg)
			}
		}
	}
	return scripts
}

// withoutPrefixes returns script without the words that are not known. In a function such as func run(prefix, command
// string), the caller can select "sudo" or "cd /tmp &&" for such a word, and the next word is then a program.
func withoutPrefixes(script string) string {
	words := slices.DeleteFunc(strings.Fields(script), func(word string) bool { return word == otherText })
	return strings.Join(words, " ")
}

// scriptOf returns the arguments of a program that a shell interprets as its script. The program can also start the
// shell, as in docker exec web sh -c script. ssh gives all arguments after the host to a shell on the host.
func scriptOf(line commandLine) []ssa.Value {
	args := renderLine(line)
	program := path.Base(args[0])
	if program == "ssh" {
		if host := sshHost(args); host > 0 {
			return line[host+1:]
		}
		return nil
	}
	shell := 0
	if slices.Contains(startsOther, program) || slices.Contains(startsInContainer, program) {
		if shell = slices.IndexFunc(args, isShell); shell < 0 {
			return nil
		}
		startsProgram := func(arg string) bool { return arg == "exec" || arg == "run" }
		if slices.Contains(startsInContainer, program) && !slices.ContainsFunc(args[:shell], startsProgram) {
			return nil
		}
	}
	return shellScriptOf(line[shell:], args[shell:])
}

// shellScriptOf is scriptOf for a line that starts with a shell. args is the result of renderLine.
func shellScriptOf(line commandLine, args []string) []ssa.Value {
	startsScript, all := isUnixOption, false
	if isWindowsShell(args[0]) {
		startsScript, all = isWindowsOption, true
	} else if !isUnixShell(args[0]) {
		return nil
	}
	for i := 1; i+1 < len(args); i++ {
		switch arg := args[i]; {
		case startsScript(arg) && all:
			return line[i+1:]
		case startsScript(arg):
			return line[i+1 : i+2] // the other arguments are $0, $1, and so on
		case strings.ContainsAny(arg, otherText+manyArguments),
			!all && !strings.HasPrefix(arg, "-") && !strings.HasSuffix(args[i-1], "o"):
			return nil // the shell runs a file, and the other arguments are for this file
		}
	}
	return nil
}

// isShell reports whether arg is a shell, and not a variable such as SHELL=/bin/sh.
func isShell(arg string) bool {
	return !strings.Contains(arg, "=") && (isUnixShell(arg) || isWindowsShell(arg))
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
