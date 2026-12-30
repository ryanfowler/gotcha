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
	// writesOutput has the commands of git that write their result to a file with the option --output.
	writesOutput = inspect.Words("log show diff diff-tree rev-list shortlog reflog format-patch blame archive")
	// gitValues has the options of git before the command that use the next argument.
	gitValues = inspect.Words("-C -c --git-dir --work-tree --namespace --exec-path --config-env --super-prefix")
	// gitFlags has the options of these commands that do not use the next argument.
	gitFlags = inspect.Words(`--stat --numstat --shortstat --summary --patch --no-patch --oneline --name-only --name-status
		--cached --staged --no-color --color --raw --pretty --graph --all --reverse --follow --merges --no-merges --first-parent
		--porcelain --line-porcelain --incremental --no-ext-diff --no-textconv --no-prefix --count --left-right --parents --root
		--no-commit-id --decorate --no-decorate --tags --branches --stdout --binary --full-index --no-renames --find-renames
		--find-copies --abbrev-commit --no-abbrev-commit --topo-order --date-order --patch-with-stat --objects --verbose --quiet
		--ignore-all-space --ignore-space-change --word-diff --minimal --patience --histogram --no-notes --show-signature --boundary
		--no-walk --cherry-pick --merge-base --exit-code --text --no-index --email --numbered --children --no-pager
		-p -s -u -r -t -m -c -z -w -b -M -B -D -q -v -e -a -R -i -E -F -g`)
	// sshValues has the letters of the options of ssh that use a value.
	sshValues = "BbcDEeFIiJLlmOoPpQRSWw"
)

// sshOptionSink finds the hosts for ssh, and gitOptionSink the arguments of the commands in writesOutput.
var (
	gitOptionSink = newOptionSink(facts.AsGitOption, gitArguments)
	sshOptionSink = newOptionSink(facts.AsSSHOption, sshOption)
	optionFlow    = requestFlow{
		gives:  givesRequestText,
		builds: sqlFlow.builds,
		uses:   func(_ *ssa.Call, name string, _ ssa.Value) bool { return name == "errors.New" },
	}
)

// newOptionSink returns the sink for the arguments that find selects. args is
// the result of renderLine. find returns the indices of the arguments that can be an option.
func newOptionSink(place facts.TextPlace, find func(args []string) []int) textSink {
	return textSink{
		place:         place,
		flow:          optionFlow,
		packages:      []string{"os/exec"},
		runsArguments: true,
		examines:      refusesOptions,
		inCall: func(t *textUses, flow requestFlow, call *ssa.Call, _ string) (sources []ssa.Value) {
			for _, line := range t.commandLines(call) {
				args := renderLine(line)
				for _, i := range find(args) {
					if source := startOf(flow, line[i]); source != nil {
						sources = append(sources, source)
					}
				}
			}
			return sources
		},
		inArgument: func(flow requestFlow, call *ssa.Call, param int) []ssa.Value {
			if source := startOf(flow, inspect.ArgumentOf(call, param)); source != nil {
				return []ssa.Value{source}
			}
			return nil
		},
	}
}

// manyArguments stands for arguments that are not known in the result of renderLine.
const manyArguments = "\x02"

// constantParts is a flow without sources: a text of a request is a text that is not known.
var constantParts = requestFlow{builds: sqlFlow.builds, isText: func(ssa.Value) bool { return false }}

// textOf returns the text of v, with otherText for each part that is not constant.
func textOf(v ssa.Value) string { return constantParts.render(v, nil) }

// renderLine returns the results of textOf for line, with manyArguments for a list that is not known.
func renderLine(line commandLine) []string {
	args := make([]string, len(line))
	for i, arg := range line {
		if args[i] = manyArguments; !inspect.IsTextList(arg.Type()) {
			args[i] = textOf(arg)
		}
	}
	return args
}

// startOf returns the text of a request at the start of v, or nil. If v has more than one origin, one of them is enough.
func startOf(flow requestFlow, v ssa.Value) ssa.Value {
	return startOfSeen(flow, v, make(map[*ssa.Phi]bool))
}

func startOfSeen(flow requestFlow, v ssa.Value, seen map[*ssa.Phi]bool) ssa.Value {
	switch x := engine.Origin(v).(type) {
	case *ssa.BinOp:
		return startOfSeen(flow, x.X, seen)
	case *ssa.Phi:
		if seen[x] {
			return nil
		}
		seen[x] = true
		for _, edge := range x.Edges {
			if source := startOfSeen(flow, edge, seen); source != nil {
				return source
			}
		}
	default:
		var sources []ssa.Value
		if strings.HasPrefix(flow.render(x, &sources), clientText) {
			return sources[0]
		}
	}
	return nil
}

// gitCommand returns the index of the command in the arguments of git, or 0 if it is not known.
func gitCommand(args []string) int {
	if path.Base(args[0]) != "git" {
		return 0
	}
	for i := 1; i < len(args); i++ {
		if slices.Contains(gitValues, args[i]) {
			i++
		} else if !isOption(args[i]) {
			if strings.ContainsAny(args[i], otherText+manyArguments) {
				return 0
			}
			return i
		}
	}
	return 0
}

// gitArguments returns the arguments that git can interpret as the option --output.
func gitArguments(args []string) (found []int) {
	command := gitCommand(args)
	if command == 0 || !slices.Contains(writesOutput, args[command]) {
		return nil
	}
	for i := command + 1; i < len(args); i++ {
		arg, previous := args[i], args[i-1]
		if arg == manyArguments || arg == "--" || arg == "--end-of-options" {
			break
		}
		if isOption(previous) && !isGitFlag(previous) || !strings.HasPrefix(arg, otherText) {
			continue
		}
		found = append(found, i)
		if arg == otherText {
			break // this text can be --, or an option that uses the next argument
		}
	}
	return found
}

// isGitFlag reports whether option does not use the next argument, as in --stat, --format=%H, -1, and -U3.
func isGitFlag(option string) bool {
	return strings.Contains(option, "=") || slices.Contains(gitFlags, option) ||
		inspect.MadeOf(option[1:], inspect.Digits) || inspect.MadeOf(option[2:], inspect.Digits)
}

// sshOption returns the host for ssh if ssh can interpret it as an option. Without a different argument after it, ssh
// does not start a program, because it has no host if this argument is an option.
func sshOption(args []string) []int {
	if path.Base(args[0]) != "ssh" {
		return nil
	}
	if host := sshHost(args); host > 0 && host+1 < len(args) && args[host-1] != "--" {
		return []int{host}
	}
	return nil
}

// sshHost returns the index of the host in the arguments of ssh, or 0 if it is not known.
func sshHost(args []string) int {
	for i := 1; i < len(args); i++ {
		switch arg := args[i]; {
		case arg == "--":
			if i+1 == len(args) || args[i+1] == manyArguments {
				return 0
			}
			return i + 1
		case arg == manyArguments || strings.HasPrefix(arg, "-"+otherText):
			return 0
		case !isOption(arg):
			return i
		case strings.IndexAny(arg[1:], sshValues) == len(arg)-2:
			i++ // the last letter uses the next argument, as in -p and -tp
		}
	}
	return 0
}

// isOption reports whether text is an option of a program, such as -v.
func isOption(text string) bool { return len(text) > 1 && text[0] == '-' }

// refusesOptions reports whether the program of line does not accept the options that do harm, and thus examines its
// arguments, as in git rev-parse --verify.
func refusesOptions(line commandLine) bool {
	args := renderLine(line)
	switch path.Base(args[0]) {
	case "git":
		command := gitCommand(args)
		return command > 0 && !slices.Contains(writesOutput, args[command])
	case "ssh", otherText:
		return false
	}
	return true
}

// CheckRequestOptions reports the texts of a request that a program can interpret as an option:
//
//	exec.Command("git", "show", r.FormValue("commit"))
//
// With the text --output=/home/app/config, git writes to this file. The rule is silent if the code possibly examines
// the text.
func CheckRequestOptions(c *inspect.Checker) {
	checkOptions(c, &gitOptionSink, "git", "with a text such as --output=/home/app/config, git writes to this file")
	checkOptions(c, &sshOptionSink, "ssh", "with a text such as -oProxyCommand=id, ssh runs a different program on this computer")
}

func checkOptions(c *inspect.Checker, sink *textSink, program, harm string) {
	eachPlaced(c, sink, func(fn *ssa.Function, call *ssa.Call, text placedText) {
		why := program + " gets " + requestTextName(text.source) + " as an argument"
		label := "the program gets the text here"
		if text.inside {
			callee := engine.CalleeOf(&call.Call).Name()
			why = fmt.Sprintf("%s gives %s to %s at %s", callee, requestTextName(text.source), program, text.at)
			label = callee + " gives the text to the program"
		}
		c.Emit(fn, report.RuleRequestAsOption, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"a client can give an option to "+program,
			why+", and "+harm+"; refuse a text that starts with a hyphen",
			[]report.Evidence{
				{Pos: text.source.Pos(), Label: "the text of the request comes from here"},
				{Pos: call.Pos(), Label: label, Kind: report.StepConflict},
			})
	})
}
