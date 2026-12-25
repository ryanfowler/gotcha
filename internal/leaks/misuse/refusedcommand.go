package misuse

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// commandRuns holds the methods of exec.Cmd that start the command. The value is true if a second start after the method
// is always wrong. In older versions of Go, code can call Start again if it
// failed.
var commandRuns = map[string]bool{"Run": true, "Output": true, "CombinedOutput": true, "Start": false}

// commandStreams holds the methods of exec.Cmd that set a field, and fail if the field is already set.
var commandStreams = map[string][]string{
	"Output":         {"Stdout"},
	"CombinedOutput": {"Stdout", "Stderr"},
	"StdoutPipe":     {"Stdout"},
	"StderrPipe":     {"Stderr"},
	"StdinPipe":      {"Stdin"},
}

// CheckRefusedCommands reports the calls that always fail because of an earlier use of the same exec.Cmd:
//
//	cmd := exec.Command("ping", host)
//	for cmd.Run() != nil { // the second Run gives "exec: already started"
//		time.Sleep(time.Second)
//	}
//
//	cmd.Stdout = os.Stdout
//	out, err := cmd.Output() // "exec: Stdout already set"
func CheckRefusedCommands(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if name != "os/exec.Command" && name != "os/exec.CommandContext" {
			return
		}
		uses := commandUses(call)
		if slices.ContainsFunc(uses, func(use ssa.Instruction) bool {
			store, ok := use.(*ssa.Store)
			return ok && (store.Addr == call || commandField(store) == "Process") // the code resets the command
		}) {
			return
		}
		for _, use := range uses {
			switch x := use.(type) {
			case *ssa.Call:
				checkCommandCall(c, fn, call, uses, x)
			case *ssa.MakeClosure:
				checkRetriedCommand(c, call, x.Fn.(*ssa.Function))
			}
		}
	})
}

// checkCommandCall reports call if one of the uses of the command that made makes always runs before it and refuses it.
func checkCommandCall(c *inspect.Checker, fn *ssa.Function, made *ssa.Call, uses []ssa.Instruction, call *ssa.Call) {
	name, _ := inspect.MethodCall(&call.Call)
	_, runs := commandRuns[name]
	for _, before := range uses {
		// A use that runs only on some paths can have the same condition as the call.
		if before != call && !engine.Dominates(before, call) || !engine.Reaches(before, call, func(instr ssa.Instruction) bool {
			return instr == made || setsSameField(instr, before)
		}, nil) {
			continue
		}
		switch x := before.(type) {
		case *ssa.Store:
			if field := commandField(x); slices.Contains(commandStreams[name], field) && isStream(x.Val) {
				reportRefusedCommand(c, fn, call, x, name+" fails with \"exec: "+field+" already set\"",
					name+" sets "+field+" itself, but the code already set it at "+c.At(x.Pos())+", so the call always fails and the command does not run; use Run, or do not set "+field)
				return
			}
		case *ssa.Call:
			first, _ := inspect.MethodCall(&x.Call)
			if waits := commandRuns[first]; runs && waits {
				reportRefusedCommand(c, fn, call, x, "the command cannot run again",
					"an exec.Cmd runs only once, and "+first+" at "+c.At(x.Pos())+" already ran it, so "+name+" always fails with \"exec: already started\"; make a new command for each run")
				return
			}
			if x == call {
				continue
			}
			for _, field := range commandStreams[first] {
				if slices.Contains(commandStreams[name], field) {
					reportRefusedCommand(c, fn, call, x, name+" fails with \"exec: "+field+" already set\"",
						first+" at "+c.At(x.Pos())+" already set "+field+" of the command, so "+name+" always fails; use Start and Wait, and read from the pipe")
					return
				}
			}
		}
	}
}

// checkRetriedCommand reports the run of the command that made makes in the function literal fn, if a function such as
// backoff.Retry calls fn again after a failure.
func checkRetriedCommand(c *inspect.Checker, made *ssa.Call, fn *ssa.Function) {
	retry := c.RetryOf(fn)
	if retry == nil {
		return
	}
	inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok {
			return false
		}
		name, on := inspect.MethodCall(&call.Call)
		if !commandRuns[name] || engine.Origin(on) != made {
			return false
		}
		reportRefusedCommand(c, fn, call, retry, "the command cannot run again",
			"the call at "+c.At(retry.Pos())+" runs this function again after a failure, but an exec.Cmd runs only once, so each later "+name+" fails with \"exec: already started\"; make the command in the function")
		return true
	})
}

// setsSameField reports whether instr assigns a new value to the field that the store before assigns.
func setsSameField(instr, before ssa.Instruction) bool {
	store, ok := instr.(*ssa.Store)
	first, ok2 := before.(*ssa.Store)
	return ok && ok2 && store != first && commandField(store) != "" && commandField(store) == commandField(first)
}

// isStream reports whether v is surely not nil. A parameter or a field can be nil, and then the stream is not set.
func isStream(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.MakeInterface, *ssa.Call: // for example, the result of io.MultiWriter
		return true
	}
	return false
}

func reportRefusedCommand(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, before ssa.Instruction, title, why string) {
	c.Emit(fn, report.RuleRefusedCommand, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg), title, why,
		[]report.Evidence{
			{Pos: before.Pos(), Label: "this use of the command comes first"},
			{Pos: call.Pos(), Label: "this call always fails", Kind: report.StepConflict},
		})
}

// commandUses returns the calls of methods and the assignments of fields of the command that made makes, in its function.
func commandUses(made *ssa.Call) (uses []ssa.Instruction) {
	for _, use := range inspect.UsesOfObject(made) {
		field, ok := use.(*ssa.FieldAddr)
		if !ok {
			uses = append(uses, use)
			continue
		}
		for _, ref := range *field.Referrers() {
			if store, ok := ref.(*ssa.Store); ok && store.Addr == field {
				uses = append(uses, store)
			}
		}
	}
	return uses
}

// commandField returns the name of the field that store assigns.
func commandField(store *ssa.Store) string {
	if addr, ok := store.Addr.(*ssa.FieldAddr); ok {
		if field, ok := engine.FieldVar(addr); ok {
			return field.Name()
		}
	}
	return ""
}
