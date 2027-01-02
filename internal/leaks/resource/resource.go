package resource

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckResources reports a file or a database resource that a function gets and
// does not release on a path to a return. It reports nothing if other code can
// get the resource.
func CheckResources(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		// The files of a command close when the command stops.
		if fn.Name() == "main" && fn.Parent() == nil && fn.Signature.Recv() == nil {
			continue
		}
		var endless []inspect.Edge
		hasEndless := false
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || inspect.UnreachableBlock(b) {
					continue
				}
				if r := c.ResourceFrom(&call.Call); r != nil {
					if !hasEndless {
						endless = endlessEdges(c, fn)
						hasEndless = true
					}
					checkResource(c, fn, call, r, endless)
				}
			}
		}
	}
}

func checkResource(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, r *inspect.Resource, endless []inspect.Edge) {
	source := engine.CalleeOf(&call.Call).Name()
	a := inspect.Acquired(call)
	if a.Unused && r == inspect.OpenReader {
		c.TraceAt(call.Pos(), "resource-leak: %s from %s silent (the code does not use the reader, so it can know that there is nothing to read)", r.Name, source)
		return
	}
	if refusesServer(c.Outcomes(), call) {
		c.TraceAt(call.Pos(), "resource-leak: %s from %s silent (the code refuses the key of each server)", r.Name, source)
		return
	}
	a.Nothing = append(a.Nothing, c.NotFoundEdges(call)...)
	a.Endless = endless
	c.InspectResource(fn, &a, r)
	c.InspectContext(&a, r)
	if r == inspect.OpenReader {
		c.InspectCommand(fn, &a)
	}
	if r == inspect.WebsocketConn {
		a.Status = http.StatusSwitchingProtocols
	}
	a.Outcomes = c.Outcomes()
	out := a.AnalyzeLeak(fn)
	if out.Witness == nil {
		if c.Cfg.Trace != nil {
			detail := out.Suppress
			if out.Pos.IsValid() {
				detail += " at " + c.At(out.Pos)
			}
			c.TraceAt(call.Pos(), "resource-leak: %s from %s silent (%s)", r.Name, source, detail)
		}
		return
	}
	pos := out.Witness.Pos
	evidence := []report.Evidence{{Pos: call.Pos(), Label: "the function gets the " + r.Name + " here", Kind: report.StepConflict}}
	if at := c.HelperPos(call); at.IsValid() {
		evidence = append([]report.Evidence{{Pos: at, Label: source + " opens the " + r.Name + " here"}}, evidence...)
	}
	where := ""
	if pos.IsValid() {
		where = " at " + c.At(pos)
		evidence = append(evidence, report.Evidence{Pos: pos, Label: "the function can return here without a call of " + strings.Join(r.Releases, " or "), Kind: report.StepConflict})
	}
	fix := r.FixFor(&a)
	if a.HasTransfers() || a.HasUnknowns() {
		fix = "call " + strings.Join(r.Releases, " or ") + " before returning on this path"
	}
	c.TraceAt(call.Pos(), "resource-leak: %s from %s reported (leaks%s)", r.Name, source, where)
	f := c.Emit(fn, report.RuleResourceLeak, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		r.Name+" is not closed on each path",
		fmt.Sprintf("the %s from %s is not closed if the function returns%s; %s", r.Name, source, where, fix),
		evidence)
	if f != nil {
		if r == inspect.OpenReader {
			f.Assume("The reader from " + source + " keeps a file, a connection, or a goroutine until Close.")
		}
		if c.CanGetNothing(fn, &a) {
			f.Assume(source + " gives a " + r.Name + " in this run, and not nil without an error.")
		}
		for _, doubt := range slices.Concat(a.Assumes, c.Doubts(out.Witness)) {
			f.Assume(doubt)
		}
	}
}

// refusesServer reports whether call is an SSH login that never succeeds, because the code only wants the key of the server:
//
//	ssh.Dial("tcp", addr, &ssh.ClientConfig{HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
//		found = key
//		return errors.New("only the key is wanted")
//	}})
func refusesServer(outcomes *outcome.Results, call *ssa.Call) bool {
	if !engine.FuncIs(engine.CalleeOf(&call.Call), "golang.org/x/crypto/ssh.Dial") {
		return false
	}
	config, ok := engine.Origin(call.Call.Args[2]).(*ssa.Alloc)
	if !ok {
		return false
	}
	// Other code that has the configuration can change the callback.
	if slices.ContainsFunc(*config.Referrers(), func(ref ssa.Instruction) bool {
		_, isField := ref.(*ssa.FieldAddr)
		return !isField && ref != call
	}) {
		return false
	}
	_, value, ok := engine.SoleFieldStoreValue(config, "HostKeyCallback")
	if !ok {
		return false
	}
	value = engine.Origin(value)
	if closure, ok := value.(*ssa.MakeClosure); ok {
		value = closure.Fn
	}
	callback, ok := value.(*ssa.Function)
	return ok && callback.Recover == nil && outcomes.AlwaysFails(callback) // a function that recovers can give nil
}
