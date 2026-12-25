package errcheck

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Some objects work only one time. A second try with the same object always fails:
//
//	cmd := exec.Command("git", "fetch")
//	for range 3 {
//		if err = cmd.Run(); err == nil { // "exec: already started"
//			break
//		}
//	}
//
// The same is true for a request with a body: the first try reads the body to its end.

// oneTimeUse is a call that uses up an object.
type oneTimeUse struct {
	call   *ssa.Call
	object ssa.Value
	made   *ssa.Call // the call that makes the object, maybe in a caller of the function
	// request is true for an HTTP request, and false for a command.
	request bool
}

// CheckFailedRetries reports a call that uses an object again that works only one time.
func CheckFailedRetries(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		var uses []oneTimeUse
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if call, ok := instr.(*ssa.Call); ok {
					if use, ok := oneTimeUseOf(c, call); ok {
						uses = append(uses, use)
					}
				}
			}
		}
		for _, again := range uses {
			if again.object.Parent() != fn {
				if retry := c.RetryOf(fn); retry != nil {
					reportFailedRetry(c, fn, again, again, retry.Pos())
				}
				continue
			}
			i := slices.IndexFunc(uses, func(first oneTimeUse) bool { return first.object == again.object && first.leadsTo(again) })
			if i >= 0 {
				reportFailedRetry(c, fn, uses[i], again, token.NoPos)
			}
		}
	}
}

// startsCommand holds the methods of exec.Cmd that start the command.
var startsCommand = []string{"Run", "Start", "Output", "CombinedOutput"}

func oneTimeUseOf(c *inspect.Checker, call *ssa.Call) (oneTimeUse, bool) {
	name, on := inspect.MethodCall(&call.Call)
	if on == nil {
		return oneTimeUse{}, false
	}
	if inspect.TypeIs(on.Type(), "os/exec.Cmd") {
		made, ok := engine.Origin(on).(*ssa.Call)
		if !ok || made.Call.StaticCallee() == nil || !slices.Contains(startsCommand, name) || isReplaced(made) {
			return oneTimeUse{}, false
		}
		maker := made.Call.StaticCallee().String()
		return oneTimeUse{call: call, object: made, made: made}, maker == "os/exec.Command" || maker == "os/exec.CommandContext"
	}
	sent := call.Call.Args
	if !call.Call.IsInvoke() {
		sent = sent[1:]
	}
	if name != "Do" || len(sent) != 1 || !inspect.TypeIs(sent[0].Type(), "net/http.Request") || call.Call.Signature().Results().Len() != 2 {
		return oneTimeUse{}, false
	}
	request := sentRequest(sent[0])
	made := requestWithBody(c, request, call)
	if made == nil || examinesMethod(request) || examinesConnection(call.Parent()) || getsBody(call.Parent(), request, map[ssa.Value]bool{}) || getsBody(request.Parent(), request, map[ssa.Value]bool{}) {
		return oneTimeUse{}, false
	}
	return oneTimeUse{call, request, made, true}, true
}

// examinesMethod reports whether the function that gets the request as a parameter compares its method, for example to
// send only requests without a body again.
func examinesMethod(request ssa.Value) bool {
	if _, ok := request.(*ssa.Parameter); !ok {
		return false
	}
	return slices.ContainsFunc(*request.Referrers(), func(ref ssa.Instruction) bool {
		addr, ok := ref.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		field, ok := engine.FieldVar(addr)
		return ok && field.Name() == "Method" && slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
			load, ok := ref.(*ssa.UnOp)
			return ok && slices.ContainsFunc(*load.Referrers(), func(ref ssa.Instruction) bool {
				compare, ok := ref.(*ssa.BinOp)
				return ok && (compare.Op == token.EQL || compare.Op == token.NEQ)
			})
		})
	})
}

// examinesConnection reports whether fn examines the error of a system call, such as syscall.ECONNREFUSED. If there was no
// connection, the first try did not read the body.
func examinesConnection(fn *ssa.Function) bool {
	isErrno := func(v ssa.Value) bool { return v != nil && inspect.TypeIs(v.Type(), "syscall.Errno") }
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			return slices.ContainsFunc(instr.Operands(nil), func(v *ssa.Value) bool { return isErrno(*v) })
		})
	})
}

// sentRequest follows a request to the one from which it has its body.
func sentRequest(v ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		v = engine.Origin(v)
		call, ok := v.(*ssa.Call)
		if !ok || call.Call.StaticCallee() == nil {
			break
		}
		if name := call.Call.StaticCallee().String(); name != "(*net/http.Request).WithContext" && name != "(*net/http.Request).Clone" {
			break
		}
		v = call.Call.Args[0]
	}
	return v
}

// requestWithBody returns the call that makes the request, if the request has a body that send reads to its end. If the
// request is a parameter, a caller in the package makes it. Otherwise, the result is nil.
func requestWithBody(c *inspect.Checker, request ssa.Value, send *ssa.Call) *ssa.Call {
	switch x := request.(type) {
	case *ssa.Extract:
		made, ok := x.Tuple.(*ssa.Call)
		if !ok || made.Call.StaticCallee() == nil {
			return nil
		}
		i, ok := map[string]int{"net/http.NewRequest": 2, "net/http.NewRequestWithContext": 3}[made.Call.StaticCallee().String()]
		if ok && hasData(c, made.Call.Args[i], made, send) {
			return made
		}
	case *ssa.Parameter:
		for _, given := range argumentsOf(c, x) {
			if made, ok := sentRequest(given).(*ssa.Extract); ok {
				if call := requestWithBody(c, made, nil); call != nil {
					return call
				}
			}
		}
	}
	return nil
}

// argumentsOf returns the values that the calls in the package give to p.
func argumentsOf(c *inspect.Checker, p *ssa.Parameter) (args []ssa.Value) {
	i := slices.Index(p.Parent().Params, p)
	for _, use := range c.FindCallers()[p.Parent()] {
		if call, ok := use.(ssa.CallInstruction); ok && call.Common().Value == p.Parent() && i < len(call.Common().Args) {
			args = append(args, call.Common().Args[i])
		}
	}
	return args
}

// hasData reports whether the body of the request from made reads data in memory. If the function sends the request with
// send, it is false if the code also uses the reader between two calls of send, because such code can fill the reader
// again, or go back to its start.
func hasData(c *inspect.Checker, body ssa.Value, made, send *ssa.Call) bool {
	body = inspect.MadeFrom(body)
	if call, ok := body.(*ssa.Call); ok && call.Call.StaticCallee() != nil {
		if name := call.Call.StaticCallee().String(); name == "io.NopCloser" || name == "io/ioutil.NopCloser" {
			return hasData(c, call.Call.Args[0], made, send)
		}
	}
	readers := []ssa.Value{body}
	if phi, ok := body.(*ssa.Phi); ok { // for example, nil or a reader
		readers = readers[:0]
		for _, e := range phi.Edges {
			readers = append(readers, inspect.MadeFrom(e))
		}
	}
	full := false
	for _, reader := range readers {
		if send != nil && usedAgain(reader, made, send) {
			return false
		}
		switch x := reader.(type) {
		case *ssa.Call:
			full = full || inspect.InMemory(x)
		case *ssa.Alloc: // var buf bytes.Buffer
			full = full || inspect.TypeIs(x.Type(), "bytes.Buffer") && isFilled(x)
		case *ssa.Parameter:
			full = full || slices.ContainsFunc(argumentsOf(c, x), func(given ssa.Value) bool {
				call, ok := inspect.MadeFrom(given).(*ssa.Call)
				return ok && inspect.InMemory(call)
			})
		}
	}
	return full
}

// usedAgain reports whether the code can use the reader between two calls of send that send the request from made, or in
// a function literal.
func usedAgain(reader ssa.Value, made, send *ssa.Call) bool {
	isMade := func(instr ssa.Instruction) bool { return instr == made }
	seen := map[ssa.Value]bool{}
	var used func(reader ssa.Value) bool
	used = func(reader ssa.Value) bool {
		if seen[reader] || reader.Referrers() == nil { // for example, nil
			return false
		}
		seen[reader] = true
		return slices.ContainsFunc(*reader.Referrers(), func(ref ssa.Instruction) bool {
			switch x := ref.(type) {
			case *ssa.MakeClosure:
				return true
			case *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.Phi:
				return used(x.(ssa.Value))
			}
			return ref != made && ref.Parent() == send.Parent() && engine.Reaches(send, ref, isMade, nil) && engine.Reaches(ref, send, isMade, nil)
		})
	}
	return used(reader)
}

// isFilled reports whether the code uses the buffer for more than its request, for example to write to it.
func isFilled(buffer *ssa.Alloc) bool {
	uses := 0
	for _, ref := range *buffer.Referrers() {
		if _, ok := ref.(*ssa.DebugRef); ok {
			continue
		}
		if call, ok := ref.(*ssa.Call); ok {
			if name, _ := inspect.MethodCall(&call.Call); name == "Len" || name == "Cap" || name == "String" || name == "Bytes" {
				continue
			}
		}
		uses++
	}
	return uses > 1
}

// isReplaced reports whether code assigns a new value to the object that made gives a pointer to.
func isReplaced(made *ssa.Call) bool {
	return slices.ContainsFunc(*made.Referrers(), func(ref ssa.Instruction) bool {
		store, ok := ref.(*ssa.Store)
		return ok && store.Addr == made
	})
}

// getsBody reports whether fn, or a function that it gives the request to, uses the fields Body or GetBody of the
// request. Such code can set a new body for the next try.
func getsBody(fn *ssa.Function, request ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[request] {
		return false
	}
	seen[request] = true
	isRequest := func(v ssa.Value) bool { return sentRequest(v) == request }
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.FieldAddr:
				field, ok := engine.FieldVar(x)
				return ok && (field.Name() == "Body" || field.Name() == "GetBody") && isRequest(x.X)
			case ssa.CallInstruction:
				i := slices.IndexFunc(x.Common().Args, isRequest)
				callee := x.Common().StaticCallee()
				if i < 0 || callee == nil || i >= len(callee.Params) || len(callee.Blocks) == 0 {
					return false
				}
				return getsBody(callee, callee.Params[i], seen)
			}
			return false
		})
	})
}

// leadsTo reports whether the code can continue from u to the use again, and the object is then still the same one.
func (u oneTimeUse) leadsTo(again oneTimeUse) bool {
	var notStarted []inspect.Edge
	if name, _ := inspect.MethodCall(&u.call.Call); name == "Start" {
		notStarted = inspect.NilCheckEdges(u.call, false) // a command that did not start can start again
	}
	return engine.Reaches(u.call, again.call, func(instr ssa.Instruction) bool { return instr == u.made },
		func(from, to *ssa.BasicBlock) bool { return slices.Contains(notStarted, inspect.Edge{from, to}) })
}

func reportFailedRetry(c *inspect.Checker, fn *ssa.Function, first, again oneTimeUse, retry token.Pos) {
	title, msg := "the code starts a command again", "an exec.Cmd can start only one time, so each later try fails with \"exec: already started\" after the command ran; make a new command for each try"
	if first.request {
		title = "the code sends a request again without its body"
		msg = "if the first try sends the request, it reads the body to its end, so each later try sends no body and fails; make a new request for each try, or set Body again with GetBody"
	}
	evidence := []report.Evidence{{Pos: first.made.Pos(), Label: "the code makes the object only one time, here"}}
	switch {
	case retry.IsValid():
		evidence = append(evidence, report.Evidence{Pos: retry, Label: "this call runs the function again after a failure"})
	case first.call != again.call:
		evidence = append(evidence, report.Evidence{Pos: first.call.Pos(), Label: "this is the first use"})
	}
	c.Emit(fn, report.RuleFailedRetry, again.call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg), title, msg,
		append(evidence, report.Evidence{Pos: again.call.Pos(), Label: "this call uses the object again", Kind: report.StepConflict}))
}
