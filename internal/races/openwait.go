package races

import (
	"fmt"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// The search for races takes each path of a called function, but it does not know the condition of a path. io.ReadFull has a path without
// a wait, for a buffer that is too short, and this function has one for n == 0:
//
//	func receive(ch chan int, n int) {
//		if n > 0 {
//			<-ch
//		}
//	}
//
// A race next to such a call is thus no proof if the call can wait for the other side of the race.

// openWaits examines the calls on the way to an access that wait on some of their paths only. order is sureOrder if each run of such a call
// reads the data that the other side sends after its access; see readsPipe. If order is possibleOrder, assume is the assumption that no call
// waits.
//
// way has the instructions that lead to the access, one for each function. The first function counts only from the instruction from on, if
// it is not nil. steps leads to the access of the other side, which has the name speaker. again has the instructions of all functions that
// lead to an access of the speaker to the same memory, or is empty if one of them is not known.
func (c *checker) openWaits(from ssa.Instruction, way *accessStep, steps, again []ssa.Instruction, speaker string) (order lockOrder, assume string) {
	var calls []ssa.Instruction
	var signals []engine.Signal
	possible := func(call ssa.Instruction) bool {
		calls = append(calls, call)
		return false
	}
	for ; way != nil && way.at != nil && way.at.Block() != nil; way, from = way.inner, nil {
		sure := engine.AnyInstr(way.at.Parent(), func(instr ssa.Instruction) bool {
			waits := c.orders.of(instr).acquire & (bySignal | byCancel)
			call, ok := instr.(*ssa.Call)
			if !ok || waits == 0 || !c.passes(instr).has(waits) || from != nil && !engine.MayPrecede(from, instr, nil) ||
				!alwaysBetween(from, instr, way.at) {
				return false
			}
			if c.readsPipe(call, from, steps, again) {
				return true
			}
			objects := objectsOf(call.Common())
			if path := calledPackage(call.Common()); engine.IsStdlibPkg(path) {
				if len(objects) == 0 && path != "net/http" {
					return false // it waits for the operating system, and not for a goroutine
				}
				if path != "log/slog" && usesAfter(steps, objects) {
					return possible(instr) // a file on a disk gives no wait, and a connection can have other data
				}
			}
			if signals == nil {
				signals = c.operationsAfter(steps...)
			}
			for _, op := range c.operations().At(instr) {
				if !op.Loads() && !op.TakesLock() && op.WaitsFor(signals) {
					return possible(instr)
				}
			}
			return false
		})
		if sure {
			return sureOrder, ""
		}
	}
	if len(calls) == 0 {
		return noOrder, ""
	}
	return possibleOrder, fmt.Sprintf("No call of %s waits for %s.", c.callNames(calls), speaker)
}

// calledPackage returns the path of the package that has the called function or the called interface method, or "".
func calledPackage(call *ssa.CallCommon) string {
	if obj := engine.CalleeOf(call); obj != nil && obj.Pkg() != nil {
		return obj.Pkg().Path()
	}
	return ""
}

// usesAfter reports whether a call after one of the instructions uses one of the objects.
func usesAfter(steps []ssa.Instruction, objects map[any]bool) bool {
	for _, at := range steps {
		if engine.AnyInstr(at.Parent(), func(instr ssa.Instruction) bool {
			call, ok := instr.(ssa.CallInstruction)
			if _, atEnd := instr.(*ssa.Defer); !ok || !atEnd && !engine.MayPrecede(at, instr, nil) {
				return false
			}
			for object := range objectsOf(call.Common()) {
				if objects[object] {
					return true
				}
			}
			return false
		}) {
			return true
		}
	}
	return false
}

// objectsOf returns the objects that a call gets, and those from which they come. Two ends of a pipe come from the same call. The input of a
// command comes from the command, and a decoder from its reader.
func objectsOf(call *ssa.CallCommon) map[any]bool {
	objects := make(map[any]bool)
	texts := make(map[*ssa.Call]bool) // a text is not an object, but the address of a listener comes from the listener
	var visit func(v ssa.Value)
	ofCall := func(call *ssa.CallCommon) {
		args := call.Args
		if call.IsInvoke() {
			args = append([]ssa.Value{call.Value}, args...)
		}
		for _, arg := range args {
			visit(arg)
		}
	}
	add := func(v ssa.Value) (from ssa.Value) {
		switch v := v.(type) {
		case *ssa.MakeInterface:
			return v.X
		case *ssa.ChangeInterface:
			return v.X
		case *ssa.TypeAssert:
			return v.X
		case *ssa.Extract:
			return v.Tuple
		case *ssa.Call:
			if !objects[v] {
				objects[v] = true
				ofCall(v.Common())
			}
		case *ssa.UnOp:
			if field, ok := v.X.(*ssa.FieldAddr); ok {
				if key, ok := engine.ResolveFieldKey(field); ok {
					objects[key] = true
				}
			}
		case *ssa.Alloc, *ssa.Parameter, *ssa.FieldAddr:
			objects[v] = true
		}
		return nil
	}
	visit = func(arg ssa.Value) {
		if canSynchronize(arg.Type(), nil) {
			for v := arg; v != nil; {
				v = add(engine.Origin(v))
			}
		} else if text, ok := engine.Origin(arg).(*ssa.Call); ok && !isHarmless(arg.Type()) && !texts[text] {
			texts[text] = true
			ofCall(text.Common())
		}
	}
	ofCall(call)
	return objects
}

// readsPipe reports whether wait reads from a pipe of this program and surely gets the data that the speaker sends after its access:
//
//	a, b := net.Pipe()
//	go func() {
//		x = 1
//		a.Write(data)
//	}()
//	io.ReadFull(b, buf)
//	use(x)
//
// This needs the complete use of the pipe. An earlier message, a deadline, a different writer, or a use that is not known can end the wait
// before the access. A connection and a command are never sure: the network or the other program can end the wait. For the close of an os.Pipe,
// Go promises no order, and the race detector reports a race. The speaker must also use
// the pipe only after its last access to the memory: a later one is a race, and the finding for the first one can be the only sign of it.
//
// The parameters are those of openWaits.
func (c *checker) readsPipe(wait *ssa.Call, from ssa.Instruction, steps, again []ssa.Instruction) bool {
	pipe := pipeOf(readFrom(&wait.Call))
	if pipe == nil || from != nil && engine.MayPrecede(wait, from, pipe) {
		return false
	}
	waiter := wait.Parent()
	i := slices.IndexFunc(steps, func(at ssa.Instruction) bool { return engine.Frame(at.Parent()) == engine.Frame(waiter) })
	if i < 0 || len(again) == 0 || steps[i].Parent() == waiter || !oncePerPipe(steps[i].Parent(), pipe) || !oncePerPipe(waiter, pipe) {
		return false
	}
	speaker := steps[i].Parent()
	// comesLast reports whether no access of the speaker comes with use or after it.
	comesLast := func(use ssa.Instruction) bool {
		return !slices.ContainsFunc(again, func(access ssa.Instruction) bool {
			_, atEnd := access.(*ssa.Defer)
			return access.Parent() == speaker && (atEnd || use == access || engine.MayPrecede(use, access, pipe))
		})
	}
	// harmless reports whether a use of the pipe does not end the wait before the access.
	harmless := func(use ssa.Instruction) bool {
		switch use := use.(type) {
		case *ssa.Extract, *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.DebugRef:
			return true
		case *ssa.Store:
			_, sole := engine.SoleValue(use.Addr) // pipeOf then knows each use of the variable
			return sole
		case ssa.CallInstruction:
			_, atEnd := use.(*ssa.Defer)
			switch {
			case use == wait || engine.SSAFuncIs(use.Common().StaticCallee(), "bufio.NewScanner"):
				return true
			case use.Parent() == speaker:
				return atEnd || comesLast(use)
			case use.Parent() == waiter:
				return atEnd || !engine.MayPrecede(use, wait, pipe)
			}
		}
		return false
	}
	return !slices.ContainsFunc(c.prog.Funcs, func(fn *ssa.Function) bool {
		return engine.Frame(fn) == engine.Frame(waiter) && engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			return slices.ContainsFunc(instr.Operands(nil), func(v *ssa.Value) bool { return *v != nil && pipeOf(*v) == pipe }) && !harmless(instr)
		})
	})
}

// readFrom returns the reader of a call that surely waits for data or for the end of the reader, or nil.
func readFrom(call *ssa.CallCommon) ssa.Value {
	switch callee := call.StaticCallee(); {
	case engine.SSAFuncIs(callee, "(*bufio.Scanner).Scan"),
		engine.SSAFuncIs(callee, "io.ReadFull") && hasRoom(call.Args[1], 1):
		return call.Args[0]
	case engine.SSAFuncIs(callee, "io.ReadAtLeast"):
		if least, ok := call.Args[2].(*ssa.Const); ok && least.Int64() > 0 && hasRoom(call.Args[1], least.Int64()) {
			return call.Args[0]
		}
	}
	return nil
}

// hasRoom reports whether the slice v surely has n or more elements.
func hasRoom(v ssa.Value, n int64) bool {
	slice, ok := engine.Origin(v).(*ssa.Slice)
	if !ok || slice.Low != nil {
		return false
	}
	if slice.High != nil {
		high, ok := slice.High.(*ssa.Const)
		return ok && high.Int64() >= n
	}
	pointer, ok := slice.X.Type().Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	array, ok := pointer.Elem().Underlying().(*types.Array)
	return ok && array.Len() >= n
}

// pipeOf returns the call that makes the pipe of which v is an end, or nil. A scanner of an end counts as this end.
func pipeOf(v ssa.Value) *ssa.Call {
	for v != nil {
		switch x := engine.Origin(v).(type) {
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeInterface:
			v = x.X
		case *ssa.Extract:
			v = x.Tuple
		case *ssa.Call:
			switch callee := x.Call.StaticCallee(); {
			case engine.SSAFuncIs(callee, "io.Pipe", "net.Pipe"):
				return x
			case !engine.SSAFuncIs(callee, "bufio.NewScanner"):
				return nil
			}
			v = x.Call.Args[0]
		default:
			return nil
		}
	}
	return nil
}

// oncePerPipe reports whether fn runs only once for each pipe: it is the function that makes the pipe, or a function literal that a go statement
// outside of a loop starts.
func oncePerPipe(fn *ssa.Function, pipe *ssa.Call) bool {
	for ; fn != pipe.Parent(); fn = fn.Parent() {
		if fn.Parent() == nil {
			return false
		}
		starts := 0
		once := !engine.AnyInstr(fn.Parent(), func(instr ssa.Instruction) bool {
			literal, ok := instr.(*ssa.MakeClosure)
			if !ok || literal.Fn != fn {
				return false
			}
			starts++
			refs := *literal.Referrers()
			if len(refs) != 1 {
				return true
			}
			start, ok := refs[0].(*ssa.Go)
			return !ok || start.Call.Value != literal || engine.Reaches(start, start, func(at ssa.Instruction) bool { return at == pipe }, nil)
		})
		if !once || starts != 1 {
			return false
		}
	}
	return true
}
