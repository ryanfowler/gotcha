package races

import (
	"fmt"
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

// openWaits returns the assumption that no call on the way to an access waits for the other side, or "" if there is no such call. It
// examines the calls that wait on some of their paths only. This is never a reason for silence: a file on a disk gives no wait, and a pipe
// or a connection can have data from an earlier message.
//
// way has the instructions that lead to the access, one for each function. The first function counts only from the instruction from on, if
// it is not nil. other leads to the access of the other side, which has the name speaker.
func (c *checker) openWaits(from ssa.Instruction, way, other *accessStep, speaker string) (assume string) {
	var calls []ssa.Instruction
	var signals []engine.Signal
	steps, _ := c.instructionsOf(other)
	for ; way != nil && way.at != nil && way.at.Block() != nil; way, from = way.inner, nil {
		engine.AnyInstr(way.at.Parent(), func(instr ssa.Instruction) bool {
			waits := c.orders.of(instr).acquire & (bySignal | byCancel)
			call, ok := instr.(*ssa.Call)
			if !ok || waits == 0 || !c.passes(instr).has(waits) || from != nil && !engine.MayPrecede(from, instr, nil) ||
				!alwaysBetween(from, instr, way.at) {
				return false
			}
			objects := objectsOf(call.Common())
			if path := calledPackage(call.Common()); engine.IsStdlibPkg(path) {
				if len(objects) == 0 && path != "net/http" {
					return false // it waits for the operating system, and not for a goroutine
				}
				if path != "log/slog" && usesAfter(steps, objects) {
					calls = append(calls, instr)
					return false
				}
			}
			if signals == nil {
				signals = c.operationsAfter(steps...)
			}
			if slices.ContainsFunc(c.operations().At(instr), func(op engine.Signal) bool {
				return !op.Loads() && !op.TakesLock() && op.WaitsFor(signals)
			}) {
				calls = append(calls, instr)
			}
			return false
		})
	}
	if len(calls) == 0 {
		return ""
	}
	return fmt.Sprintf("No call of %s waits for %s.", c.callNames(calls), speaker)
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
	seen := make(map[ssa.Value]bool)  // after "x = x.(T)", a value comes from itself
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
			objects[v] = true
			ofCall(v.Common())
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
			for v := engine.Origin(arg); v != nil && !seen[v]; v = engine.Origin(add(v)) {
				seen[v] = true
			}
		} else if text, ok := engine.Origin(arg).(*ssa.Call); ok && !isHarmless(arg.Type()) && !texts[text] {
			texts[text] = true
			ofCall(text.Common())
		}
	}
	ofCall(call)
	return objects
}
