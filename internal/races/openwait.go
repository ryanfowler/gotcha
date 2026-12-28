package races

import (
	"fmt"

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

// openWaits examines the calls on the way to an access that wait on some of their paths only. order is sureOrder if a function of the
// standard library gets an object that the other side also uses after its access, or the other end of it: it is there to wait for the data.
// If order is possibleOrder, assume is the assumption that no call waits.
//
// way has the instructions that lead to the access, one for each function. The first function counts only from the instruction from on, if
// it is not nil. other leads to the access of the other side, which has the name speaker.
func (c *checker) openWaits(from ssa.Instruction, way, other *accessStep, speaker string) (order lockOrder, assume string) {
	var calls []ssa.Instruction
	var signals []engine.Signal
	steps, _ := c.instructionsOf(other)
	for ; way != nil && way.at != nil && way.at.Block() != nil; way, from = way.inner, nil {
		linked := engine.AnyInstr(way.at.Parent(), func(instr ssa.Instruction) bool {
			waits := c.orders.of(instr).acquire & (bySignal | byCancel)
			call, ok := instr.(*ssa.Call)
			if !ok || waits == 0 || !c.passes(instr).has(waits) || from != nil && !engine.MayPrecede(from, instr, nil) ||
				!alwaysBetween(from, instr, way.at) {
				return false
			}
			objects := make(map[any]bool)
			objectsOfCall(call.Common(), objects)
			if path := calledPackage(call.Common()); engine.IsStdlibPkg(path) {
				if len(objects) == 0 && path != "net/http" {
					return false // it waits for the operating system, and not for a goroutine
				}
				if path != "log/slog" && usesAfter(steps, objects) {
					return true
				}
			}
			if signals == nil {
				signals = c.operationsAfter(steps...)
			}
			for _, op := range c.operations().At(instr) {
				if !op.Loads() && !op.TakesLock() && op.WaitsFor(signals) {
					calls = append(calls, instr)
					break
				}
			}
			return false
		})
		if linked {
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
			used := make(map[any]bool)
			objectsOfCall(call.Common(), used)
			for object := range used {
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

// objectsOfCall adds the objects that a call gets, and those from which they come. Two ends of a pipe come from the same call. The input
// of a command comes from the command, and a decoder from its reader.
func objectsOfCall(call *ssa.CallCommon, out map[any]bool) {
	args := call.Args
	if call.IsInvoke() {
		args = append([]ssa.Value{call.Value}, args...)
	}
	for _, arg := range args {
		if canSynchronize(arg.Type(), nil) {
			addObjects(arg, out)
		} else if text, ok := engine.Origin(arg).(*ssa.Call); ok && !isHarmless(arg.Type()) {
			objectsOfCall(text.Common(), out) // the address of a listener is only a string, but it comes from the listener
		}
	}
}

func addObjects(v ssa.Value, out map[any]bool) {
	switch v := engine.Origin(v).(type) {
	case *ssa.MakeInterface:
		addObjects(v.X, out)
	case *ssa.ChangeInterface:
		addObjects(v.X, out)
	case *ssa.TypeAssert:
		addObjects(v.X, out)
	case *ssa.Extract:
		addObjects(v.Tuple, out)
	case *ssa.Call:
		if !out[v] {
			out[v] = true
			objectsOfCall(v.Common(), out)
		}
	case *ssa.UnOp:
		if field, ok := v.X.(*ssa.FieldAddr); ok {
			if key, ok := engine.ResolveFieldKey(field); ok {
				out[key] = true
			}
		}
	case *ssa.Alloc, *ssa.Parameter, *ssa.FieldAddr:
		out[v] = true
	}
}
