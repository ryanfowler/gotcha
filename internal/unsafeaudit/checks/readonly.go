package checks

import (
	"fmt"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkReadOnly implements readonly-mutation: a write to a byte slice
// that shares the memory of a string. String memory is immutable, and
// the linker can place it in a read-only page.
//
// The check follows the slice in its package only, from the conversion
// of the string to the write. See stringMemory and written.
func (c *checker) checkReadOnly(instr ssa.Instruction) {
	slice, doubt := c.written(instr, 0)
	if slice == nil {
		return
	}
	origin, sometimes := stringMemory(slice, 0, make(map[ssa.Value]bool))
	if origin == nil {
		return
	}
	var more []string
	if sometimes {
		more = append(more, "The slice has the memory of the string at this time. On other paths, it has no such memory.")
	}
	if doubt != "" {
		more = append(more, doubt)
	}
	msg := "write to a byte slice that shares the memory of a string; copy the string first"
	if call, ok := instr.(ssa.CallInstruction); ok {
		msg = fmt.Sprintf("byte slice that shares the memory of a string is passed to %s, which writes to it; copy the string first",
			calleeName(call))
	}
	c.emitTogether(originBefore(instr, origin.Pos()), instr, more, report.RuleReadonlyMutation, instr.Pos(), msg,
		report.Evidence{Pos: origin.Pos(), Label: "byte slice made from a string"})
}

// calleeName returns a short name for the target of a call.
func calleeName(call ssa.CallInstruction) string {
	common := call.Common()
	if common.IsInvoke() {
		return common.Method.Name()
	}
	if callee := common.StaticCallee(); callee != nil {
		if obj, ok := callee.Object().(*types.Func); ok {
			if recv := obj.Signature().Recv(); recv != nil || obj.Pkg() == nil {
				return obj.Name()
			}
			return obj.Pkg().Name() + "." + obj.Name()
		}
		return callee.Name()
	}
	return common.Value.Name()
}

// originBefore returns the instruction with the position pos that gives a value and that always runs before use. It returns
// nil if there is none: the origin can be in another function, or on one of several paths to use.
func originBefore(use ssa.Instruction, pos token.Pos) ssa.Instruction {
	for b := use.Block(); b != nil && pos.IsValid(); b = b.Idom() {
		for _, instr := range b.Instrs {
			if _, ok := instr.(ssa.Value); ok && instr.Pos() == pos && engine.Dominates(instr, use) {
				return instr
			}
		}
	}
	return nil
}
