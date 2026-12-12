package checks

import (
	"fmt"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/goguard/internal/report"
	"github.com/ryanfowler/goguard/internal/unsafeaudit/provenance"
)

// checkReadOnly implements readonly-mutation: a write to a byte slice
// that shares the memory of a string. String memory is immutable, and
// the linker can place it in a read-only page.
//
// A write is a store to an element, or a call that writes through the
// slice: copy with the slice as destination, a callee whose summary
// says that it changes the parameter, or an interface method that fills
// a buffer by contract. Reads, and calls that only read, are not
// reported.
func (c *checker) checkReadOnly(fn *ssa.Function, instr ssa.Instruction) {
	switch x := instr.(type) {
	case *ssa.Store:
		ia, ok := x.Addr.(*ssa.IndexAddr)
		if !ok {
			return
		}
		if origin, ok := c.readOnly(ia.X); ok {
			c.emit(fn, report.RuleReadonlyMutation, x.Pos(),
				"write to a byte slice that shares the memory of a string; copy the string first",
				report.Evidence{Pos: origin.OriginPos, Label: "byte slice made from a string"})
		}
	case ssa.CallInstruction:
		for _, arg := range c.prov.Mutated(x) {
			if origin, ok := c.readOnly(arg); ok {
				c.emit(fn, report.RuleReadonlyMutation, instr.Pos(), fmt.Sprintf(
					"byte slice that shares the memory of a string is passed to %s, which writes to it; copy the string first",
					callName(x)),
					report.Evidence{Pos: origin.OriginPos, Label: "byte slice made from a string"})
				return
			}
		}
	}
}

func (c *checker) readOnly(v ssa.Value) (provenance.Provenance, bool) {
	p := c.prov.Of(v)
	return p, p.Kind == provenance.ProvReadOnlyBytes
}

// callName returns a short name for the target of a call.
func callName(call ssa.CallInstruction) string {
	common := call.Common()
	switch {
	case common.IsInvoke():
		return common.Method.Name()
	case common.StaticCallee() != nil:
		callee := common.StaticCallee()
		if obj, ok := callee.Object().(*types.Func); ok && obj.Pkg() != nil && obj.Signature().Recv() == nil {
			return obj.Pkg().Name() + "." + obj.Name()
		}
		return callee.Name()
	}
	if b, ok := common.Value.(*ssa.Builtin); ok {
		return b.Name()
	}
	return "a function value"
}

// checkLegacyHeader implements legacy-header: any use of
// reflect.SliceHeader or reflect.StringHeader. The garbage collector
// does not see the Data field of these types as a pointer.
func (c *checker) checkLegacyHeader(fn *ssa.Function, instr ssa.Instruction) {
	var t types.Type
	switch x := instr.(type) {
	case *ssa.Alloc:
		t = pointee(x.Type())
	case *ssa.Convert:
		t = pointee(x.Type())
	case *ssa.FieldAddr:
		t = pointee(x.X.Type())
	case *ssa.Field:
		t = x.X.Type()
	}
	if t == nil {
		return
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != "reflect" {
		return
	}
	var instead string
	switch named.Obj().Name() {
	case "SliceHeader":
		instead = "unsafe.Slice and unsafe.SliceData"
	case "StringHeader":
		instead = "unsafe.String and unsafe.StringData"
	default:
		return
	}
	c.emit(fn, report.RuleLegacyHeader, instr.Pos(), fmt.Sprintf(
		"reflect.%s is deprecated and unsafe with the garbage collector; use %s", named.Obj().Name(), instead))
}
