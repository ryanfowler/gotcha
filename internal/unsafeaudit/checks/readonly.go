package checks

import (
	"fmt"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/unsafeaudit/provenance"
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
			c.emitTogether(originBefore(x, origin.OriginPos), x, mixed(origin), report.RuleReadonlyMutation, x.Pos(),
				"write to a byte slice that shares the memory of a string; copy the string first",
				report.Evidence{Pos: origin.OriginPos, Label: "byte slice made from a string"})
		}
	case ssa.CallInstruction:
		for _, arg := range c.prov.Mutated(x) {
			if origin, ok := c.readOnly(arg); ok {
				c.emitTogether(originBefore(instr, origin.OriginPos), instr, mixed(origin), report.RuleReadonlyMutation, instr.Pos(), fmt.Sprintf(
					"byte slice that shares the memory of a string is passed to %s, which writes to it; copy the string first",
					provenance.CalleeName(x)),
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

// mixed returns the assumption about a slice that shares the memory of a string only on some paths, if there is one.
func mixed(origin provenance.Provenance) []string {
	if !origin.Sometimes {
		return nil
	}
	return []string{"The slice has the memory of the string at this time. On other paths, it has no such memory."}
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

// checkLegacyHeader implements legacy-header: a slice or a string made from
// a variable of type reflect.SliceHeader or reflect.StringHeader, as in
//
//	h := reflect.SliceHeader{Data: p, Len: n, Cap: n}
//	b := *(*[]byte)(unsafe.Pointer(&h))
//
// The Data field of such a variable is a uintptr, and the garbage
// collector can free the memory behind it before b exists. The other
// direction, a *reflect.SliceHeader that refers to a real slice, is valid
// and not reported; see rule 6 of package unsafe. A header of memory that
// Go does not manage, such as a mapped file, is safe too. The check reports
// only a header that visibly gets the address of Go memory.
func (c *checker) checkLegacyHeader(fn *ssa.Function, instr ssa.Instruction) {
	back, ok := instr.(*ssa.Convert)
	if !ok || !isUnsafePointer(back.X.Type()) {
		return
	}
	fwd, ok := back.X.(*ssa.Convert)
	if !ok {
		return
	}
	header, ok := fwd.X.(*ssa.Alloc)
	if !ok || !c.headerOfGoMemory(header) || keepsAlive(fn) {
		return
	}
	var name, instead string
	switch to := pointee(back.Type()); {
	case engine.IsNamed(pointee(header.Type()), "reflect", "SliceHeader") && isSlice(to):
		name, instead = "SliceHeader", "unsafe.Slice"
	case engine.IsNamed(pointee(header.Type()), "reflect", "StringHeader") && isString(to):
		name, instead = "StringHeader", "unsafe.String"
	default:
		return
	}
	c.emit(fn, report.RuleLegacyHeader, instr.Pos(), fmt.Sprintf(
		"a variable of type reflect.%s does not keep its data alive; the garbage collector can free the data before this conversion; use %s", name, instead))
}

// headerOfGoMemory reports whether the code puts the address of Go memory
// in the header: a uintptr made from a Go pointer, or the Data field of the
// header of a real slice or string.
func (c *checker) headerOfGoMemory(header *ssa.Alloc) bool {
	return c.headerOfGoMemorySeen(header, nil)
}

func (c *checker) headerOfGoMemorySeen(header *ssa.Alloc, seen map[*ssa.Alloc]bool) bool {
	if seen[header] {
		return false
	}
	if seen == nil {
		seen = make(map[*ssa.Alloc]bool)
	}
	seen[header] = true
	ofValue := func(addr ssa.Value) bool {
		view, ok := addr.(*ssa.Convert)
		return ok && isUnsafePointer(view.X.Type())
	}
	for _, ref := range *header.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			load, ok := x.Val.(*ssa.UnOp)
			if !ok || x.Addr != header {
				continue
			}
			if ofValue(load.X) { // h := *(*reflect.SliceHeader)(unsafe.Pointer(&b))
				return true
			}
			// SSA form can build a composite literal in a variable of its own.
			if lit, ok := load.X.(*ssa.Alloc); ok && lit != header && lit.Comment == "complit" && c.headerOfGoMemorySeen(lit, seen) {
				return true
			}
		case *ssa.FieldAddr:
			if x.Field != 0 {
				continue
			}
			for _, use := range *x.Referrers() {
				store, ok := use.(*ssa.Store)
				if !ok {
					continue
				}
				if c.prov.Of(store.Val).Kind == provenance.ProvDerivedUintptr {
					return true
				}
				if load, ok := store.Val.(*ssa.UnOp); ok {
					if data, ok := load.X.(*ssa.FieldAddr); ok && data.Field == 0 && ofValue(data.X) {
						return true
					}
				}
			}
		}
	}
	return false
}

// keepsAlive reports whether fn calls runtime.KeepAlive (directly or via defer).
// The check does not find out what the call keeps alive.
func keepsAlive(fn *ssa.Function) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			var call ssa.CallInstruction
			switch x := instr.(type) {
			case *ssa.Call:
				call = x
			case *ssa.Defer:
				call = x
			default:
				continue
			}
			if engine.SSAFuncIs(call.Common().StaticCallee(), "runtime.KeepAlive") {
				return true
			}
		}
	}
	return false
}

func isSlice(t types.Type) bool {
	if t == nil {
		return false
	}
	_, ok := t.Underlying().(*types.Slice)
	return ok
}

func isString(t types.Type) bool {
	if t == nil {
		return false
	}
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&types.IsString != 0
}
