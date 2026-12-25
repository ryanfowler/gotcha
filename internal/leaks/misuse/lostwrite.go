package misuse

import (
	"fmt"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds writes to a field of a struct that is only a copy:
//
//	for _, item := range items {
//		item.done = true // items does not change
//	}

// CheckLostWrites reports the writes to a field of a copy that no code reads after the write.
func CheckLostWrites(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if variable, ok := instr.(*ssa.Alloc); ok {
					checkCopy(c, fn, variable)
				}
			}
		}
	}
}

// checkCopy reports the first lost write to a field of variable, if variable is a copy.
func checkCopy(c *inspect.Checker, fn *ssa.Function, variable *ssa.Alloc) {
	if _, ok := variable.Type().(*types.Pointer).Elem().Underlying().(*types.Struct); !ok {
		return
	}
	uses, ok := structUsesOf(variable)
	if !ok || len(uses.copies) != 1 || variable.Comment == "" {
		return
	}
	original, from := originalOf(fn, uses.copies[0])
	if original == "" {
		return
	}
	resets := func(instr ssa.Instruction) bool { return instr == uses.copies[0] }
	for _, write := range uses.writes {
		if isEmpty(write.Val) || keepsValue(write) {
			continue
		}
		read := false
		for _, use := range uses.reads {
			read = read || overlap(write.Addr, use.X) && engine.Reaches(write, use, resets, nil)
		}
		if !read {
			reportLostWrite(c, fn, variable, write, uses.copies[0], original, from)
			return
		}
	}
}

// IsEmpty reports whether v is nil, or a slice without elements. A write of it often only
// releases memory.
func isEmpty(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Const:
		return x.Value == nil
	case *ssa.MakeSlice:
		length, ok := x.Len.(*ssa.Const)
		return ok && length.Int64() == 0
	case *ssa.Slice:
		array, ok := x.X.(*ssa.Alloc)
		if !ok {
			return false
		}
		t, ok := array.Type().(*types.Pointer).Elem().Underlying().(*types.Array)
		return ok && t.Len() == 0
	}
	return false
}

// keepsValue reports whether write gives a field the value that the field already has:
//
//	files := item.files
//	sort.Strings(files)
//	item.files = files
func keepsValue(write *ssa.Store) bool {
	load, ok := write.Val.(*ssa.UnOp)
	return ok && load.Op == token.MUL && inspect.PathOf(load.X) == inspect.PathOf(write.Addr)
}

// structUses are the instructions that use a struct variable.
type structUses struct {
	copies []*ssa.Store // the stores of a complete struct
	writes []*ssa.Store // the stores of one field
	reads  []*ssa.UnOp  // the loads of the struct or of a part of it
}

// fieldPath returns the fields that lead from the struct variable to addr, from the outer to the inner one.
func fieldPath(addr ssa.Value) []*ssa.FieldAddr {
	field, ok := addr.(*ssa.FieldAddr)
	if !ok {
		return nil
	}
	return append(fieldPath(field.X), field)
}

// overlap reports whether a and b, two addresses in one struct variable, have common memory: they are equal,
// or one is a part of the other.
func overlap(a, b ssa.Value) bool {
	x, y := fieldPath(a), fieldPath(b)
	for i := range min(len(x), len(y)) {
		if x[i].Field != y[i].Field {
			return false
		}
	}
	return true
}

// structUsesOf returns the uses of variable. It returns false if other code can use the variable through its
// address.
func structUsesOf(variable *ssa.Alloc) (uses structUses, ok bool) {
	var follow func(addr ssa.Value) bool
	follow = func(addr ssa.Value) bool {
		for _, ref := range *addr.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef:
			case *ssa.Store:
				switch {
				case x.Val == addr:
					return false
				case addr == variable:
					uses.copies = append(uses.copies, x)
				default:
					uses.writes = append(uses.writes, x)
				}
			case *ssa.UnOp:
				uses.reads = append(uses.reads, x)
			case *ssa.FieldAddr:
				if !follow(x) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	return uses, follow(variable)
}

// originalOf returns a description of the object that the store copies, if a write to the copy looks like
// a write to this object. from describes the copy.
func originalOf(fn *ssa.Function, store *ssa.Store) (original, from string) {
	switch x := store.Val.(type) {
	case *ssa.Parameter:
		if fn.Signature.Recv() != nil && x == fn.Params[0] {
			return "the object of the caller", "the receiver is a copy because it is not a pointer"
		}
	case *ssa.UnOp:
		if element, ok := x.X.(*ssa.IndexAddr); ok && x.Op == token.MUL && isRangeIndex(element.Index) {
			return "the element", "the variable of the loop is a copy of the element"
		}
	case *ssa.Extract:
		switch x.Tuple.(type) {
		case *ssa.Next:
			if x.Index != 2 {
				break // the key
			}
			return "the map", "the variable of the loop is a copy of the element"
		case *ssa.Lookup:
			return "the map", "the lookup gives a copy of the element"
		}
	case *ssa.Lookup:
		return "the map", "the lookup gives a copy of the element"
	}
	return "", ""
}

// isRangeIndex reports whether index is the hidden index of a range loop.
func isRangeIndex(index ssa.Value) bool {
	next, ok := index.(*ssa.BinOp)
	if !ok || next.Op != token.ADD {
		return false
	}
	counter, ok := next.X.(*ssa.Phi)
	return ok && counter.Comment == "rangeindex"
}

func reportLostWrite(c *inspect.Checker, fn *ssa.Function, variable *ssa.Alloc, write, made *ssa.Store, original, from string) {
	name := variable.Comment
	for _, field := range fieldPath(write.Addr) {
		if v, ok := engine.FieldVar(field); ok {
			name += "." + v.Name()
		}
	}
	evidence := []report.Evidence{{Pos: write.Pos(), Label: "the code writes the field of the copy here", Kind: report.StepConflict}}
	if pos := engine.PosOf(made); pos.IsValid() {
		evidence = append([]report.Evidence{{Pos: pos, Label: "the code makes the copy here"}}, evidence...)
	}
	c.Emit(fn, report.RuleLostFieldWrite, write.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the code changes a field of a copy, and the change is lost",
		fmt.Sprintf("this code sets %s, but %s and no code reads it after this, so %s keeps the old value; write to the original, or use a pointer", name, from, original), evidence)
}
