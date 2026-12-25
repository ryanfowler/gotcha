package errcheck

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckNilMapWrites reports a write to a map that no code makes. Such a write panics:
//
//	type cache struct{ items map[string]item } // no code assigns items
//
//	func (c *cache) add(i item) { c.items[i.id] = i }
func CheckNilMapWrites(c *inspect.Checker) {
	var made map[*types.Var]bool // the fields that can have a map
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				write, ok := instr.(*ssa.MapUpdate)
				if !ok || inspect.UnreachableBlock(b) || engine.Excluded(b) {
					continue
				}
				if engine.IsNilConst(write.Map) && !guardedNonNil(write) {
					c.Emit(fn, report.RuleNilMapWrite, write.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
						"the code writes to a nil map",
						"the map is nil, so this write panics; make the map before you write to it",
						[]report.Evidence{
							{Pos: write.Pos(), Label: "this write panics", Kind: report.StepConflict},
						})
					continue
				}
				if made == nil {
					made = assignedFields(c)
				}
				if name, declared := neverMade(write.Map, made); name != "" {
					c.Emit(fn, report.RuleNilMapWrite, write.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
						"the code writes to the nil map "+name,
						"no code makes the map "+name+", so it is nil and this write panics; make the map before you write to it",
						[]report.Evidence{
							{Pos: declared, Label: "the code declares the map here, and no code assigns it"},
							{Pos: write.Pos(), Label: "this write panics", Kind: report.StepConflict},
						})
				}
			}
		}
	}
}

// guardedNonNil reports whether a dominating branch requires a nil constant to be non-nil,
// making write unreachable.
func guardedNonNil(write *ssa.MapUpdate) bool {
	guarded := false
	engine.Conditions(write, func(branch *ssa.If, holds bool) {
		cmp, ok := branch.Cond.(*ssa.BinOp)
		if !ok || (cmp.Op != token.EQL && cmp.Op != token.NEQ) {
			return
		}
		if engine.IsNilConst(cmp.X) && engine.IsNilConst(cmp.Y) && (cmp.Op == token.NEQ) == holds {
			guarded = true
		}
	})
	return guarded
}

// fieldOf returns the struct field selected by f.
func fieldOf(f *ssa.Field) (*types.Var, bool) {
	st, ok := f.X.Type().Underlying().(*types.Struct)
	if !ok || f.Field < 0 || f.Field >= st.NumFields() {
		return nil, false
	}
	return st.Field(f.Field), true
}

// neverMade returns the name and the declaration of the variable or the field that has the map m, if no code assigns
// it.
func neverMade(m ssa.Value, made map[*types.Var]bool) (name string, declared token.Pos) {
	if field, ok := m.(*ssa.Field); ok {
		if v, ok := fieldOf(field); ok && !v.Exported() && !made[v.Origin()] && field.Parent().Pkg != nil && v.Pkg() == field.Parent().Pkg.Pkg {
			return v.Name(), v.Pos()
		}
		return "", token.NoPos
	}
	load, ok := m.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return "", token.NoPos
	}
	switch addr := load.X.(type) {
	case *ssa.FieldAddr:
		field, ok := engine.FieldVar(addr)
		if ok && !field.Exported() && !made[field.Origin()] && addr.Parent().Pkg != nil && field.Pkg() == addr.Parent().Pkg.Pkg {
			return field.Name(), field.Pos()
		}
	case *ssa.Global:
		v, ok := addr.Object().(*types.Var)
		if ok && !v.Exported() && !made[v] && addr.Pkg == load.Parent().Pkg {
			return v.Name(), v.Pos()
		}
	}
	return "", token.NoPos
}

// assignedFields returns the fields and the package variables that code can assign: it stores a value, or it uses the
// address for more than a read. It also returns those that code compares with nil: this code expects that the map can
// be nil.
func assignedFields(c *inspect.Checker) map[*types.Var]bool {
	assigned := map[*types.Var]bool{}
	funcs := c.Prog.Funcs
	if len(funcs) > 0 && funcs[0].Pkg != nil {
		if init := funcs[0].Pkg.Func("init"); init != nil {
			funcs = append(funcs[:len(funcs):len(funcs)], init) // sets the package variables
		}
	}
	var operands []*ssa.Value
	for _, fn := range funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if addr, ok := instr.(*ssa.FieldAddr); ok {
					if field, ok := engine.FieldVar(addr); ok && isMap(field.Type()) && !onlyRead(addr) {
						assigned[field.Origin()] = true
					}
				}
				if f, ok := instr.(*ssa.Field); ok {
					if field, ok := fieldOf(f); ok && isMap(field.Type()) && len(inspect.NilCheckEdges(f, true)) > 0 {
						assigned[field.Origin()] = true
					}
				}
				operands = instr.Operands(operands[:0])
				for _, op := range operands {
					if global, ok := (*op).(*ssa.Global); ok && (!isLoad(instr) || len(inspect.NilCheckEdges(instr.(*ssa.UnOp), true)) > 0) {
						if v, ok := global.Object().(*types.Var); ok {
							assigned[v] = true
						}
					}
				}
			}
		}
	}
	return assigned
}

func isMap(t types.Type) bool {
	_, ok := t.Underlying().(*types.Map)
	return ok
}

func isLoad(instr ssa.Instruction) bool {
	load, ok := instr.(*ssa.UnOp)
	return ok && load.Op == token.MUL
}

// onlyRead reports whether the code only loads the value at addr, and does not compare it with nil.
func onlyRead(addr ssa.Value) bool {
	for _, ref := range *addr.Referrers() {
		if _, debug := ref.(*ssa.DebugRef); debug {
			continue
		}
		if !isLoad(ref) || len(inspect.NilCheckEdges(ref.(*ssa.UnOp), true)) > 0 {
			return false
		}
	}
	return true
}
