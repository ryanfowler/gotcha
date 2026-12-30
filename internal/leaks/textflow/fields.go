package textflow

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// maxFieldUses is the number of parts of a struct in a fact. A function that uses more of them counts as one that uses the full struct.
const maxFieldUses = 20

// findFieldUses finds the functions that use only some fields of a struct in a parameter, such as
//
//	func (u *User) Validate() error { if u.Name == "" { return errNoName }; return nil }
//
// Validate then does not examine the other fields, and does not change them.
func (f *Flow) findFieldUses(funcs []*ssa.Function) {
	funcs = slices.DeleteFunc(slices.Clone(funcs), func(fn *ssa.Function) bool {
		object, ok := fn.Object().(*types.Func)
		return !ok || object.Pkg() != f.pass.Pkg || len(fn.Blocks) == 0 || !slices.ContainsFunc(fn.Params, func(param *ssa.Parameter) bool { return isStruct(param.Type()) })
	})
	for _, fn := range funcs {
		f.fields[fn.Object().(*types.Func)] = &facts.FieldUses{Params: make([][]string, len(fn.Params))}
	}
	engine.Repeat(funcs, func(fn *ssa.Function) (changed bool) {
		fact := f.fields[fn.Object().(*types.Func)]
		for i, param := range fn.Params {
			f.eachUse(param, "", nil, 0, func(path Path) {
				uses := fact.Params[i]
				if path.isTooLong() { // as in n.Next.Next.Next, which has no end if the function calls itself for n.Next
					path, _ = path.cut()
				}
				if len(uses) == maxFieldUses {
					path = ""
				}
				if slices.ContainsFunc(uses, func(known string) bool { _, ok := path.within(Path(known)); return ok }) {
					return
				}
				if changed = true; path == "" {
					uses = nil
				}
				fact.Params[i] = append(uses, string(path))
			})
		}
		return changed
	})
	for fn, fact := range f.fields {
		f.pass.ExportObjectFact(fn, fact)
	}
}

// isStruct reports whether t is a struct, or points to one.
func isStruct(t types.Type) bool {
	if pointer, ok := t.Underlying().(*types.Pointer); ok {
		t = pointer.Elem()
	}
	_, ok := t.Underlying().(*types.Struct)
	return ok
}

// eachUse calls visit for each part of a parameter that the function reads, changes, or gives to code that is not known. v has the part
// at path, or its address. from is the value that the code copied to the variable v, or nil.
func (f *Flow) eachUse(v ssa.Value, path Path, from ssa.Value, depth int, visit func(Path)) {
	if _, isField := v.(*ssa.FieldAddr); !isField && !isStruct(v.Type()) || depth == inspect.MaxTextSteps {
		visit(path)
		return
	}
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.FieldAddr:
			f.eachUse(x, path+fieldPath(x.X.Type(), x.Field), nil, depth+1, visit)
			continue
		case *ssa.Field:
			f.eachUse(x, path+fieldPath(x.X.Type(), x.Field), nil, depth+1, visit)
			continue
		case *ssa.UnOp:
			f.eachUse(x, path, nil, depth+1, visit)
			continue
		case *ssa.BinOp:
			if engine.IsNilConst(x.X) || engine.IsNilConst(x.Y) {
				continue
			}
		case *ssa.Store:
			if x.Addr == v && x.Val == from && from != nil {
				continue
			}
			if copied, ok := x.Addr.(*ssa.Alloc); ok && x.Val == v {
				f.eachUse(copied, path, v, depth+1, visit)
				continue
			}
		case *ssa.Call:
			if x.Call.Value != v {
				for i, arg := range x.Call.Args {
					if arg == v {
						for _, part := range f.partsOf(engine.CalleeOf(&x.Call), i) {
							visit(path + Path(part))
						}
					}
				}
				continue
			}
		}
		visit(path)
	}
}

// partsOf returns the paths of the parts that fn uses of the argument with the index i, which also counts the receiver. The empty path is
// the full argument, for a function that is not known.
func (f *Flow) partsOf(fn *types.Func, i int) []string {
	if fn != nil && fn.Pkg() != nil {
		fact := f.fields[fn.Origin()]
		if fact == nil {
			fact = new(facts.FieldUses)
			f.pass.ImportObjectFact(fn.Origin(), fact)
		}
		if i < len(fact.Params) {
			return fact.Params[i]
		}
	}
	return []string{""}
}
