package misuse

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// A check that shows only the length 2 before the index 2 is a defect if the list can have 2 elements. The check alone does not show
// this, because the source of the list possibly excludes this length:
//
//	parts := strings.Split(address, ".") // each length is possible
//	rgb := color.Params()                // possibly always 0, 1, or 3 elements

// givesEachLength matches the functions of the standard library that give a list whose length depends only on data from outside.
var givesEachLength = engine.NewFuncSet(map[string]string{
	"strings bytes":          "Split SplitN SplitAfter SplitAfterN Fields FieldsFunc",
	"flag (*flag.FlagSet)":   "Args",
	"os":                     "ReadFile ReadDir",
	"io":                     "ReadAll",
	"path/filepath":          "Glob",
	"(*encoding/csv.Reader)": "Read ReadAll",
})

// listSource looks for a source that gives a list with a length from least to most.
type listSource struct {
	c           *inspect.Checker
	least, most int64
	seen        map[ssa.Value]bool
}

// canHaveLength reports whether the code shows a source that can give list a length from least to most.
func canHaveLength(c *inspect.Checker, list ssa.Value, least, most int64) bool {
	if inspect.IsString(list.Type()) {
		return true // few texts have a fixed length
	}
	return (&listSource{c, least, most, make(map[ssa.Value]bool)}).gives(list)
}

func (s *listSource) gives(v ssa.Value) bool {
	v = engine.Origin(v)
	if s.seen[v] {
		return false
	}
	s.seen[v] = true
	switch x := v.(type) {
	case *ssa.UnOp:
		variable, ok := x.X.(*ssa.Global)
		return ok && x.Op == token.MUL && variable.RelString(nil) == "os.Args"
	case *ssa.Convert:
		return inspect.IsString(x.X.Type())
	case *ssa.Phi:
		return slices.ContainsFunc(x.Edges, s.gives)
	case *ssa.Slice:
		if array, ok := x.X.Type().Underlying().(*types.Pointer); ok {
			t, ok := array.Elem().Underlying().(*types.Array)
			return ok && s.least <= t.Len() && t.Len() <= s.most
		}
		return s.gives(x.X)
	case *ssa.MakeSlice:
		length, ok := x.Len.(*ssa.Const)
		return !ok || s.least <= length.Int64() && length.Int64() <= s.most
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		return ok && s.resultOf(call, x.Index)
	case *ssa.Call:
		return s.resultOf(x, 0)
	case *ssa.Parameter:
		return s.argument(x)
	}
	return false
}

func (s *listSource) resultOf(call *ssa.Call, i int) bool {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return inspect.IsBuiltin(&call.Call, "append") // the code makes the list
	}
	return givesEachLength.HasSSAFunc(callee) && i == 0 || slices.ContainsFunc(callee.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		return ok && s.gives(engine.ReturnedValue(ret, i))
	})
}

// argument reports whether a caller can give param such a list. Each program can call an exported function of a library.
func (s *listSource) argument(param *ssa.Parameter) bool {
	fn := param.Parent()
	if obj, ok := fn.Object().(*types.Func); ok && obj.Exported() && obj.Pkg().Name() != "main" {
		return true
	}
	i := slices.Index(fn.Params, param)
	calls, _ := s.c.Prog.CallsOf(fn)
	return slices.ContainsFunc(calls, func(call ssa.CallInstruction) bool {
		return i < len(call.Common().Args) && s.gives(call.Common().Args[i])
	}) || s.onlyCallback(fn)
}

// onlyCallback reports whether the code puts fn in a field of an object of a library, and no other function with the same parameters.
// Such a second function possibly examines the list first, as Args of a cobra command:
//
//	&cobra.Command{Args: cobra.ExactArgs(2), RunE: run}
func (s *listSource) onlyCallback(fn *ssa.Function) bool {
	found, other := false, false
	for _, in := range s.c.FuncsAndInit() {
		engine.AnyInstr(in, func(instr ssa.Instruction) bool {
			object := fieldThatGets(instr, func(v ssa.Value) bool { return engine.FuncValue(engine.Origin(v)) == fn })
			if object == nil {
				return false
			}
			found = true
			other = other || engine.AnyInstr(in, func(instr ssa.Instruction) bool {
				return fieldThatGets(instr, func(v ssa.Value) bool {
					sig, ok := v.Type().Underlying().(*types.Signature)
					return ok && !engine.IsNilConst(v) && engine.FuncValue(engine.Origin(v)) != fn && types.Identical(sig.Params(), fn.Signature.Params())
				}) == object
			})
			return false
		})
	}
	return found && !other
}

// fieldThatGets returns the object if instr stores a value for which is is true in one of its fields, or nil.
func fieldThatGets(instr ssa.Instruction, is func(ssa.Value) bool) ssa.Value {
	store, ok := instr.(*ssa.Store)
	if !ok {
		return nil
	}
	field, ok := store.Addr.(*ssa.FieldAddr)
	if !ok || !is(store.Val) {
		return nil
	}
	return engine.Origin(field.X)
}
