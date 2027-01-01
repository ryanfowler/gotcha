package security

import (
	"go/constant"
	"go/token"
	"go/types"
	"iter"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// maxCommandLines limits the number of command lines for one call. Code that adds arguments only sometimes can have many.
const maxCommandLines = 32

// maxArguments limits the length of a command line. Code that adds a list to itself can have a very long one.
const maxArguments = 1000

// A commandLine is a program and its arguments. A value with the type []string stands for arguments that are not known.
type commandLine []ssa.Value

// commandLines returns the command lines that call possibly starts, also with a function such as
//
//	func git(dir string, args ...string) error { return exec.Command("git", append([]string{"-C", dir}, args...)...).Run() }
func (t *textUses) commandLines(call *ssa.Call) []commandLine {
	callee := engine.CalleeOf(&call.Call)
	if callee == nil {
		return nil
	}
	var start commandLine
	var list ssa.Value
	if makesCommand.HasFunc(callee) {
		args := call.Call.Args[len(call.Call.Args)-2:] // without the context
		start, list = commandLine{args[0]}, args[1]
	} else if fact := t.runs(callee); fact != nil {
		if list = inspect.ArgumentOf(call, fact.Param); list == nil {
			return nil
		}
		for _, arg := range fact.Before {
			if arg.Param < 0 {
				start = append(start, ssa.NewConst(constant.MakeString(arg.Text), types.Typ[types.String]))
			} else if value := inspect.ArgumentOf(call, arg.Param); value != nil {
				start = append(start, value)
			} else {
				return nil
			}
		}
	} else {
		return nil
	}
	lines := listsOf(list, new(inspect.LoopSearch[[]commandLine]))
	for i := range lines {
		lines[i] = slices.Concat(start, lines[i])
	}
	return lines
}

// listsOf returns the lists of texts that v possibly is. The code can add elements with append, and only sometimes. search
// has the lists of the values with more than one origin.
func listsOf(v ssa.Value, search *inspect.LoopSearch[[]commandLine]) []commandLine {
	v = engine.Origin(v)
	unknown := []commandLine{{v}}
	switch x := v.(type) {
	case *ssa.Const:
		return []commandLine{nil} // a nil slice
	case *ssa.MakeSlice:
		if hasZeroLength(x.Len) {
			return []commandLine{nil}
		}
	case *ssa.Slice:
		if hasZeroLength(x.High) {
			return []commandLine{nil}
		}
		if list := inspect.ElementsOf(x); list != nil {
			return []commandLine{list}
		}
	case *ssa.Phi:
		return search.Of(x, unknown, func() (lists []commandLine) {
			for _, edge := range x.Edges {
				if lists = append(lists, listsOf(edge, search)...); len(lists) > maxCommandLines {
					return unknown
				}
			}
			return lists
		})
	case *ssa.Call:
		if builtin, ok := x.Call.Value.(*ssa.Builtin); !ok || builtin.Name() != "append" {
			return unknown
		}
		return search.Of(x, unknown, func() (lists []commandLine) { // args = append(args, args...) uses args two times
			starts, ends := listsOf(x.Call.Args[0], search), listsOf(x.Call.Args[1], search)
			if len(starts)*len(ends) > maxCommandLines {
				return unknown
			}
			for _, start := range starts {
				for _, end := range ends {
					if len(start)+len(end) > maxArguments {
						return unknown
					}
					lists = append(lists, slices.Concat(start, end))
				}
			}
			return lists
		})
	}
	return unknown
}

// hasZeroLength reports whether v is the constant 0. v is a length, and can be nil.
func hasZeroLength(v ssa.Value) bool {
	k, ok := v.(*ssa.Const)
	return ok && k.Value != nil && k.Int64() == 0
}

// addRunner adds the fact that fn starts a program with the arguments in a parameter. It reports whether the fact is new.
func (t *textUses) addRunner(fn *ssa.Function) bool {
	obj, ok := fn.Object().(*types.Func)
	if !ok || t.runners[obj.Origin()] != nil {
		return false
	}
	for _, param := range fn.Params {
		if !inspect.IsTextList(param.Type()) || !t.onlyPasses(param, nil, make(map[ssa.Value]bool)) {
			continue
		}
		for call := range callsIn(fn) {
			for _, line := range t.commandLines(call) {
				end := slices.Index(line, ssa.Value(param))
				if end < 0 {
					continue
				}
				if before, ok := programArguments(fn, line[:end]); ok {
					at := inspect.ShortPosition(t.pass.Fset.Position(call.Pos()))
					if fact := t.runs(engine.CalleeOf(&call.Call)); fact != nil {
						at = fact.At
					}
					t.runners[obj.Origin()] = &facts.RunsArguments{Param: paramIndex(fn, param), Before: before, At: at}
					return true
				}
			}
		}
	}
	return false
}

// callsIn returns the calls in fn, without go and defer.
func callsIn(fn *ssa.Function) iter.Seq[*ssa.Call] {
	return func(yield func(*ssa.Call) bool) {
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			return ok && !yield(call)
		})
	}
}

// paramIndex returns the index of v in the parameters of fn, without the receiver. It is negative if v is not one of them.
func paramIndex(fn *ssa.Function, v ssa.Value) int {
	param, _ := v.(*ssa.Parameter)
	index := slices.Index(fn.Params, param)
	return index - (len(fn.Params) - fn.Signature.Params().Len())
}

// programArguments describes args, which fn gives to a program, for its callers. It is false if the number of the
// arguments is not known.
func programArguments(fn *ssa.Function, args []ssa.Value) (described []facts.ProgramArgument, ok bool) {
	for _, arg := range args {
		if inspect.IsTextList(arg.Type()) {
			return nil, false
		}
		arg = engine.Origin(arg)
		argument := facts.ProgramArgument{Param: -1}
		if i := paramIndex(fn, arg); i >= 0 {
			argument.Param = i
		} else {
			argument.Text = textOf(arg)
		}
		described = append(described, argument)
	}
	return described, true
}

// onlyPasses reports whether the code only gives list to a program, and does not examine its elements. examines, if it
// is not nil, reports the command lines whose program examines them. seen has the values that the search already followed: the
// first use that is not permitted ends the complete search.
func (t *textUses) onlyPasses(list ssa.Value, examines func(commandLine) bool, seen map[ssa.Value]bool) bool {
	if seen[list] {
		return true
	}
	seen[list] = true
	return !slices.ContainsFunc(*list.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef:
			return false
		case *ssa.MakeInterface: // for a message
			return false
		case *ssa.Phi:
			return !t.onlyPasses(x, examines, seen)
		case *ssa.UnOp: // a load from a variable that the code assigns
			return x.Op != token.MUL || !t.onlyPasses(x, examines, seen)
		case *ssa.Store:
			return x.Addr != list && (!isLocal(x.Addr) || !t.onlyPasses(x.Addr, examines, seen))
		case *ssa.Slice:
			return !hasZeroLength(x.High) && (x.Low != nil || x.High != nil) || !t.onlyPasses(x, examines, seen)
		case *ssa.MakeClosure:
			for i, bound := range x.Bindings {
				if bound == list && !t.onlyPasses(x.Fn.(*ssa.Function).FreeVars[i], examines, seen) {
					return true
				}
			}
			return false
		case *ssa.Call:
			if builtin, ok := x.Call.Value.(*ssa.Builtin); ok {
				return builtin.Name() != "len" && (builtin.Name() != "append" || !t.onlyPasses(x, examines, seen))
			}
			return !t.takesArguments(x, list, examines) && inspect.CalleeName(x) != "strings.Join" && !onlyRecords(x)
		}
		return true
	})
}

func isLocal(v ssa.Value) bool {
	_, ok := v.(*ssa.Alloc)
	return ok
}

// takesArguments reports whether call gives list to a program that does not examine it.
func (t *textUses) takesArguments(call *ssa.Call, list ssa.Value, examines func(commandLine) bool) bool {
	callee := engine.CalleeOf(&call.Call)
	if callee == nil || examines != nil && slices.ContainsFunc(t.commandLines(call), examines) {
		return false
	}
	fact := t.runs(callee)
	return makesCommand.HasFunc(callee) || fact != nil && inspect.ArgumentOf(call, fact.Param) == list
}

// runs returns the fact for fn, or nil. It is also nil for the functions in makesCommand.
func (t *textUses) runs(fn *types.Func) *facts.RunsArguments {
	fn = fn.Origin()
	if fact := t.runners[fn]; fact != nil || fn.Pkg() == nil || fn.Pkg() == t.pass.Pkg {
		return fact
	}
	if !hasParameter(fn.Signature(), inspect.IsTextList) || makesCommand.HasFunc(fn) {
		return nil
	}
	if fact := new(facts.RunsArguments); t.pass.ImportObjectFact(fn, fact) {
		return fact
	}
	return nil
}
