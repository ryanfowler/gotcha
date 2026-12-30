package security

import (
	"fmt"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/leaks/textflow"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// parsesNumber matches the functions that give the number in a text.
	parsesNumber = engine.NewFuncSet(map[string]string{"strconv": "Atoi ParseInt ParseUint"})
	// givesNumber matches the functions that give a number of a request.
	givesNumber = engine.NewFuncSet(map[string]string{
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx)": "QueryInt ParamsInt",
	})
	// findsNumber matches the functions that search a number in a list of permitted numbers.
	findsNumber = engine.NewFuncSet(map[string]string{"slices": "Contains BinarySearch"})
	// permitsLarge has the options of a validator that each large number can satisfy.
	permitsLarge = inspect.Words("required omitempty omitnil numeric number min gt gte dive")
	// sizeTextFlow follows the text of a request to the function that gives its number.
	sizeTextFlow = requestFlow{
		gives:  givesRequestText,
		builds: sqlBuilds,
		uses: func(call *ssa.Call, name string, _ ssa.Value) bool {
			return parsesNumber.Has(name) || name == "errors.New"
		},
	}
)

// isLargeInteger reports whether t is an integer with 64 bits. A smaller number cannot give the size of the full memory.
func isLargeInteger(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && slices.Contains([]types.BasicKind{types.Int, types.Int64, types.Uint, types.Uint64}, basic.Kind())
}

// numberIn returns the number for which isSource is true, if v is this number, or a larger number that the code calculates
// from it. It returns nil if there is no such number.
func numberIn(v ssa.Value, isSource func(ssa.Value) bool) ssa.Value {
	return numberInSeen(v, isSource, make(map[ssa.Value]bool))
}

func numberInSeen(v ssa.Value, isSource func(ssa.Value) bool, seen map[ssa.Value]bool) ssa.Value {
	v = engine.Origin(v)
	if seen[v] || !isLargeInteger(v.Type()) {
		return nil
	}
	seen[v] = true
	if isSource(v) {
		return v
	}
	switch x := v.(type) {
	case *ssa.Convert:
		return numberInSeen(x.X, isSource, seen)
	case *ssa.Phi:
		for _, edge := range x.Edges {
			if number := numberInSeen(edge, isSource, seen); number != nil {
				return number
			}
		}
	case *ssa.BinOp:
		if x.Op == token.ADD || x.Op == token.MUL {
			if number := numberInSeen(x.X, isSource, seen); number != nil {
				return number
			}
			return numberInSeen(x.Y, isSource, seen)
		}
	}
	return nil
}

// limitsNumber reports whether the code possibly refuses or changes a large number v before at.
func limitsNumber(v ssa.Value, at ssa.Instruction) bool {
	return limitsNumberSeen(v, at, make(map[ssa.Value]bool))
}

func limitsNumberSeen(v ssa.Value, at ssa.Instruction, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return false
	}
	seen[v] = true
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.Convert, *ssa.ChangeType, *ssa.Phi:
			return limitsNumberSeen(x.(ssa.Value), at, seen)
		case *ssa.UnOp:
			return x.Op != token.SUB && limitsNumberSeen(x, at, seen)
		case *ssa.BinOp:
			other := x.X
			if other == v {
				other = x.Y
			}
			number, isConst := inspect.IntConst(other)
			switch x.Op {
			case token.LSS, token.LEQ, token.GTR, token.GEQ, token.EQL, token.NEQ:
				// The other tests only refuse a number that is too small, or come after the memory, as in a loop.
				return (!isConst || number > 1) && canPrecede(x, at)
			}
			return limitsNumberSeen(x, at, seen)
		case *ssa.Store:
			variable, ok := x.Addr.(*ssa.Alloc)
			return ok && x.Val == v && slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
				if load, ok := ref.(*ssa.UnOp); ok {
					return limitsNumberSeen(load, at, seen)
				}
				_, captured := ref.(*ssa.MakeClosure)
				return captured
			})
		case *ssa.Slice, *ssa.IndexAddr, *ssa.Index:
			return canPrecede(ref, at) // a large number causes a panic here, from which a server recovers
		case *ssa.Lookup:
			return canPrecede(ref, at) // a map can have the permitted numbers
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call) // nil for a function in a variable
			fromStdlib := callee != nil && callee.Pkg() != nil && engine.IsStdlibPkg(callee.Pkg().Path())
			return x != at && (!fromStdlib || findsNumber.HasFunc(callee)) && inspect.CanRefuse(x) && canPrecede(x, at)
		}
		return false
	})
}

// canPrecede reports whether at possibly runs after instr. An instruction of a different function, such as the function that
// makes a closure, can run before at.
func canPrecede(instr, at ssa.Instruction) bool {
	return instr.Parent() != at.Parent() || inspect.CanFollow(instr, at)
}

// maxNumberCalls is the number of functions that the rule follows to find the request.
const maxNumberCalls = 2

// requestNumber returns the number of a request in v, if the code does not limit it before at. The result is nil if there
// is no such number. from has the calls that lead to this function, from the last call to the first call.
func (m *memoryUses) requestNumber(v ssa.Value, at ssa.Instruction, from []*ssa.Call) ssa.Value {
	number := numberIn(v, func(v ssa.Value) bool { return m.isRequestNumber(v, from) })
	if number == nil {
		return nil
	}
	if load, ok := number.(*ssa.UnOp); ok {
		sent, input, fill := sentField(load, load.X.(*ssa.FieldAddr))
		limits := func(v ssa.Value) bool { return limitsNumber(v, at) }
		if refusesNumber(engine.Frame(load.Parent()), sent, input, fill, limits) {
			return nil
		}
	} else if limitsNumber(number, at) {
		return nil
	}
	return number
}

// isRequestNumber reports whether v is a number that a client selects. from is as in requestNumber.
func (m *memoryUses) isRequestNumber(v ssa.Value, from []*ssa.Call) bool {
	result := 0
	if extract, ok := v.(*ssa.Extract); ok {
		v, result = extract.Tuple, extract.Index
	}
	switch x := v.(type) {
	case *ssa.UnOp:
		addr, ok := x.X.(*ssa.FieldAddr)
		if !ok || !takesNumber(addr, permitsLarge) {
			return false
		}
		_, _, fill := sentField(x, addr)
		return fill != nil
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		if parsesNumber.HasFunc(callee) {
			if len(x.Call.Args) == 3 {
				if bits, ok := inspect.IntConst(x.Call.Args[2]); !ok || bits != 0 && bits != 64 {
					return false
				}
			}
			return result == 0 && isRequestText(x.Call.Args[0], x, from)
		}
		if givesNumber.HasFunc(callee) {
			return result == 0
		}
		fn := x.Call.StaticCallee()
		return len(from) < maxNumberCalls && fn != nil && fn.Pkg != nil && fn.Pkg.Pkg == m.pass.Pkg &&
			m.returnsNumber(fn, result, append([]*ssa.Call{x}, from...))
	}
	return false
}

// isRequestText reports whether v is a text of a request that the code does not examine before the call at, also in a
// parameter of a function such as func parseLimit(text string, other int) int. from is as in requestNumber.
func isRequestText(v ssa.Value, at *ssa.Call, from []*ssa.Call) bool {
	flow := sizeTextFlow
	flow.uses = func(call *ssa.Call, name string, arg ssa.Value) bool {
		return call == at || sizeTextFlow.uses(call, name, arg)
	}
	if text := flow.source(v, 0); text != nil {
		return !flow.examines(text) && !limitsTextLength(text, at)
	}
	if len(from) == 0 {
		return false
	}
	for i, param := range from[0].Call.StaticCallee().Params {
		if flow.parameter = param; flow.source(v, 0) != nil && !flow.examines(param) && !limitsTextLength(param, at) {
			return isRequestText(from[0].Call.Args[i], from[0], from[1:])
		}
	}
	return false
}

// limitsTextLength reports whether the code possibly refuses a long text before at, as in if len(text) > 3 { return }. A short
// text cannot give a large number.
func limitsTextLength(text ssa.Value, at *ssa.Call) bool {
	return slices.ContainsFunc(*text.Referrers(), func(ref ssa.Instruction) bool {
		call, ok := ref.(*ssa.Call)
		return ok && inspect.IsBuiltin(&call.Call, "len") && limitsNumber(call, at)
	})
}

// returnsNumber reports whether a result of fn is a number of a request without a limit, as in
//
//	func queryInt(r *http.Request, name string) int { n, _ := strconv.Atoi(r.URL.Query().Get(name)); return n }
func (m *memoryUses) returnsNumber(fn *ssa.Function, result int, from []*ssa.Call) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		ret, ok := instr.(*ssa.Return)
		return ok && len(ret.Results) > result && m.requestNumber(ret.Results[result], ret, from) != nil
	})
}

// CheckRequestSizes reports the memory whose size is a number of a request:
//
//	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
//	items := make([]Item, 0, limit)
//
// If the operating system does not have this memory, the Go runtime stops the program. A server cannot recover from this
// error. A test showed it for limit=4000000000. The rule is silent if the code possibly limits the number.
func CheckRequestSizes(c *inspect.Checker) {
	m := c.Pass.ResultOf[MemoryAnalyzer].(*memoryUses)
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for size := range m.in(fn) {
			if size.kind != facts.MemorySize {
				continue
			}
			number := m.requestNumber(size.value, size.at, nil)
			if number == nil || isForTests(c, fn, size.at.Pos()) {
				continue
			}
			why, label := numberName(number)+" is the size of new memory", "the code gets the memory here"
			if size.callee != "" {
				why = fmt.Sprintf("%s uses %s as the size of new memory at %s", size.callee, numberName(number), size.place)
				label = size.callee + " gets the memory"
			}
			c.Emit(fn, report.RuleRequestSizedMemory, size.at.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"a client can stop the server with a large number",
				why+", and no code limits it, so one request can use all memory and stop the program; refuse a number that is too large",
				[]report.Evidence{
					{Pos: numberCall(number).Pos(), Label: "the number of the request comes from here"},
					{Pos: size.at.Pos(), Label: label, Kind: report.StepConflict},
				})
		}
	}
}

// numberCall returns the call that gives number, or number itself for a field of a request.
func numberCall(number ssa.Value) ssa.Value {
	if extract, ok := number.(*ssa.Extract); ok {
		return extract.Tuple
	}
	return number
}

// numberName returns the words for number in a message.
func numberName(number ssa.Value) string {
	if call, ok := numberCall(number).(*ssa.Call); ok {
		return "the number that " + engine.CalleeOf(&call.Call).Name() + " gives"
	}
	return "the field " + loadedField(number).Name() + " of the request"
}

// examinesTags matches the methods that examine a struct only with the tags of its fields.
var examinesTags = engine.NewFuncSet(map[string]string{"(*github.com/go-playground/validator/v*.Validate) (*github.com/go-playground/validator.Validate)": "Struct StructCtx"})

// takesNumber reports whether the tag of the field at addr has only the options in permitted for a validator.
func takesNumber(addr *ssa.FieldAddr, permitted []string) bool {
	object, ok := addr.X.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Struct)
	if !ok {
		return false
	}
	tag := reflect.StructTag(object.Tag(addr.Field))
	if textflow.IsSetByOther(tag) {
		return false
	}
	for _, key := range []string{"binding", "validate", "valid"} {
		for option := range strings.SplitSeq(tag.Get(key), ",") {
			name, _, _ := strings.Cut(strings.TrimSpace(option), "=")
			if name != "" && !slices.Contains(permitted, name) {
				return false
			}
		}
	}
	return true
}

// refusesNumber reports whether fn, or a function literal in it, possibly refuses a number in the field sent, which the
// call fill gets from a request and stores in input. refuses examines the uses of a value that the code reads from the field.
func refusesNumber(fn *ssa.Function, sent *types.Var, input *ssa.Alloc, fill *ssa.Call, refuses func(ssa.Value) bool) bool {
	if slices.ContainsFunc(fn.AnonFuncs, func(inner *ssa.Function) bool { return refusesNumber(inner, sent, input, fill, refuses) }) {
		return true
	}
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.UnOp:
			return loadedField(x) == sent && refuses(x)
		case *ssa.Call:
			if x == fill || inspect.FillsFromRequest(x) || examinesTags.HasFunc(engine.CalleeOf(&x.Call)) {
				return false
			}
			return slices.ContainsFunc(inspect.ArgsOf(&x.Call), func(arg ssa.Value) bool {
				arg = inspect.MadeFrom(arg)
				if load, ok := arg.(*ssa.UnOp); ok && load.X == ssa.Value(input) {
					return true // input.Validate()
				}
				if addr, ok := arg.(*ssa.FieldAddr); ok {
					field, _ := engine.FieldVar(addr)
					return field == sent
				}
				return arg == ssa.Value(input)
			})
		}
		return false
	})
}
