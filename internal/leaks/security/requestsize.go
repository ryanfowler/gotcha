package security

import (
	"fmt"
	"go/token"
	"go/types"
	"iter"
	"reflect"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// parsesNumber matches the functions that give the number in a text.
	parsesNumber = engine.NewFuncSet(map[string]string{"strconv": "Atoi ParseInt ParseUint"})
	// givesNumber matches the functions that give a number of a request.
	givesNumber = engine.NewFuncSet(map[string]string{
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx)": "QueryInt ParamsInt",
	})
	// getsMemory matches the functions whose second argument, with the receiver, is the size of memory.
	getsMemory = engine.NewFuncSet(map[string]string{
		"strings bytes": "Repeat", "slices": "Grow", "(*strings.Builder) (*bytes.Buffer)": "Grow",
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

// sizeUses tells which functions get memory whose size is a parameter.
type sizeUses struct {
	pass  *analysis.Pass
	known map[*types.Func]*facts.SizesMemory // the functions of this package
}

// SizeAnalyzer finds the functions that get memory whose size is a parameter without a limit:
//
//	func (s *Store) List(limit int) []Item { items := make([]Item, 0, limit) ... }
//
// It exports a fact for each of them, so that the rule also knows the functions of other packages.
var SizeAnalyzer = &analysis.Analyzer{
	Name:       "gotchasizes",
	Doc:        "finds the functions that get memory whose size is a parameter",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.SizesMemory)},
	ResultType: reflect.TypeFor[*sizeUses](),
	Run: func(pass *analysis.Pass) (any, error) {
		s := &sizeUses{pass: pass, known: make(map[*types.Func]*facts.SizesMemory)}
		s.find(pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs)
		for fn, fact := range s.known {
			if fn.Pkg() == pass.Pkg {
				pass.ExportObjectFact(fn, fact)
			}
		}
		return s, nil
	},
}

// find fills known. A function can call one that comes later, so the search continues until it finds nothing new.
func (s *sizeUses) find(funcs []*ssa.Function) {
	methods := implementedMethods(s.pass.Pkg, takesInteger)
	for found := true; found; {
		found = false
		for _, m := range methods {
			if s.addInterface(m) {
				found = true
			}
		}
		for _, fn := range funcs {
			if obj, ok := fn.Object().(*types.Func); ok && takesInteger(fn.Signature) && s.addFrom(fn, obj.Origin()) {
				found = true
			}
		}
	}
}

// addFrom adds the parameters of fn that are the size of memory. It reports whether it found a new one.
func (s *sizeUses) addFrom(fn *ssa.Function, obj *types.Func) (found bool) {
	for size := range s.sizesIn(fn) {
		number := numberIn(size.number, func(v ssa.Value) bool { _, ok := v.(*ssa.Parameter); return ok })
		if number == nil || paramIndex(fn, number) < 0 || limitsNumber(number, size.at) {
			continue
		}
		if s.add(obj, facts.SizeParameter{Param: paramIndex(fn, number), At: size.place}) {
			found = true
		}
	}
	return found
}

// add adds param to the fact for fn. It reports whether the parameter is new.
func (s *sizeUses) add(fn *types.Func, param facts.SizeParameter) bool {
	if hasSize(s.known[fn], param.Param) {
		return false
	}
	if s.known[fn] == nil {
		s.known[fn] = new(facts.SizesMemory)
	}
	s.known[fn].Params = append(s.known[fn].Params, param)
	return true
}

// addInterface adds the parameters that are a size in each implementation of m. It reports whether it found a new one.
func (s *sizeUses) addInterface(m implementedMethod) (found bool) {
	first := s.of(m.by[0])
	if first == nil {
		return false
	}
	for _, param := range first.Params {
		lacks := func(fn *types.Func) bool { return !hasSize(s.of(fn), param.Param) }
		if !slices.ContainsFunc(m.by, lacks) && s.add(m.method, param) {
			found = true
		}
	}
	return found
}

// of returns the fact for fn, or nil.
func (s *sizeUses) of(fn *types.Func) *facts.SizesMemory {
	if fn == nil {
		return nil
	}
	fn = fn.Origin()
	if fact := s.known[fn]; fact != nil || fn.Pkg() == nil || fn.Pkg() == s.pass.Pkg || !takesInteger(fn.Signature()) {
		return fact
	}
	if fact := new(facts.SizesMemory); s.pass.ImportObjectFact(fn, fact) {
		return fact
	}
	return nil
}

func hasSize(fact *facts.SizesMemory, param int) bool {
	return fact != nil && slices.ContainsFunc(fact.Params, func(p facts.SizeParameter) bool { return p.Param == param })
}

func takesInteger(signature *types.Signature) bool { return hasParameter(signature, isLargeInteger) }

// isLargeInteger reports whether t is an integer with 64 bits. A smaller number cannot give the size of the full memory.
func isLargeInteger(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && slices.Contains([]types.BasicKind{types.Int, types.Int64, types.Uint, types.Uint64}, basic.Kind())
}

// A memorySize is a number that tells how much memory a statement gets.
type memorySize struct {
	number ssa.Value
	at     ssa.Instruction
	callee string // the function that gets the memory, or ""
	place  string // the file and the line
}

// sizesIn returns the sizes in fn.
func (s *sizeUses) sizesIn(fn *ssa.Function) iter.Seq[memorySize] {
	return func(yield func(memorySize) bool) {
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			size := memorySize{at: instr, place: inspect.ShortPosition(s.pass.Fset.Position(instr.Pos()))}
			switch x := instr.(type) {
			case *ssa.MakeSlice:
				size.number = x.Cap
			case *ssa.MakeMap:
				size.number = x.Reserve
			case *ssa.MakeChan:
				size.number = x.Size
			case *ssa.Call:
				callee := engine.CalleeOf(&x.Call)
				if getsMemory.HasFunc(callee) {
					size.number = x.Call.Args[1]
				} else if fact := s.of(callee); fact != nil {
					for _, param := range fact.Params {
						size.number, size.callee, size.place = argumentOf(x, param.Param), callee.Name(), param.At
						if size.number != nil && !yield(size) {
							return true
						}
					}
					return false
				}
			}
			return size.number != nil && !yield(size)
		})
	}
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
func (s *sizeUses) requestNumber(v ssa.Value, at ssa.Instruction, from []*ssa.Call) ssa.Value {
	number := numberIn(v, func(v ssa.Value) bool { return s.isRequestNumber(v, from) })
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
func (s *sizeUses) isRequestNumber(v ssa.Value, from []*ssa.Call) bool {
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
		return len(from) < maxNumberCalls && fn != nil && fn.Pkg != nil && fn.Pkg.Pkg == s.pass.Pkg &&
			s.returnsNumber(fn, result, append([]*ssa.Call{x}, from...))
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
func (s *sizeUses) returnsNumber(fn *ssa.Function, result int, from []*ssa.Call) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		ret, ok := instr.(*ssa.Return)
		return ok && len(ret.Results) > result && s.requestNumber(ret.Results[result], ret, from) != nil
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
	s := c.Pass.ResultOf[SizeAnalyzer].(*sizeUses)
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for size := range s.sizesIn(fn) {
			number := s.requestNumber(size.number, size.at, nil)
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
