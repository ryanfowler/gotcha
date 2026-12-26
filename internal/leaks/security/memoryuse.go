package security

import (
	"go/types"
	"iter"
	"reflect"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// getsMemory matches the functions whose second argument, with the receiver, is the size of memory.
var getsMemory = engine.NewFuncSet(map[string]string{
	"strings bytes": "Repeat", "slices": "Grow", "(*strings.Builder) (*bytes.Buffer)": "Grow",
})

// A memoryUse is a statement that gets as much memory as value tells.
type memoryUse struct {
	value  ssa.Value // the size, or compressed data that the statement expands
	at     ssa.Instruction
	callee string // the function that gets the memory, or ""
	place  string // the file and the line
}

// memoryUses tells which functions get as much memory as a parameter tells.
type memoryUses struct {
	pass  *analysis.Pass
	known map[*types.Func]*facts.UsesMemory // the functions of this package
}

// MemoryAnalyzer finds the functions that get as much memory as a parameter tells, without a limit:
//
//	func (s *Store) List(limit int) []Item { items := make([]Item, 0, limit) ... }
//	func gunzip(data []byte) ([]byte, error) { r, err := gzip.NewReader(bytes.NewReader(data)) ... return io.ReadAll(r) }
//
// It exports a fact for each of them, so that the rules also know the functions of other packages.
var MemoryAnalyzer = &analysis.Analyzer{
	Name:       "gotchamemory",
	Doc:        "finds the functions that get as much memory as a parameter tells",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.UsesMemory)},
	ResultType: reflect.TypeFor[*memoryUses](),
	Run: func(pass *analysis.Pass) (any, error) {
		m := &memoryUses{pass: pass, known: make(map[*types.Func]*facts.UsesMemory)}
		m.find(pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs)
		for fn, fact := range m.known {
			if fn.Pkg() == pass.Pkg {
				pass.ExportObjectFact(fn, fact)
			}
		}
		return m, nil
	},
}

// find fills known. A function can call one that comes later, so the search continues until it finds nothing new.
func (m *memoryUses) find(funcs []*ssa.Function) {
	methods := implementedMethods(m.pass.Pkg, takesQuantity)
	for found := true; found; {
		found = false
		for _, method := range methods {
			if m.addInterface(method) {
				found = true
			}
		}
		for _, fn := range funcs {
			if obj, ok := fn.Object().(*types.Func); ok && takesQuantity(fn.Signature) && m.addFrom(fn, obj.Origin()) {
				found = true
			}
		}
	}
}

// addFrom adds the parameters of fn that tell how much memory it gets. It reports whether it found a new one.
func (m *memoryUses) addFrom(fn *ssa.Function, obj *types.Func) (found bool) {
	isParameter := func(v ssa.Value) bool { _, ok := v.(*ssa.Parameter); return ok }
	for use := range m.in(fn) {
		param := numberIn(use.value, isParameter)
		if param != nil && limitsNumber(param, use.at) {
			continue
		}
		if param == nil {
			param = compressedIn(use.value, use.at, isParameter)
		}
		if param == nil || paramIndex(fn, param) < 0 {
			continue
		}
		if m.add(obj, facts.MemoryParameter{Param: paramIndex(fn, param), At: use.place}) {
			found = true
		}
	}
	return found
}

// add adds param to the fact for fn. It reports whether the parameter is new.
func (m *memoryUses) add(fn *types.Func, param facts.MemoryParameter) bool {
	if tellsMemory(m.known[fn], param.Param) {
		return false
	}
	if m.known[fn] == nil {
		m.known[fn] = new(facts.UsesMemory)
	}
	m.known[fn].Params = append(m.known[fn].Params, param)
	return true
}

// addInterface adds the parameters that tell the memory in each implementation of method. It reports whether it found a
// new one.
func (m *memoryUses) addInterface(method implementedMethod) (found bool) {
	first := m.of(method.by[0])
	if first == nil {
		return false
	}
	for _, param := range first.Params {
		lacks := func(fn *types.Func) bool { return !tellsMemory(m.of(fn), param.Param) }
		if !slices.ContainsFunc(method.by, lacks) && m.add(method.method, param) {
			found = true
		}
	}
	return found
}

// of returns the fact for fn, or nil.
func (m *memoryUses) of(fn *types.Func) *facts.UsesMemory {
	if fn == nil {
		return nil
	}
	fn = fn.Origin()
	if fact := m.known[fn]; fact != nil || fn.Pkg() == nil || fn.Pkg() == m.pass.Pkg || !takesQuantity(fn.Signature()) {
		return fact
	}
	if fact := new(facts.UsesMemory); m.pass.ImportObjectFact(fn, fact) {
		return fact
	}
	return nil
}

func tellsMemory(fact *facts.UsesMemory, param int) bool {
	return fact != nil && slices.ContainsFunc(fact.Params, func(p facts.MemoryParameter) bool { return p.Param == param })
}

// takesQuantity reports whether a parameter of a function can tell how much memory the function gets.
func takesQuantity(signature *types.Signature) bool {
	return hasParameter(signature, func(t types.Type) bool { return isLargeInteger(t) || isData(t) })
}

// in returns the statements of fn that get as much memory as a value tells.
func (m *memoryUses) in(fn *ssa.Function) iter.Seq[memoryUse] {
	return func(yield func(memoryUse) bool) {
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			use := memoryUse{at: instr, place: inspect.ShortPosition(m.pass.Fset.Position(instr.Pos()))}
			switch x := instr.(type) {
			case *ssa.MakeSlice:
				use.value = x.Cap
			case *ssa.MakeMap:
				use.value = x.Reserve
			case *ssa.MakeChan:
				use.value = x.Size
			case *ssa.Call:
				callee := engine.CalleeOf(&x.Call)
				if fact := m.of(callee); fact != nil {
					for _, param := range fact.Params {
						use.value, use.callee, use.place = argumentOf(x, param.Param), callee.Name(), param.At
						if use.value != nil && !yield(use) {
							return true
						}
					}
					return false
				}
				if getsMemory.HasFunc(callee) {
					use.value = x.Call.Args[1]
				} else {
					use.value = expandsData(x)
				}
			}
			return use.value != nil && !yield(use)
		})
	}
}
