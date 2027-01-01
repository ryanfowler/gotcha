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
	kind   facts.MemoryKind
	value  ssa.Value // the size, the compressed data, or the data of the image
	at     ssa.Instruction
	callee string // the function that gets the memory, or ""
	place  string // the file and the line
}

// memoryUses tells which functions get as much memory as a parameter tells.
type memoryUses struct {
	pass  *analysis.Pass
	known map[*types.Func]*facts.UsesMemory // the functions of this package
	// readsImageSize tells whether the package reads the size of images. Then it possibly refuses a large image.
	readsImageSize bool
	// readsZipSize tells whether the package reads the size of the files in a ZIP archive, for the same reason.
	readsZipSize bool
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
		funcs := pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs
		m.readsImageSize = slices.ContainsFunc(funcs, readsImageSize)
		m.readsZipSize = slices.ContainsFunc(funcs, readsZipSize)
		m.find(funcs)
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
	isDataParameter := func(v ssa.Value) bool { return isParameter(v) && isData(v.Type()) }
	for use := range m.in(fn) {
		var param ssa.Value
		if use.kind != facts.MemorySize {
			param = dataIn(use, isDataParameter)
		} else if number := numberIn(use.value, isParameter); number != nil && !limitsNumber(number, use.at) {
			param = number
		}
		if param == nil || paramIndex(fn, param) < 0 {
			continue
		}
		if m.add(obj, facts.MemoryParameter{Param: paramIndex(fn, param), Kind: use.kind, At: use.place}) {
			found = true
		}
	}
	return found
}

// add adds param to the fact for fn. It reports whether the parameter is new.
func (m *memoryUses) add(fn *types.Func, param facts.MemoryParameter) bool {
	if tellsMemory(m.known[fn], param) {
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
		lacks := func(fn *types.Func) bool { return !tellsMemory(m.of(fn), param) }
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

// tellsMemory reports whether fact has param with the same kind.
func tellsMemory(fact *facts.UsesMemory, param facts.MemoryParameter) bool {
	return fact != nil && slices.ContainsFunc(fact.Params, func(p facts.MemoryParameter) bool {
		return p.Param == param.Param && p.Kind == param.Kind
	})
}

// takesQuantity reports whether a parameter of a function can tell how much memory the function gets.
func takesQuantity(signature *types.Signature) bool {
	return hasParameter(signature, func(t types.Type) bool { return isLargeInteger(t) || isData(t) })
}

// in returns the statements of fn that get as much memory as a value tells.
func (m *memoryUses) in(fn *ssa.Function) iter.Seq[memoryUse] {
	return func(yield func(memoryUse) bool) {
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			use := memoryUse{at: instr}
			switch x := instr.(type) {
			case *ssa.MakeSlice:
				use.value = x.Cap
			case *ssa.MakeMap:
				use.value = x.Reserve
			case *ssa.MakeChan:
				use.value = x.Size
			case *ssa.Call:
				callee := engine.CalleeOf(&x.Call)
				if decodesImage.HasFunc(callee) {
					use.kind, use.value = facts.MemoryImage, x.Call.Args[0]
				} else if fact := m.of(callee); fact != nil {
					for _, param := range fact.Params {
						use.kind, use.value = param.Kind, inspect.ArgumentOf(x, param.Param)
						use.callee, use.place = callee.Name(), param.At
						if use.value != nil && !m.examinesSize(use) && !yield(use) {
							return true
						}
					}
					return false
				} else if getsMemory.HasFunc(callee) {
					use.value = x.Call.Args[1]
				} else {
					use.kind, use.value = facts.MemoryDecompress, expandsData(x)
				}
			}
			if use.value == nil || m.examinesSize(use) {
				return false
			}
			use.place = inspect.ShortPosition(m.pass.Fset.Position(instr.Pos())) // only here, because few instructions get memory
			return !yield(use)
		})
	}
}

// examinesSize reports whether the package possibly refuses the image or the ZIP archive of use because of its size.
func (m *memoryUses) examinesSize(use memoryUse) bool {
	return use.kind == facts.MemoryImage && m.readsImageSize ||
		use.kind == facts.MemoryDecompress && m.readsZipSize && isZip(inspect.MadeFrom(use.value).Type())
}
