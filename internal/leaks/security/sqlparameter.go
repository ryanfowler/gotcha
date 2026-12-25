package security

import (
	"go/types"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// SQLAnalyzer finds the functions that put a text parameter into an SQL statement, and do not examine it:
//
//	func (s *Store) Find(name string) { s.db.Query("SELECT * FROM users WHERE name = '" + name + "'") }
//
// It exports a fact for each of them, so that the rules also know the functions of other packages.
var SQLAnalyzer = &analysis.Analyzer{
	Name:       "gotchasql",
	Doc:        "finds the functions that put a parameter into an SQL statement",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.SQLParameters)},
	ResultType: reflect.TypeFor[*sqlParameters](),
	Run: func(pass *analysis.Pass) (any, error) {
		p := &sqlParameters{pass: pass, known: make(map[*types.Func]*facts.SQLParameters)}
		p.find(pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs)
		for fn, fact := range p.known {
			if fn.Pkg() == pass.Pkg {
				pass.ExportObjectFact(fn, fact)
			}
		}
		return p, nil
	},
}

// sqlParameters tells which parameters of a function become a part of an SQL statement.
type sqlParameters struct {
	pass  *analysis.Pass
	known map[*types.Func]*facts.SQLParameters // the functions of this package
}

// sqlPackages has the paths of the packages whose methods sqlOf knows. A path can have a version at its end.
var sqlPackages = []string{"database/sql", "github.com/jmoiron/sqlx", "github.com/jackc/pgx", "gorm.io/gorm", "github.com/jinzhu/gorm"}

// find fills known for funcs. A function can call a function that comes later, so the search continues until it finds no
// new parameter.
func (p *sqlParameters) find(funcs []*ssa.Function) {
	methods := implementedMethods(p.pass.Pkg)
	for found := true; found; {
		found = false
		for _, method := range methods {
			if p.addInterface(method) {
				found = true
			}
		}
		for _, fn := range funcs {
			if !takesText(fn.Signature) {
				continue
			}
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if call, ok := instr.(*ssa.Call); ok && p.addFrom(fn, call) {
						found = true
					}
				}
			}
		}
	}
}

// addFrom adds the parameters of fn that call puts into an SQL statement. It reports whether it found a new one.
func (p *sqlParameters) addFrom(fn *ssa.Function, call *ssa.Call) (found bool) {
	obj, ok := fn.Object().(*types.Func)
	if !ok {
		return false
	}
	obj = obj.Origin()
	for _, statement := range p.statements(call) {
		for i, param := range fn.Params {
			i -= len(fn.Params) - fn.Signature.Params().Len() // without the receiver
			if i < 0 || !inspect.IsString(param.Type()) || p.known[obj].Has(i) {
				continue
			}
			flow := p.flow()
			flow.parameter = param
			if flow.source(statement.text, 0) == nil || flow.examines(param) {
				continue
			}
			p.add(obj, i, statement.at)
			found = true
		}
	}
	return found
}

// An implementedMethod is a method of an interface of this package, with the methods of the types of this package that
// implement it. These types are often not exported, so other packages cannot find them.
type implementedMethod struct {
	method *types.Func
	by     []*types.Func
}

// implementedMethods returns the methods of the interfaces of pkg that have a text parameter and an implementation.
func implementedMethods(pkg *types.Package) (methods []implementedMethod) {
	var interfaces []*types.Interface
	var pointers []*types.Pointer
	for _, name := range pkg.Scope().Names() {
		object, ok := pkg.Scope().Lookup(name).(*types.TypeName)
		if !ok || object.IsAlias() {
			continue
		}
		if named, ok := object.Type().(*types.Named); !ok || named.TypeParams().Len() > 0 {
			continue
		}
		if iface, ok := object.Type().Underlying().(*types.Interface); ok {
			interfaces = append(interfaces, iface)
		} else {
			pointers = append(pointers, types.NewPointer(object.Type()))
		}
	}
	for _, iface := range interfaces {
		implementations := slices.DeleteFunc(slices.Clone(pointers), func(t *types.Pointer) bool { return !types.Implements(t, iface) })
		for method := range iface.ExplicitMethods() {
			if !takesText(method.Signature()) {
				continue
			}
			found := implementedMethod{method: method}
			for _, pointer := range implementations {
				object, _, _ := types.LookupFieldOrMethod(pointer, true, method.Pkg(), method.Name())
				if implementation, ok := object.(*types.Func); ok && implementation != method {
					found.by = append(found.by, implementation)
				}
			}
			if len(found.by) > 0 {
				methods = append(methods, found)
			}
		}
	}
	return methods
}

// addInterface adds the parameters of m that each implementation puts into an SQL statement. It reports whether it found
// a new one.
func (p *sqlParameters) addInterface(m implementedMethod) (found bool) {
	first := p.of(m.by[0])
	if first == nil {
		return false
	}
	for i, param := range first.Params {
		if !p.known[m.method].Has(param) && !slices.ContainsFunc(m.by, func(fn *types.Func) bool { return !p.of(fn).Has(param) }) {
			p.add(m.method, param, first.At[i])
			found = true
		}
	}
	return found
}

// add adds a parameter of fn, which the statement at the given position contains.
func (p *sqlParameters) add(fn *types.Func, param int, at string) {
	if p.known[fn] == nil {
		p.known[fn] = new(facts.SQLParameters)
	}
	p.known[fn].Add(param, at)
}

// An sqlStatement is a text that a call uses as SQL.
type sqlStatement struct {
	text ssa.Value
	at   string // the file and the line of the statement, if a different function uses it
}

// statements returns the texts that call uses as SQL: the statement of a method of a database, or the arguments that the
// callee puts into a statement.
func (p *sqlParameters) statements(call *ssa.Call) (statements []sqlStatement) {
	callee := inspect.CalleeOf(&call.Call)
	if callee == nil || callee.Pkg() == nil || !takesText(callee.Signature()) && !takesAny(callee.Signature()) {
		return nil
	}
	if slices.ContainsFunc(sqlPackages, func(path string) bool { return strings.HasPrefix(callee.Pkg().Path(), path) }) {
		if text := sqlOf(call, callee.FullName()); text != nil {
			position := p.pass.Fset.Position(call.Pos())
			return []sqlStatement{{text: text, at: inspect.ShortPosition(position)}}
		}
	}
	fact := p.of(callee)
	if fact == nil {
		return nil
	}
	first := len(call.Call.Args) - callee.Signature().Params().Len() // 1 if the receiver is an argument
	for i, param := range fact.Params {
		if first+param >= 0 && first+param < len(call.Call.Args) {
			statements = append(statements, sqlStatement{text: call.Call.Args[first+param], at: fact.At[i]})
		}
	}
	return statements
}

// of returns the fact for fn, or nil.
func (p *sqlParameters) of(fn *types.Func) *facts.SQLParameters {
	if fn == nil {
		return nil
	}
	fn = fn.Origin()
	if fact := p.known[fn]; fact != nil || fn.Pkg() == nil || fn.Pkg() == p.pass.Pkg {
		return fact
	}
	if fact := new(facts.SQLParameters); p.pass.ImportObjectFact(fn, fact) {
		return fact
	}
	return nil
}

// flow returns sqlFlow, which also knows the functions that put a parameter into a statement.
func (p *sqlParameters) flow() requestFlow {
	flow := sqlFlow
	flow.uses = func(call *ssa.Call, name string) bool {
		return sqlFlow.uses(call, name) || p.of(inspect.CalleeOf(&call.Call)) != nil
	}
	return flow
}

// takesText reports whether a function has a text parameter.
func takesText(signature *types.Signature) bool {
	return hasParameter(signature, inspect.IsString)
}

// takesAny reports whether a function has a parameter with an interface type, or a slice of them.
func takesAny(signature *types.Signature) bool {
	return hasParameter(signature, func(t types.Type) bool {
		if slice, ok := t.(*types.Slice); ok {
			t = slice.Elem()
		}
		return types.IsInterface(t)
	})
}

func hasParameter(signature *types.Signature, match func(types.Type) bool) bool {
	for param := range signature.Params().Variables() {
		if match(param.Type()) {
			return true
		}
	}
	return false
}
