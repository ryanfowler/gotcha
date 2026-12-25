package security

import (
	"go/types"
	"reflect"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// PasswordAnalyzer finds the functions that read a person from a database, and give it to their caller with the password:
//
//	func (s *Store) User(id int) (user User, err error) { err = s.db.First(&user, id).Error; return }
//
// It exports a fact for each of them, so that the rules also know the functions of other packages.
var PasswordAnalyzer = &analysis.Analyzer{
	Name:       "gotchapasswords",
	Doc:        "finds the functions that give a password from a database",
	Requires:   []*analysis.Analyzer{engine.Analyzer, JSONAnalyzer},
	FactTypes:  []analysis.Fact{new(facts.PasswordResult)},
	ResultType: reflect.TypeFor[*passwordResults](),
	Run: func(pass *analysis.Pass) (any, error) {
		p := &passwordResults{
			pass:    pass,
			replies: pass.ResultOf[JSONAnalyzer].(*jsonReplies),
			known:   make(map[*types.Func]*facts.PasswordResult),
		}
		p.find(pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs)
		for fn, fact := range p.known {
			if fn.Pkg() == pass.Pkg {
				pass.ExportObjectFact(fn, fact)
			}
		}
		return p, nil
	},
}

// passwordResults tells which functions give a person with the password from a database.
type passwordResults struct {
	pass    *analysis.Pass
	replies *jsonReplies
	known   map[*types.Func]*facts.PasswordResult // the functions of this package
}

// find fills known for funcs. A function can call a function that comes later, so the search continues until it finds no
// new function.
func (p *passwordResults) find(funcs []*ssa.Function) {
	givesPerson := func(signature *types.Signature) bool { return personResult(signature) >= 0 }
	methods := implementedMethods(p.pass.Pkg, givesPerson)
	for found := true; found; {
		found = false
		for _, m := range methods {
			if p.known[m.method] == nil && !slices.ContainsFunc(m.by, func(fn *types.Func) bool { return p.of(fn) == nil }) {
				p.known[m.method], found = p.of(m.by[0]), true
			}
		}
		for _, fn := range funcs {
			obj, ok := fn.Object().(*types.Func)
			if !ok || p.known[obj.Origin()] != nil || !givesPerson(fn.Signature) {
				continue
			}
			if fact := p.resultOf(fn, personResult(fn.Signature)); fact != nil {
				p.known[obj.Origin()], found = fact, true
			}
		}
	}
}

// personResult returns the index of the first result with a visible password, or -1.
func personResult(signature *types.Signature) int {
	for i := range signature.Results().Len() {
		if visiblePassword(signature.Results().At(i).Type()) != nil {
			return i
		}
	}
	return -1
}

// resultOf returns the fact for fn, whose result with the given index is a person. It returns nil if fn possibly removes
// the password, or gives a person that is not from a database without an error.
func (p *passwordResults) resultOf(fn *ssa.Function, result int) (fact *facts.PasswordResult) {
	password := visiblePassword(fn.Signature.Results().At(result).Type())
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || inspect.UnreachableBlock(b) {
			continue
		}
		person := objectOf(engine.ReturnedValue(ret, result))
		var read *ssa.Call
		var at string
		if person != nil {
			read, at = p.readInto(person, password)
		}
		if read == nil || !inspect.CanFollow(read, ret) || p.possiblyRemoves(person, password, read) {
			if failsAt(ret) {
				continue
			}
			return nil
		}
		if at == "" {
			at = inspect.ShortPosition(p.pass.Fset.Position(read.Pos()))
		}
		if fact == nil {
			fact = &facts.PasswordResult{Result: result, At: at}
		}
	}
	return fact
}

// failsAt reports whether ret possibly gives an error to the caller.
func failsAt(ret *ssa.Return) bool {
	for i, result := range ret.Results {
		if inspect.IsError(result.Type()) && !engine.IsNilConst(engine.ReturnedValue(ret, i)) {
			return true
		}
	}
	return false
}

// of returns the fact for fn, or nil.
func (p *passwordResults) of(fn *types.Func) *facts.PasswordResult {
	if fn == nil {
		return nil
	}
	fn = fn.Origin()
	if fact := p.known[fn]; fact != nil || fn.Pkg() == nil || fn.Pkg() == p.pass.Pkg {
		return fact
	}
	if personResult(fn.Signature()) < 0 {
		return nil
	}
	if fact := new(facts.PasswordResult); p.pass.ImportObjectFact(fn, fact) {
		return fact
	}
	return nil
}

// readInto returns the call that writes the password of a row in a database to person, a result of objectOf. If the
// callee reads the row itself, at is the file and the line.
func (p *passwordResults) readInto(person ssa.Value, password *types.Var) (read *ssa.Call, at string) {
	variable, ok := person.(*ssa.Alloc)
	if !ok {
		return p.readBy(person)
	}
	if read := readOfPassword(variable, password); read != nil {
		return read, ""
	}
	for _, value := range storedInVariable(variable) {
		if read, at := p.readBy(value); read != nil {
			return read, at
		}
	}
	return nil, ""
}

// readBy returns the call whose result is v, if the callee gives a person with the password.
func (p *passwordResults) readBy(v ssa.Value) (read *ssa.Call, at string) {
	call, result := resultCall(v)
	if call == nil {
		return nil, ""
	}
	if fact := p.of(inspect.CalleeOf(&call.Call)); fact != nil && fact.Result == result {
		return call, fact.At
	}
	return nil, ""
}

// resultCall returns the call whose result with the given index is v, or nil.
func resultCall(v ssa.Value) (call *ssa.Call, result int) {
	switch x := engine.Origin(v).(type) {
	case *ssa.Call:
		return x, 0
	case *ssa.Extract:
		call, _ = x.Tuple.(*ssa.Call)
		return call, x.Index
	}
	return nil, 0
}

// isResultOf reports whether v is a result of call.
func isResultOf(v ssa.Value, call *ssa.Call) bool {
	from, _ := resultCall(v)
	return from == call
}

// storedInVariable returns the values that the code writes directly to variable.
func storedInVariable(variable *ssa.Alloc) (values []ssa.Value) {
	for _, ref := range *variable.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == variable {
			values = append(values, store.Val)
		}
	}
	return values
}
