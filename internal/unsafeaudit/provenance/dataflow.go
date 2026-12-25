package provenance

import (
	"go/ast"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Analyzer computes the provenance of the values of a package, exports
// an UnsafeSummary fact for each function, and records uintptr-safepoint
// violations in its Result for downstream reporting.
var Analyzer = &analysis.Analyzer{
	Name:       "gotchaprovenance",
	Doc:        "computes pointer provenance and GC safepoint crossings for unsafe checks",
	Requires:   []*analysis.Analyzer{engine.Syntax, engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.UnsafeSummary), new(facts.UnsafePkgFlags)},
	ResultType: reflect.TypeFor[*Result](),
	Run:        func(pass *analysis.Pass) (any, error) { return run(pass, false) },
}

// FactsOnlyAnalyzer exports the same UnsafeSummary facts as Analyzer but skips
// AST conversion-span collection and safepoint diagnostic reporting. Its
// returned *Result is intentionally empty (calling Of, Summary, or Mutated on
// it is invalid and will panic) so no internal analysis state is retained.
var FactsOnlyAnalyzer = &analysis.Analyzer{
	Name:       "gotchaprovenance",
	Doc:        "computes and exports pointer provenance facts for dependencies",
	Requires:   []*analysis.Analyzer{engine.Syntax, engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.UnsafeSummary), new(facts.UnsafePkgFlags)},
	ResultType: reflect.TypeFor[*Result](),
	Run:        func(pass *analysis.Pass) (any, error) { return run(pass, true) },
}

// Safepoint is one uintptr-safepoint violation found by the provenance
// analyzer, ready for a reporting analyzer to emit.
type Safepoint struct {
	Fn       *ssa.Function
	Pos      token.Pos
	Title    string // short form of Message; see report.Finding
	Message  string
	Evidence []report.Evidence
}

// Result is the provenance of one package. It does not change after the
// analyzer returns, so several analyzers can read it at the same time.
type Result struct {
	// Safepoints lists the uintptr-safepoint violations found in the package.
	Safepoints []Safepoint

	a *pkgAnalysis
}

// Of returns the provenance of a value of the package.
//
// For a uintptr, the kind is ProvDerivedUintptr if the value can hold an
// address that was made from a Go pointer. SafepointHit is then the
// position of a GC safepoint that the value crossed after it was made,
// or NoPos if every use of the value comes before any safepoint.
func (r *Result) Of(v ssa.Value) Provenance {
	if t, ok := r.a.derived[v]; ok {
		p := Provenance{Kind: ProvDerivedUintptr, OriginPos: t.origin, SafepointHit: t.hit.pos, Chain: []token.Pos{t.origin}}
		if t.hit.pos.IsValid() {
			p.Chain = append(p.Chain, t.hit.pos)
		}
		return p
	}
	val := r.a.kind(v)
	p := Provenance{Kind: val.kind, OriginType: val.origin, OriginPos: val.pos}
	if val.pos.IsValid() {
		p.Chain = []token.Pos{val.pos}
	}
	return p
}

// Summary returns the unsafe summary of a function of this package or
// of an imported package. It never returns nil. Callers must treat the
// returned summary as read-only.
func (r *Result) Summary(fn *ssa.Function) *facts.UnsafeSummary {
	return r.a.summary(fn)
}

// Mutated returns the arguments of a call through which the callee
// writes to the elements of a byte slice. It knows the builtins copy
// and clear, the summaries of the callees, and the functions that fill
// a buffer by contract, such as io.Reader.Read.
func (r *Result) Mutated(call ssa.CallInstruction) []ssa.Value {
	return r.a.mutated(call)
}

// maxRounds bounds the iteration over the package-wide facts: the
// function summaries and the set of struct fields and variables that
// hold a derived uintptr.
//
// The iteration converges because every rule is monotone: a new fact
// can add a derived uintptr or a read-only slice to a function, and it
// can never remove one. A rule that removes provenance (see binOp) must
// therefore depend on the form of the code only, not on other facts.
const maxRounds = 10

// MayExportFacts reports whether pkg could possibly export any non-empty
// UnsafeSummary fact. Drivers can call this before building SSA for a
// dependency package when only provenance facts are needed.
func MayExportFacts(pkg *types.Package, info *types.Info, pkgFacts []analysis.PackageFact) bool {
	imp := scanImportedPkgFlags(pkg, pkgFacts)
	if imp.derivedResult || imp.readOnlyResult || imp.foreignResult || pkgUsesUnsafeOrReflect(pkg, info) {
		return true
	}
	return pkgHasByteSliceParam(pkg)
}

func pkgUsesUnsafeOrReflect(pkg *types.Package, info *types.Info) bool {
	if pkg.Path() == "reflect" || pkg.Path() == "unsafe" {
		return true
	}
	for _, imp := range pkg.Imports() {
		switch imp.Path() {
		case "unsafe", "reflect", "runtime/cgo":
			return true
		}
	}
	if info != nil {
		for _, sel := range info.Selections {
			if isReflectAddrObj(sel.Obj()) {
				return true
			}
		}
		for _, obj := range info.Uses {
			if isReflectAddrObj(obj) {
				return true
			}
		}
		for _, tv := range info.Types {
			if isUnsafePointer(tv.Type) {
				return true
			}
		}
	}
	return false
}

func isReflectAddrObj(obj types.Object) bool {
	fn, ok := obj.(*types.Func)
	if !ok || fn.Pkg() == nil || fn.Pkg().Path() != "reflect" {
		return false
	}
	return fn.Name() == "Pointer" || fn.Name() == "UnsafeAddr"
}

func sigHasByteSliceParam(sig *types.Signature) bool {
	if sig == nil {
		return false
	}
	if r := sig.Recv(); r != nil && isByteSlice(r.Type()) {
		return true
	}
	params := sig.Params()
	for i := range params.Len() {
		if isByteSlice(params.At(i).Type()) {
			return true
		}
	}
	return false
}

func pkgHasByteSliceParam(pkg *types.Package) bool {
	scope := pkg.Scope()
	for _, name := range scope.Names() {
		switch obj := scope.Lookup(name).(type) {
		case *types.Func:
			if sig, ok := obj.Type().(*types.Signature); ok && sigHasByteSliceParam(sig) {
				return true
			}
		case *types.TypeName:
			if named, ok := types.Unalias(obj.Type()).(*types.Named); ok {
				for i := range named.NumMethods() {
					if sig, ok := named.Method(i).Type().(*types.Signature); ok && sigHasByteSliceParam(sig) {
						return true
					}
				}
			}
		}
	}
	return false
}

type importedFactFlags struct {
	readOnlyResult   bool
	foreignResult    bool
	derivedResult    bool
	mutatesByteSlice bool
}

func scanImportedPkgFlags(pkg *types.Package, pkgFacts []analysis.PackageFact) importedFactFlags {
	var flags importedFactFlags
	for _, pf := range pkgFacts {
		if pf.Package == pkg {
			continue
		}
		if f, ok := pf.Fact.(*facts.UnsafePkgFlags); ok {
			flags.readOnlyResult = flags.readOnlyResult || f.ReadOnlyResult
			flags.foreignResult = flags.foreignResult || f.ForeignResult
			flags.derivedResult = flags.derivedResult || f.DerivedResult
			flags.mutatesByteSlice = flags.mutatesByteSlice || f.MutatesByteSlice
			if flags.readOnlyResult && flags.foreignResult && flags.derivedResult && flags.mutatesByteSlice {
				break
			}
		}
	}
	return flags
}

func run(pass *analysis.Pass, factsOnly bool) (any, error) {
	impFlags := scanImportedPkgFlags(pass.Pkg, pass.AllPackageFacts())
	hasImportedPtr := impFlags.derivedResult || impFlags.readOnlyResult || impFlags.foreignResult
	needPointerProv := !factsOnly || hasImportedPtr || pkgUsesUnsafeOrReflect(pass.Pkg, pass.TypesInfo)
	if factsOnly && !needPointerProv && !pkgHasByteSliceParam(pass.Pkg) {
		return &Result{}, nil
	}
	prog := pass.ResultOf[engine.Analyzer].(*engine.Program)
	a := &pkgAnalysis{
		pass:                pass,
		prog:                prog,
		factsOnly:           factsOnly,
		summaries:           make(map[*ssa.Function]*facts.UnsafeSummary, len(prog.Funcs)),
		foreignSummaries:    make(map[*ssa.Function]*facts.UnsafeSummary),
		fields:              make(map[engine.FieldKey]token.Pos),
		globals:             make(map[*ssa.Global]token.Pos),
		anyReadOnlyResult:   impFlags.readOnlyResult,
		anyForeignResult:    impFlags.foreignResult,
		anyDerivedResult:    impFlags.derivedResult,
		anyMutatesByteSlice: impFlags.mutatesByteSlice,
	}
	if !factsOnly {
		a.exprs = conversionExprs(pass)
	}
	for _, fn := range a.prog.Funcs {
		a.summaries[fn] = new(facts.UnsafeSummary)
	}
	res := &Result{}
	if !factsOnly {
		res.a = a
	}
	if needPointerProv && factsOnly {
		a.values = make(map[ssa.Value]*value)
		a.derived = make(map[ssa.Value]taint)
	}
	for round := range maxRounds {
		if needPointerProv && !factsOnly {
			a.values = make(map[ssa.Value]*value)
			a.derived = make(map[ssa.Value]taint)
		}
		a.changed = false
		var found []finding
		for _, fn := range a.prog.Funcs {
			if needPointerProv {
				if factsOnly {
					// prog.Funcs lists each declared function before its
					// nested closures; closures may look up ancestor values,
					// so only clear a.values at top-level function boundaries.
					if fn.Parent() == nil {
						clear(a.values)
					}
					clear(a.derived)
				}
				a.computeKinds(fn)
				a.summarizeKinds(fn)
			}
			a.noteMutations(fn)
			if needPointerProv {
				found = append(found, a.checkSafepoints(fn)...)
			}
		}
		if !a.changed || round == maxRounds-1 {
			if factsOnly || isRuntime(pass.Pkg.Path()) {
				break
			}
			for _, f := range found {
				res.Safepoints = append(res.Safepoints, a.safepoint(f))
			}
			break
		}
	}
	var pkgFlags facts.UnsafePkgFlags
	for _, fn := range a.prog.Funcs {
		if obj, ok := fn.Object().(*types.Func); ok && fn.Parent() == nil {
			sum := *a.summaries[fn]
			facts.ExportUnsafeSummary(pass, obj, &sum)
			if !obj.Exported() {
				continue // Other packages cannot call unexported functions or methods.
			}
			if len(sum.ReadOnlyResults) > 0 {
				pkgFlags.ReadOnlyResult = true
			}
			if len(sum.ForeignResults) > 0 {
				pkgFlags.ForeignResult = true
			}
			if len(sum.DerivedResults) > 0 {
				pkgFlags.DerivedResult = true
			}
			if len(sum.MutatesByteSliceParam) > 0 {
				pkgFlags.MutatesByteSlice = true
			}
		}
	}
	if pkgFlags != (facts.UnsafePkgFlags{}) {
		pass.ExportPackageFact(&pkgFlags)
	}
	if !factsOnly {
		a.preloadForeignSummaries()
	}
	a.frozen = true
	a.pass = nil
	return res, nil
}

// preloadForeignSummaries populates foreignSummaries for every external
// function that Result.Summary or Result.Mutated may query after run returns,
// so no method on Result calls pass.ImportObjectFact after the analyzer ends.
func (a *pkgAnalysis) preloadForeignSummaries() {
	var ops []*ssa.Value
	for _, fn := range a.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if call, ok := instr.(ssa.CallInstruction); ok {
					common := call.Common()
					if sc := common.StaticCallee(); sc != nil {
						a.summary(sc)
						if callee := a.prog.SoleCallee(call); callee != nil && callee != sc {
							a.summary(callee)
						}
					} else if a.anyMutatesByteSlice {
						hasByteSlice := common.IsInvoke() && isByteSlice(common.Value.Type())
						if !hasByteSlice {
							hasByteSlice = slices.ContainsFunc(common.Args, func(v ssa.Value) bool {
								return isByteSlice(v.Type())
							})
						}
						if hasByteSlice {
							for _, callee := range a.prog.Callees(call) {
								a.summary(callee)
							}
						}
					}
				}
				ops = instr.Operands(ops[:0])
				for _, op := range ops {
					if op != nil {
						if f, ok := (*op).(*ssa.Function); ok {
							a.summary(f)
						}
					}
				}
			}
		}
	}
}

// pkgAnalysis holds the state of one pass.
type pkgAnalysis struct {
	pass      *analysis.Pass
	prog      *engine.Program
	factsOnly bool

	// The package-wide facts. They only grow; changed records growth in
	// the current round.
	summaries        map[*ssa.Function]*facts.UnsafeSummary
	foreignSummaries map[*ssa.Function]*facts.UnsafeSummary
	frozen           bool // set once run finishes so Result is safe for concurrent readers
	// fields and globals hold the struct fields and package variables
	// into which the package stores a derived uintptr, with the position
	// of one such store.
	fields  map[engine.FieldKey]token.Pos
	globals map[*ssa.Global]token.Pos
	changed bool

	// Monotonic flags tracking whether any local or imported UnsafeSummary has
	// non-empty entries for each field, gating dynamic VTA lookups.
	anyReadOnlyResult   bool
	anyForeignResult    bool
	anyDerivedResult    bool
	anyMutatesByteSlice bool

	// values holds the pointer provenance of each value. See value.
	values map[ssa.Value]*value
	// derived holds the uintptr values that can hold an address made
	// from a Go pointer, each with the worst state that it has at its
	// definition on any path. See checkSafepoints.
	derived map[ssa.Value]taint
	// exprs maps the position of each conversion expression T(x) in the
	// source to the extent of the expression.
	exprs map[token.Pos]span
}

type span struct{ pos, end token.Pos }

func (s span) contains(p token.Pos) bool { return s.pos <= p && p < s.end }

// conversionExprs finds the conversion expressions of the package. An
// ssa.Convert has the position of the left parenthesis of its
// expression.
func conversionExprs(pass *analysis.Pass) map[token.Pos]span {
	out := make(map[token.Pos]span)
	for _, file := range pass.Files {
		ast.Inspect(file, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if tv, ok := pass.TypesInfo.Types[call.Fun]; ok && tv.IsType() {
					out[call.Lparen] = span{call.Pos(), call.End()}
				}
			}
			return true
		})
	}
	return out
}

// value is the pointer provenance of one SSA value: whether it points to
// Go memory, to foreign memory, or to the bytes of a string. It does
// not depend on the program point, because an SSA value has one
// definition.
//
// The provenance of uintptr values is not kept here. Whether a number is
// an address that the garbage collector has lost depends on the path;
// see checkSafepoints.
type value struct {
	kind   ProvKind
	origin types.Type
	pos    token.Pos
	// stringData is true for a pointer to the bytes of a string.
	stringData bool
	// static is true for a pointer to a package variable. The garbage
	// collector never frees or moves such memory.
	static bool
}

var (
	cleanValue   = &value{kind: ProvClean}
	unknownValue = &value{kind: ProvUnknown}
)

func (v *value) equal(o *value) bool {
	if v == nil || o == nil {
		return v == o
	}
	return v.kind == o.kind && v.pos == o.pos && v.stringData == o.stringData && v.static == o.static &&
		(v.origin == o.origin || (v.origin != nil && o.origin != nil && types.Identical(v.origin, o.origin)))
}

// joinValues is Join for the internal values. A nil value is "no
// information yet" and is the identity of the join.
func joinValues(a, b *value) *value {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	case a == b || a.equal(b):
		return a
	}
	p := Join(Provenance{Kind: a.kind, OriginType: a.origin, OriginPos: a.pos},
		Provenance{Kind: b.kind, OriginType: b.origin, OriginPos: b.pos})
	return &value{
		kind: p.Kind, origin: p.OriginType, pos: p.OriginPos,
		stringData: a.stringData && b.stringData,
		static:     a.static && b.static,
	}
}

// defaultValue is the value of something that the analysis does not
// follow: a number is clean, anything that can hold a pointer is unknown.
func defaultValue(t types.Type) *value {
	if isInteger(t) {
		return cleanValue
	}
	return unknownValue
}

// kind returns the final provenance of a value. It never returns nil.
func (a *pkgAnalysis) kind(v ssa.Value) *value {
	if val := a.lookup(v); val != nil {
		return val
	}
	return defaultValue(v.Type())
}

// isTrackedValue reports whether v is an SSA instruction whose provenance
// transfer can produce something other than defaultValue(v.Type()).
func isTrackedValue(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Alloc, *ssa.MakeSlice, *ssa.MakeMap, *ssa.MakeChan, *ssa.MakeClosure,
		*ssa.FieldAddr, *ssa.IndexAddr, *ssa.Slice, *ssa.ChangeType, *ssa.Convert, *ssa.Phi:
		return true
	case *ssa.BinOp:
		return isInteger(x.Type())
	case *ssa.UnOp:
		return x.Op == token.MUL
	case *ssa.Call:
		_, isTuple := x.Type().(*types.Tuple)
		return !isTuple
	case *ssa.Extract:
		_, ok := x.Tuple.(*ssa.Call)
		return ok
	}
	return false
}

// lookup returns the current provenance of an operand, or nil if the
// fixpoint of its function did not reach it yet.
func (a *pkgAnalysis) lookup(v ssa.Value) *value {
	if val, ok := a.values[v]; ok {
		return val
	}
	switch x := v.(type) {
	case *ssa.Const:
		return cleanValue
	case *ssa.Global:
		return &value{kind: ProvGoPtr, origin: elemType(x.Type()), pos: x.Pos(), static: true}
	case *ssa.Parameter, *ssa.FreeVar, *ssa.Function, *ssa.Builtin:
		return defaultValue(v.Type())
	}
	if !isTrackedValue(v) {
		return defaultValue(v.Type())
	}
	return nil
}

// maxKindRounds bounds the fixpoint of one function. A value changes at
// most a few times, so the bound is only reached by very long chains of
// loop-carried values.
const maxKindRounds = 8

// computeKinds computes the pointer provenance of every tracked value of fn.
//
// A value in a loop can depend on itself through a phi node. The
// function starts with "no information" for every tracked value and applies
// the transfer functions until nothing changes.
func (a *pkgAnalysis) computeKinds(fn *ssa.Function) {
	// On round 0, evaluate every tracked value once and check whether any
	// instruction can depend on a value defined later in fn.Blocks (a load
	// from a local Alloc/Convert, or any non-forward CFG edge). With only
	// forward edges, fn.Blocks is in topological order so every operand
	// (including Phi inputs) is evaluated before use and one pass converges.
	needFixpoint := false
	for _, b := range fn.Blocks {
		if !needFixpoint {
			for _, succ := range b.Succs {
				if succ.Index <= b.Index {
					needFixpoint = true
					break
				}
			}
		}
		for _, instr := range b.Instrs {
			v, ok := instr.(ssa.Value)
			if !ok || !isTrackedValue(v) {
				continue
			}
			if !needFixpoint {
				if x, ok := v.(*ssa.UnOp); ok && x.Op == token.MUL {
					switch x.X.(type) {
					case *ssa.Alloc, *ssa.Convert:
						needFixpoint = true
					}
				}
			}
			a.values[v] = a.transfer(v)
		}
	}
	if !needFixpoint {
		return
	}
	for round := 1; round < maxKindRounds; round++ {
		changed := false
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				// Instructions whose transfer never reads a.values cannot
				// change after round 0.
				switch x := instr.(type) {
				case *ssa.Alloc, *ssa.MakeSlice, *ssa.MakeMap, *ssa.MakeChan, *ssa.MakeClosure, *ssa.Extract:
					continue
				case *ssa.Call:
					if _, isBuiltin := x.Common().Value.(*ssa.Builtin); !isBuiltin {
						continue
					}
				}
				v, ok := instr.(ssa.Value)
				if !ok || !isTrackedValue(v) {
					continue
				}
				if val := a.transfer(v); !val.equal(a.values[v]) {
					a.values[v] = val
					changed = true
				}
			}
		}
		if !changed {
			return
		}
	}
	// No fixpoint: the values of this function are not reliable.
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if v, ok := instr.(ssa.Value); ok && isTrackedValue(v) {
				a.values[v] = defaultValue(v.Type())
			}
		}
	}
}

// transfer computes the provenance of v from its operands. It returns
// nil if an operand that decides the result has no information yet.
func (a *pkgAnalysis) transfer(v ssa.Value) *value {
	switch x := v.(type) {
	case *ssa.Alloc:
		return &value{kind: ProvGoPtr, origin: elemType(x.Type()), pos: x.Pos()}
	case *ssa.MakeSlice, *ssa.MakeMap, *ssa.MakeChan, *ssa.MakeClosure:
		return &value{kind: ProvGoPtr, pos: x.Pos()}
	case *ssa.FieldAddr:
		return a.derivedAddr(x.X, x.Type(), x.Pos())
	case *ssa.IndexAddr:
		return a.derivedAddr(x.X, x.Type(), x.Pos())
	case *ssa.Slice:
		if isString(x.X.Type()) {
			return cleanValue
		}
		base := a.lookup(x.X)
		if base != nil && base.stringData && isByteSlice(x.Type()) {
			// (*[N]byte)(unsafe.Pointer(unsafe.StringData(s)))[:n]
			return &value{kind: ProvReadOnlyBytes, pos: x.Pos()}
		}
		return base
	case *ssa.ChangeType:
		return a.lookup(x.X)
	case *ssa.Convert:
		return a.convert(x)
	case *ssa.BinOp:
		// A number keeps the "foreign address" mark through arithmetic.
		if isInteger(x.Type()) {
			if l, r := a.lookup(x.X), a.lookup(x.Y); (l != nil && l.kind == ProvForeign) || (r != nil && r.kind == ProvForeign) {
				return &value{kind: ProvForeign, pos: x.Pos()}
			}
		}
	case *ssa.UnOp:
		if x.Op == token.MUL {
			return a.load(x)
		}
	case *ssa.Phi:
		var out *value
		for _, edge := range x.Edges {
			out = joinValues(out, a.lookup(edge))
		}
		return out
	case *ssa.Call:
		return a.callResult(x, 0, x.Type())
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok {
			return a.callResult(call, x.Index, x.Type())
		}
	}
	return defaultValue(v.Type())
}

// derivedAddr is the address of a field or an element of base.
func (a *pkgAnalysis) derivedAddr(base ssa.Value, t types.Type, pos token.Pos) *value {
	b := a.lookup(base)
	if b == nil {
		return nil
	}
	switch b.kind {
	case ProvForeign:
		return b
	case ProvGoPtr, ProvReadOnlyBytes:
		return &value{kind: ProvGoPtr, origin: elemType(t), pos: pos, static: b.static}
	}
	return unknownValue
}

func (a *pkgAnalysis) convert(c *ssa.Convert) *value {
	from, to := c.X.Type(), c.Type()
	x := a.lookup(c.X)
	if x == nil {
		return nil
	}
	switch {
	case isUnsafePointer(to) && isPointer(from):
		if x.kind == ProvForeign {
			return x
		}
		// A typed pointer is a Go pointer unless something shows that
		// it is not. The origin is the type of the object: the type
		// that the pointer had before any unsafe cast.
		origin := x.origin
		if origin == nil || x.kind != ProvGoPtr {
			origin = elemType(from)
		}
		return &value{kind: ProvUnsafePtr, origin: origin, pos: c.Pos(), stringData: x.stringData, static: x.static}
	case isPointer(to) && isUnsafePointer(from):
		switch x.kind {
		case ProvForeign:
			return x
		case ProvUnsafePtr:
			// The pointer keeps the origin of the object, so that a
			// later check can compare the new type with it.
			return &value{kind: ProvGoPtr, origin: x.origin, pos: x.pos, stringData: x.stringData, static: x.static}
		}
		return unknownValue
	case isInteger(to) && isUnsafePointer(from):
		if x.kind == ProvForeign {
			return x // the address of memory that the GC does not manage
		}
		return cleanValue
	case isUnsafePointer(to) && isInteger(from):
		if x.kind == ProvForeign {
			return &value{kind: ProvForeign, pos: c.Pos()}
		}
		// A number of unknown origin: the result can point anywhere.
		return unknownValue
	case isInteger(to) && isInteger(from):
		return x
	}
	return defaultValue(to)
}

// load is the value of *addr.
func (a *pkgAnalysis) load(u *ssa.UnOp) *value {
	t := u.Type()
	switch addr := u.X.(type) {
	case *ssa.Alloc:
		return a.loadLocal(addr, t)
	case *ssa.FreeVar:
		// A variable of an enclosing function that the closure
		// captures. cgo wraps every call with pointer arguments in
		// such a closure.
		if cell := capturedCell(addr); cell != nil {
			return a.loadLocal(cell, t)
		}
	case *ssa.Convert:
		if isByteSlice(t) && isUnsafePointer(addr.X.Type()) && a.viewsString(addr.X) {
			return &value{kind: ProvReadOnlyBytes, pos: u.Pos()}
		}
	}
	return defaultValue(t)
}

// loadLocal is the value of a local variable that lives in memory. The
// variable has a known value only if the function assigns it once and
// nothing else can change it.
func (a *pkgAnalysis) loadLocal(cell *ssa.Alloc, t types.Type) *value {
	stores, private := cellStores(cell)
	switch {
	case !private:
		return defaultValue(t)
	case len(stores) == 0 && isByteSlice(t) && a.aliasesString(cell):
		return &value{kind: ProvReadOnlyBytes, pos: cell.Pos()}
	case len(stores) == 1:
		return a.lookup(stores[0].Val)
	}
	return defaultValue(t)
}

// cellStores returns the direct assignments to a local variable that
// lives in memory. private is false if the variable can also change in
// another way: its address is passed on, or a closure that captures it
// assigns to it.
func cellStores(cell *ssa.Alloc) (stores []*ssa.Store, private bool) {
	for _, ref := range *cell.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr != cell {
				return nil, false // the address itself is stored
			}
			stores = append(stores, x)
		case *ssa.UnOp, *ssa.DebugRef:
		case *ssa.MakeClosure:
			fn, _ := x.Fn.(*ssa.Function)
			idx := slices.Index(x.Bindings, ssa.Value(cell))
			if fn == nil || idx < 0 || idx >= len(fn.FreeVars) || !onlyLoaded(fn.FreeVars[idx]) {
				return nil, false
			}
		case *ssa.Convert:
			// A cast to a header type; see aliasesString.
		default:
			return nil, false
		}
	}
	return stores, true
}

// onlyLoaded reports whether a closure only reads its captured variable.
func onlyLoaded(fv *ssa.FreeVar) bool {
	for _, ref := range *fv.Referrers() {
		switch ref.(type) {
		case *ssa.UnOp, *ssa.DebugRef, *ssa.Convert:
		default:
			return false
		}
	}
	return true
}

// capturedCell returns the local variable of an enclosing function that
// the free variable fv refers to, or nil.
func capturedCell(fv *ssa.FreeVar) *ssa.Alloc {
	for {
		fn := fv.Parent()
		idx := slices.Index(fn.FreeVars, fv)
		parent := fn.Parent()
		if idx < 0 || parent == nil {
			return nil
		}
		var binding ssa.Value
		for _, b := range parent.Blocks {
			for _, instr := range b.Instrs {
				if mc, ok := instr.(*ssa.MakeClosure); ok && mc.Fn == fn && idx < len(mc.Bindings) {
					binding = mc.Bindings[idx]
				}
			}
		}
		switch cell := binding.(type) {
		case *ssa.Alloc:
			return cell
		case *ssa.FreeVar:
			fv = cell // captured again by a nested closure
		default:
			return nil
		}
	}
}

// viewsString reports whether the unsafe.Pointer p points to something
// that describes the bytes of a string, so that a []byte read through p
// shares those bytes:
//
//   - a string variable: *(*[]byte)(unsafe.Pointer(&s));
//   - a struct that starts with a string, which pads the string header
//     to the size of a slice header;
//   - a reflect.StringHeader, or a reflect.SliceHeader whose Data field
//     comes from a string.
func (a *pkgAnalysis) viewsString(p ssa.Value) bool {
	src := a.lookup(p)
	if src == nil || src.origin == nil {
		return false
	}
	switch {
	case isString(src.origin), isHeader(src.origin, "StringHeader"):
		return true
	case isHeader(src.origin, "SliceHeader"):
		// Find the variable that holds the header.
		conv, ok := p.(*ssa.Convert)
		if !ok {
			return false
		}
		cell, ok := conv.X.(*ssa.Alloc)
		return ok && a.dataFromString(cell)
	}
	if st, ok := src.origin.Underlying().(*types.Struct); ok && st.NumFields() > 0 {
		return isString(st.Field(0).Type())
	}
	return false
}

// dataFromString reports whether the function stores the data pointer of
// a string into the Data field of the header in hdr.
func (a *pkgAnalysis) dataFromString(hdr ssa.Value) bool {
	return a.dataFromStringSeen(hdr, nil)
}

func (a *pkgAnalysis) dataFromStringSeen(hdr ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[hdr] {
		return false
	}
	if seen == nil {
		seen = make(map[ssa.Value]bool)
	}
	seen[hdr] = true
	for _, ref := range *hdr.Referrers() {
		// A composite literal is built in a temporary variable and then
		// copied as a whole.
		if store, ok := ref.(*ssa.Store); ok && store.Addr == hdr {
			if load, ok := store.Val.(*ssa.UnOp); ok && load.Op == token.MUL {
				if tmp, ok := load.X.(*ssa.Alloc); ok && tmp != hdr && tmp.Comment == "complit" && a.dataFromStringSeen(tmp, seen) {
					return true
				}
			}
		}
		field, ok := ref.(*ssa.FieldAddr)
		if !ok || field.Field != 0 {
			continue
		}
		for _, ref := range *field.Referrers() {
			if store, ok := ref.(*ssa.Store); ok && store.Addr == field && a.isStringData(store.Val) {
				return true
			}
		}
	}
	return false
}

// aliasesString reports whether the function points the []byte variable
// in cell at the bytes of a string through the legacy header types:
//
//	bh := (*reflect.SliceHeader)(unsafe.Pointer(&b))
//	bh.Data = (*reflect.StringHeader)(unsafe.Pointer(&s)).Data
func (a *pkgAnalysis) aliasesString(cell *ssa.Alloc) bool {
	for _, ref := range *cell.Referrers() {
		toUnsafe, ok := ref.(*ssa.Convert)
		if !ok || !isUnsafePointer(toUnsafe.Type()) {
			continue
		}
		for _, ref := range *toUnsafe.Referrers() {
			hdr, ok := ref.(*ssa.Convert)
			if ok && isHeader(elemType(hdr.Type()), "SliceHeader") && a.dataFromString(hdr) {
				return true
			}
		}
	}
	return false
}

// isStringData reports whether v is the Data field of a StringHeader
// view of a string, or the address of the bytes of a string as a number.
func (a *pkgAnalysis) isStringData(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.UnOp:
		field, ok := x.X.(*ssa.FieldAddr)
		if x.Op != token.MUL || !ok || field.Field != 0 {
			return false
		}
		base := a.lookup(field.X)
		return base != nil && base.origin != nil && (isString(base.origin) || isHeader(base.origin, "StringHeader"))
	case *ssa.Convert:
		src := a.lookup(x.X)
		return src != nil && src.stringData
	}
	return false
}

// callResult is the value of result idx of a call. t is the type of that
// result.
func (a *pkgAnalysis) callResult(call *ssa.Call, idx int, t types.Type) *value {
	common := call.Common()
	if b, ok := common.Value.(*ssa.Builtin); ok {
		return a.builtinResult(b, common.Args, call.Pos(), t)
	}
	if callee := common.StaticCallee(); callee != nil {
		_, isC := CFuncName(callee)
		switch {
		case isC:
			if isPointer(t) || isUnsafePointer(t) {
				return &value{kind: ProvForeign, pos: call.Pos()}
			}
			return defaultValue(t)
		case idx == 0 && (isRawSyscall(callee) || isMmap(callee)):
			// The first result of a system call can be an address, as
			// for mmap. The kernel owns that memory.
			return &value{kind: ProvForeign, pos: call.Pos()}
		}
	}
	if common.StaticCallee() != nil {
		// Neither ReadOnlyResults nor ForeignResults can be populated on any
		// local or imported summary when these flags are false.
		wantReadOnly := a.anyReadOnlyResult && isByteSlice(t)
		if !wantReadOnly && !a.anyForeignResult {
			return defaultValue(t)
		}
		callee := a.prog.SoleCallee(call)
		if callee == nil {
			return defaultValue(t)
		}
		sum := a.summary(callee)
		switch {
		case slices.Contains(sum.ReadOnlyResults, idx) && isByteSlice(t):
			return &value{kind: ProvReadOnlyBytes, pos: call.Pos()}
		case slices.Contains(sum.ForeignResults, idx):
			return &value{kind: ProvForeign, pos: call.Pos()}
		}
		return defaultValue(t)
	}
	wantReadOnly := a.anyReadOnlyResult && isByteSlice(t)
	if !wantReadOnly && !a.anyForeignResult {
		return defaultValue(t)
	}
	callees := a.prog.Callees(call)
	if len(callees) == 0 {
		return defaultValue(t)
	}
	readOnly, foreign := true, true
	for _, callee := range callees {
		sum := a.summary(callee)
		readOnly = readOnly && slices.Contains(sum.ReadOnlyResults, idx)
		foreign = foreign && slices.Contains(sum.ForeignResults, idx)
	}
	switch {
	case readOnly && isByteSlice(t):
		return &value{kind: ProvReadOnlyBytes, pos: call.Pos()}
	case foreign:
		return &value{kind: ProvForeign, pos: call.Pos()}
	}
	return defaultValue(t)
}

func (a *pkgAnalysis) builtinResult(b *ssa.Builtin, args []ssa.Value, pos token.Pos, t types.Type) *value {
	switch b.Name() {
	case "Add": // unsafe.Add(ptr, len)
		return a.lookup(args[0])
	case "StringData":
		return &value{kind: ProvGoPtr, origin: types.Typ[types.Byte], pos: pos, stringData: true}
	case "SliceData":
		src := a.lookup(args[0])
		switch {
		case src == nil:
			return nil
		case src.kind == ProvReadOnlyBytes:
			return &value{kind: ProvGoPtr, origin: types.Typ[types.Byte], pos: src.pos, stringData: true}
		case src.kind == ProvForeign:
			return src
		}
		return &value{kind: ProvGoPtr, pos: pos}
	case "Slice": // unsafe.Slice(ptr, len)
		ptr := a.lookup(args[0])
		switch {
		case ptr == nil:
			return nil
		case ptr.stringData && isByteSlice(t):
			return &value{kind: ProvReadOnlyBytes, pos: pos}
		case ptr.kind == ProvForeign:
			return ptr
		}
		return &value{kind: ptr.kind, pos: pos}
	}
	return defaultValue(t)
}

var emptyUnsafeSummary = &facts.UnsafeSummary{}

// summary returns the summary of a function of this package or of an
// imported package. Callers must treat the returned summary as read-only.
func (a *pkgAnalysis) summary(fn *ssa.Function) *facts.UnsafeSummary {
	if origin := fn.Origin(); origin != nil {
		fn = origin
	}
	if sum, ok := a.summaries[fn]; ok {
		return sum
	}
	if sum, ok := a.foreignSummaries[fn]; ok {
		return sum
	}
	if a.frozen {
		return emptyUnsafeSummary
	}
	if obj, ok := fn.Object().(*types.Func); ok {
		if sum, ok := facts.ImportUnsafeSummary(a.pass, obj); ok {
			a.foreignSummaries[fn] = sum
			return sum
		}
	}
	a.foreignSummaries[fn] = emptyUnsafeSummary
	return emptyUnsafeSummary
}

// summarizeKinds records which results of fn are read-only byte slices
// or foreign pointers. A result has the property only if every return
// statement gives it.
func (a *pkgAnalysis) summarizeKinds(fn *ssa.Function) {
	sum := a.summaries[fn]
	n := fn.Signature.Results().Len()
	foreign := make([]bool, n)
	sawForeign := make([]bool, n)
	for i := range n {
		foreign[i] = true
	}
	returns := 0
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || len(ret.Results) != n {
			continue
		}
		returns++
		for i, res := range ret.Results {
			kind := a.kind(res).kind
			// One return of a read-only slice is enough: the caller
			// cannot tell which path ran.
			if kind == ProvReadOnlyBytes {
				a.addIndex(&sum.ReadOnlyResults, i)
				a.anyReadOnlyResult = true
			}
			if c, isConst := res.(*ssa.Const); isConst && c.IsNil() {
				continue // nil on an error path
			}
			if kind == ProvForeign {
				sawForeign[i] = true
			} else {
				foreign[i] = false
			}
		}
	}
	for i := range n {
		t := fn.Signature.Results().At(i).Type()
		if returns > 0 && sawForeign[i] && foreign[i] && (isPointer(t) || isUnsafePointer(t)) {
			a.addIndex(&sum.ForeignResults, i)
			a.anyForeignResult = true
		}
	}
	sum.ReturnsReadOnlyBytes = len(sum.ReadOnlyResults) > 0
}

// addIndex adds idx to a sorted index list of a summary and records the
// change.
func (a *pkgAnalysis) addIndex(list *[]int, idx int) {
	if slices.Contains(*list, idx) {
		return
	}
	*list = append(*list, idx)
	slices.Sort(*list)
	a.changed = true
}

// isRuntime reports whether a package is part of the Go runtime. The
// runtime owns the stacks and the heap, and it keeps addresses of
// memory that the garbage collector does not move as numbers. The
// uintptr-safepoint rule does not apply to it.
func isRuntime(path string) bool {
	return path == "runtime" || strings.HasPrefix(path, "runtime/internal/") || strings.HasPrefix(path, "internal/runtime/")
}

// isReflectAddr reports whether fn is reflect.Value.Pointer or
// reflect.Value.UnsafeAddr. Both return an address as a uintptr.
func isReflectAddr(fn *ssa.Function) bool {
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj.Pkg() == nil || obj.Pkg().Path() != "reflect" {
		return false
	}
	recv := obj.Signature().Recv()
	if recv == nil || (obj.Name() != "Pointer" && obj.Name() != "UnsafeAddr") {
		return false
	}
	named, ok := types.Unalias(recv.Type()).(*types.Named)
	return ok && named.Obj().Name() == "Value"
}

// isRawSyscall reports whether fn is one of the system call entry
// points of package syscall or golang.org/x/sys/unix.
func isRawSyscall(fn *ssa.Function) bool {
	obj := fn.Object()
	if obj == nil || obj.Pkg() == nil {
		return false
	}
	switch obj.Pkg().Path() {
	case "syscall", "golang.org/x/sys/unix", "golang.org/x/sys/windows":
		return strings.Contains(obj.Name(), "Syscall")
	}
	return false
}

// isMmap reports whether fn maps memory into the process and returns the address or
// the bytes of the mapping.
func isMmap(fn *ssa.Function) bool {
	obj := fn.Object()
	if obj == nil || obj.Pkg() == nil || obj.Pkg().Path() != "syscall" && obj.Pkg().Path() != "golang.org/x/sys/unix" {
		return false
	}
	return obj.Name() == "Mmap" || obj.Name() == "MmapPtr"
}

// CFuncName reports whether fn is a C function as cgo presents it, and
// returns the name of the function in C. cgo gives the stub of C.f the
// name _Cfunc_f, or _C2func_f for the form that also returns errno.
func CFuncName(fn *ssa.Function) (name string, ok bool) {
	for _, prefix := range []string{"_Cfunc_", "_C2func_"} {
		if name, ok := strings.CutPrefix(fn.Name(), prefix); ok {
			return name, true
		}
	}
	if obj := fn.Object(); obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "C" {
		return obj.Name(), true
	}
	return "", false
}

func elemType(t types.Type) types.Type {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		return ptr.Elem()
	}
	return nil
}

func isPointer(t types.Type) bool {
	_, ok := t.Underlying().(*types.Pointer)
	return ok
}

func isUnsafePointer(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.UnsafePointer
}

func isUintptr(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.Uintptr
}

func isInteger(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&types.IsInteger != 0
}

func isString(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&types.IsString != 0
}

func isByteSlice(t types.Type) bool {
	s, ok := t.Underlying().(*types.Slice)
	if !ok {
		return false
	}
	b, ok := s.Elem().Underlying().(*types.Basic)
	return ok && b.Kind() == types.Byte
}

// isHeader reports whether t is reflect.SliceHeader or
// reflect.StringHeader, as named.
func isHeader(t types.Type, name string) bool {
	if t == nil {
		return false
	}
	named, ok := types.Unalias(t).(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "reflect" && named.Obj().Name() == name
}
