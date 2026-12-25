package engine

import (
	"cmp"
	"go/ast"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/ssa"
)

// maxDynamicTargets is the largest number of callees that ResolveCallee
// returns for a dynamic call. A call with more targets is too imprecise
// to follow.
const maxDynamicTargets = 3

// maxVTAFuncs caps the number of functions (including promoted-method
// wrappers) fed to VTA for a single package. Oversized packages (such as
// generated protobuf or API schema packages with thousands of methods)
// would otherwise consume disproportionate CPU and memory in VTA.
// Exceeding this cap returns a nil call graph, trading dynamic-call
// precision (treating dynamic calls as unknown) for bounded resource use.
const maxVTAFuncs = 2000

type funcSigKey struct {
	params   int
	results  int
	variadic bool
}

func sigKey(sig *types.Signature) funcSigKey {
	return funcSigKey{
		params:   sig.Params().Len(),
		results:  sig.Results().Len(),
		variadic: sig.Variadic(),
	}
}

// Program is the SSA view of one package. All gotcha modules share one
// Program per analysis pass.
type Program struct {
	SSA *buildssa.SSA

	// Funcs lists every source function of the package followed by its
	// nested anonymous functions, in a deterministic order.
	Funcs []*ssa.Function

	singleUse map[types.Object]bool

	cgOnce sync.Once
	cg     *callgraph.Graph

	dynOnce           sync.Once
	ifaceMethods      map[string]bool
	hasTypeParamIface bool
	funcSigs          map[funcSigKey]bool

	originOnce sync.Once
	origins    origins // see KnowsCallees
}

// Analyzer builds the shared Program for a package.
var Analyzer = &analysis.Analyzer{
	Name:       "gotchassa",
	Doc:        "builds the SSA program and package-local call graph shared by the gotcha analyzers",
	Requires:   []*analysis.Analyzer{Syntax, NoReturnAnalyzer},
	ResultType: reflect.TypeFor[*Program](),
	Run:        runSSA,
}

func runSSA(pass *analysis.Pass) (any, error) {
	nr := pass.ResultOf[NoReturnAnalyzer].(*noReturnResult)

	self := pass.Pkg
	prog := ssa.NewProgram(pass.Fset, ssa.BuilderMode(0))
	prog.SetNoReturn(func(fn *types.Func) bool {
		if fn == nil {
			return false
		}
		if origin := fn.Origin(); origin != nil {
			fn = origin
		}
		if fn.Pkg() == self {
			return nr.local[fn]
		}
		return nr.imported[fn]
	})

	createImports(prog, pass)

	ssapkg := prog.CreatePackage(pass.Pkg, pass.Files, pass.TypesInfo, false)
	ssapkg.Build()

	var funcs []*ssa.Function
	var addAnons func(f *ssa.Function)
	addAnons = func(f *ssa.Function) {
		funcs = append(funcs, f)
		for _, anon := range f.AnonFuncs {
			addAnons(anon)
		}
	}

	for _, file := range pass.Files {
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			fn := pass.TypesInfo.Defs[fd.Name].(*types.Func)
			f := ssapkg.Prog.FuncValue(fn)
			if f == nil {
				panic(fn)
			}
			addAnons(f)
		}
	}
	if initFn := ssapkg.Func("init"); initFn != nil {
		for _, lit := range initFn.AnonFuncs {
			addAnons(lit)
		}
	}

	// Dependency passes release types.Info after SSA construction. Keep
	// only the source-use distinction needed to rule out indirect callers.
	singleUse := make(map[types.Object]bool)
	for _, obj := range pass.TypesInfo.Uses {
		if fn, ok := obj.(*types.Func); ok && fn.Pkg() == self && !fn.Exported() {
			_, seen := singleUse[fn]
			singleUse[fn] = !seen
		}
	}

	return &Program{
		singleUse: singleUse,
		SSA:       &buildssa.SSA{Pkg: ssapkg, SrcFuncs: funcs},
		Funcs:     funcs,
	}, nil
}

// SingleUse reports whether a private function has exactly one source
// reference in the package. Without source information it returns false.
func (p *Program) SingleUse(fn *ssa.Function) bool {
	return p.singleUse[fn.Object()]
}

// NewProgram wraps a buildssa.SSA value into a Program (used by tests).
func NewProgram(ssaRes *buildssa.SSA) *Program {
	return &Program{SSA: ssaRes, Funcs: AllFunctions(ssaRes)}
}

// scanDynamicTargets inspects the package's SSA once to collect the method
// names of all concrete types boxed into interfaces via MakeInterface and
// the signature shapes of all functions/closures used as first-class values.
// Dynamic calls whose method name or signature does not appear here cannot
// reach a runtime target defined in this package.
func (p *Program) scanDynamicTargets() {
	p.dynOnce.Do(func() {
		var ifaceMethods map[string]bool
		var funcSigs map[funcSigKey]bool
		seenTypes := make(map[types.Type]bool)

		recordFuncVal := func(v ssa.Value) {
			if sig, ok := v.Type().Underlying().(*types.Signature); ok {
				if funcSigs == nil {
					funcSigs = make(map[funcSigKey]bool)
				}
				funcSigs[sigKey(sig)] = true
			}
		}

		scanFn := func(fn *ssa.Function) {
			if fn == nil {
				return
			}
			var ops []*ssa.Value
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if mi, ok := instr.(*ssa.MakeInterface); ok {
						t := mi.X.Type()
						if _, isTP := types.Unalias(t).(*types.TypeParam); isTP {
							p.hasTypeParamIface = true
						} else if !seenTypes[t] {
							seenTypes[t] = true
							mset := fn.Prog.MethodSets.MethodSet(t)
							if mset.Len() > 0 && ifaceMethods == nil {
								ifaceMethods = make(map[string]bool)
							}
							for i := range mset.Len() {
								ifaceMethods[mset.At(i).Obj().Name()] = true
							}
						}
					}
					if ci, ok := instr.(ssa.CallInstruction); ok {
						c := ci.Common()
						for _, arg := range c.Args {
							switch arg.(type) {
							case *ssa.Function, *ssa.MakeClosure:
								recordFuncVal(arg)
							}
						}
						continue
					}
					ops = instr.Operands(ops[:0])
					for _, op := range ops {
						if op == nil {
							continue
						}
						switch (*op).(type) {
						case *ssa.Function, *ssa.MakeClosure:
							recordFuncVal(*op)
						}
					}
				}
			}
		}

		for _, fn := range p.Funcs {
			scanFn(fn)
		}
		if p.SSA != nil && p.SSA.Pkg != nil {
			if initFn := p.SSA.Pkg.Func("init"); initFn != nil {
				scanFn(initFn)
			}
		}
		p.ifaceMethods = ifaceMethods
		p.funcSigs = funcSigs
	})
}

// CanResolveDynamic reports whether the package-local VTA call graph could
// resolve call. Static calls return true; builtins return false.
func (p *Program) CanResolveDynamic(call ssa.CallInstruction) bool {
	common := call.Common()
	if _, ok := common.Value.(*ssa.Builtin); ok {
		return false
	}
	if common.StaticCallee() != nil {
		return true
	}
	p.scanDynamicTargets()
	if common.IsInvoke() {
		return p.hasTypeParamIface || p.ifaceMethods[common.Method.Name()]
	}
	sig := common.Signature()
	if sig == nil {
		return true
	}
	return p.funcSigs[sigKey(sig)]
}

// CallGraph returns the package-local VTA call graph, building it once on
// demand.
func (p *Program) CallGraph() *callgraph.Graph {
	p.cgOnce.Do(func() { p.cg = BuildLocalCallGraph(p.SSA) })
	return p.cg
}

// SoleCallee returns the single function that call may invoke, or nil if
// the callee is unknown or has multiple targets. For static and builtin calls,
// it avoids allocating a slice.
func (p *Program) SoleCallee(call ssa.CallInstruction) *ssa.Function {
	common := call.Common()
	if _, ok := common.Value.(*ssa.Builtin); ok {
		return nil
	}
	if callee := common.StaticCallee(); callee != nil {
		if src, ok := sourceFunc(callee); ok {
			return src
		}
		return nil
	}
	if callees := p.Callees(call); len(callees) == 1 {
		return callees[0]
	}
	return nil
}

// Callees returns the functions that call may invoke. See
// ResolveCallee. The package-local call graph is built on the first
// dynamic call that could have a local target. Several analyzers can call
// Callees at the same time.
func (p *Program) Callees(call ssa.CallInstruction) []*ssa.Function {
	return p.CalleesInto(call, nil)
}

// CalleesInto is like Callees, but stores a single static callee in buf
// (when non-nil) instead of allocating a 1-element slice.
func (p *Program) CalleesInto(call ssa.CallInstruction, buf *[1]*ssa.Function) []*ssa.Function {
	common := call.Common()
	if _, ok := common.Value.(*ssa.Builtin); ok {
		return nil
	}
	if callee := common.StaticCallee(); callee != nil {
		if src, ok := sourceFunc(callee); ok {
			if buf != nil {
				buf[0] = src
				return buf[:]
			}
			return []*ssa.Function{src}
		}
		return nil
	}
	if !p.CanResolveDynamic(call) {
		return nil
	}
	p.cgOnce.Do(func() { p.cg = BuildLocalCallGraph(p.SSA) })
	return ResolveCallee(p.cg, call)
}

// Frame returns the declared function that encloses fn: fn itself, or
// its outermost enclosing function if fn is a closure. Lock keys of a
// closure are relative to the parameters of its frame.
func Frame(fn *ssa.Function) *ssa.Function {
	for fn.Parent() != nil {
		fn = fn.Parent()
	}
	return fn
}

// AllFunctions returns every source function of the package once: each
// declared function followed by its nested anonymous functions.
func AllFunctions(ssaRes *buildssa.SSA) []*ssa.Function {
	var all []*ssa.Function
	seen := make(map[*ssa.Function]bool)
	var add func(fn *ssa.Function)
	add = func(fn *ssa.Function) {
		if seen[fn] {
			return
		}
		seen[fn] = true
		all = append(all, fn)
		for _, anon := range fn.AnonFuncs {
			add(anon)
		}
	}
	// SrcFuncs may or may not list anonymous functions, depending on the
	// version of buildssa. The seen set makes both forms give one result.
	for _, fn := range ssaRes.SrcFuncs {
		add(fn)
	}
	return all
}

// BuildLocalCallGraph runs VTA over the functions of one package. The
// graph resolves interface and closure calls whose targets are in the
// package. It has no knowledge of other packages.
//
// The result is nil if VTA fails. VTA documents that it needs SSA built
// with ssa.InstantiateGenerics, and buildssa does not set that mode, so a
// failure on unusual generic code is treated as "no call graph": every
// dynamic call is then unknown.
func BuildLocalCallGraph(ssaRes *buildssa.SSA) (cg *callgraph.Graph) {
	return buildLocalCallGraphLimit(ssaRes, maxVTAFuncs)
}

func buildLocalCallGraphLimit(ssaRes *buildssa.SSA, maxFuncs int) (cg *callgraph.Graph) {
	funcs := make(map[*ssa.Function]bool)
	for _, fn := range AllFunctions(ssaRes) {
		funcs[fn] = true
		if maxFuncs > 0 && len(funcs) > maxFuncs {
			return nil
		}
	}
	// The package initializer stores the initial values of function-typed
	// globals. Without it VTA misses those targets.
	if ssaRes.Pkg != nil {
		if init := ssaRes.Pkg.Func("init"); init != nil {
			funcs[init] = true
			if maxFuncs > 0 && len(funcs) > maxFuncs {
				return nil
			}
		}
		// Include promoted-method wrappers so VTA connects calls through
		// embedded structs and interfaces to their concrete implementations.
		called := wrapperCalls(funcs)
		for _, member := range ssaRes.Pkg.Members {
			t, ok := member.(*ssa.Type)
			if !ok {
				continue
			}
			for _, typ := range []types.Type{t.Type(), types.NewPointer(t.Type())} {
				mset := ssaRes.Pkg.Prog.MethodSets.MethodSet(typ)
				for i := range mset.Len() {
					sel := mset.At(i)
					if len(sel.Index()) == 1 && !sel.Indirect() || !called[sel.Obj().Name()] {
						continue
					}
					fn := ssaRes.Pkg.Prog.MethodValue(sel)
					if fn != nil && len(fn.Blocks) > 0 && isMethodWrapper(fn) {
						funcs[fn] = true
						if maxFuncs > 0 && len(funcs) > maxFuncs {
							return nil
						}
					}
				}
			}
		}
	}
	defer func() {
		if recover() != nil {
			cg = nil
		}
	}()
	return vta.CallGraph(funcs, nil)
}

// wrapperCalls returns the names of the methods for which funcs can call a
// promoted-method wrapper: those that they call through an interface, and
// those of the wrappers that they call directly. A type often has many other
// promoted methods. Their wrappers have no caller, and a wrapper calls only a
// method with its own name.
func wrapperCalls(funcs map[*ssa.Function]bool) map[string]bool {
	names := make(map[string]bool)
	for fn := range funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(ssa.CallInstruction)
				if !ok {
					continue
				}
				common := call.Common()
				if common.IsInvoke() {
					names[common.Method.Name()] = true
				} else if callee := common.StaticCallee(); callee != nil && isMethodWrapper(callee) {
					names[callee.Name()] = true
				}
			}
		}
	}
	return names
}

// isMethodWrapper reports whether fn is a function that the compiler makes to
// call a promoted method, or to call a method of T with a *T.
func isMethodWrapper(fn *ssa.Function) bool {
	return strings.HasPrefix(fn.Synthetic, "wrapper for ")
}

// ResolveCallee returns the functions that call may invoke, in a
// deterministic order.
//
// A static call gives its one callee. A dynamic call gives the targets
// that cg records for the call site, but only if there are between one and
// three. In every other case the result is nil and the caller must treat
// the call as unknown.
//
// Each returned function is a declared or anonymous function, of this
// package or another one, whose parameters line up with the call: the
// receiver, if any, is parameter 0.
// An instance of a generic function is replaced by the generic function.
// A call that may reach a compiler-made wrapper (a bound method value, a
// method expression thunk, an interface method wrapper) is unknown,
// because the parameters of a wrapper do not line up with its method.
func ResolveCallee(cg *callgraph.Graph, call ssa.CallInstruction) []*ssa.Function {
	if callee := call.Common().StaticCallee(); callee != nil {
		if src, ok := sourceFunc(callee); ok {
			return []*ssa.Function{src}
		}
		return nil
	}
	if cg == nil {
		return nil
	}
	node := cg.Nodes[call.Parent()]
	if node == nil {
		return nil
	}
	var targets []*ssa.Function
	for _, edge := range node.Out {
		if edge.Site != call || edge.Callee == nil {
			continue
		}
		src, ok := sourceFunc(edge.Callee.Func)
		if !ok {
			return nil
		}
		if slices.Contains(targets, src) {
			continue
		}
		if len(targets) >= maxDynamicTargets {
			return nil
		}
		targets = append(targets, src)
	}
	if len(targets) > 1 {
		slices.SortFunc(targets, func(a, b *ssa.Function) int {
			return cmp.Or(cmp.Compare(a.String(), b.String()), cmp.Compare(a.Pos(), b.Pos()))
		})
	}
	return targets
}

// sourceFunc maps fn to the function that it stands for. It fails for a
// compiler-made wrapper, whose parameters differ from those of the
// function it wraps.
func sourceFunc(fn *ssa.Function) (*ssa.Function, bool) {
	if origin := fn.Origin(); origin != nil {
		fn = origin
	}
	switch {
	case fn.Synthetic == "":
		// Declared or anonymous function with source.
	case strings.HasPrefix(fn.Synthetic, "from type information"):
		// Function of another package: declared, but without a body here.
	case fn.Synthetic == "range-over-func yield":
		// Body of a range-over-func loop.
	default:
		return nil, false
	}
	return fn, true
}

// PosOf returns the position of instr. Some instructions have none, such as the
// return at the end of a function or the load of an element in a range loop. The
// result is then the position of the instruction before it.
func PosOf(instr ssa.Instruction) token.Pos {
	if pos := instr.Pos(); pos.IsValid() {
		return pos
	}
	b := instr.Block()
	before := b.Instrs[:slices.Index(b.Instrs, instr)]
	for {
		for _, prev := range slices.Backward(before) {
			if pos := prev.Pos(); pos.IsValid() {
				return pos
			}
		}
		if b = b.Idom(); b == nil {
			return instr.Parent().Pos()
		}
		before = b.Instrs
	}
}
