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

// maxDynamicTargets is the largest number of callees that targetsOf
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

type fileEntry struct {
	base, end token.Pos
	file      *token.File
}

// Program is the SSA view of one package. All gotcha modules share one
// Program per analysis pass.
type Program struct {
	SSA *buildssa.SSA

	// Funcs lists every source function of the package followed by its
	// nested anonymous functions, in a deterministic order.
	Funcs []*ssa.Function

	// GeneratedFiles holds the files that a program wrote. It does not hold a
	// file that cgo made from a file that a person wrote. It is nil without
	// source information.
	GeneratedFiles map[*token.File]bool

	// Linked holds the functions and the variables that code outside of the Go files of the package can use; see linked.
	Linked []string

	// UnusedTests holds the functions in _test.go files that no code uses; see unusedTests.
	UnusedTests []string

	fset      *token.FileSet
	files     []fileEntry           // sorted by base for lock-free FileOf lookups
	singleUse map[types.Object]bool // the keys are origins of generic functions
	noReturn  *noReturnResult       // nil without source information

	cgOnce sync.Once
	cg     *callgraph.Graph

	calleesOnce sync.Once
	callees     map[ssa.CallInstruction][]*ssa.Function // see dynamicCallees

	loops       sync.Map // *ssa.Function to map[*ssa.BasicBlock]bool; see LoopBlocks
	waits       sync.Map // *ssa.Function to *functionWaits; see waitsOf
	calleeWaits sync.Map // calleeDepth to Wait; see calleeWait
	claimed     sync.Map // *ssa.BasicBlock or claimKey to Turn; see Claimed
	fieldTests  sync.Map // *ssa.BasicBlock to FieldTests; see TestsBefore
	lockCalls   sync.Map // *ssa.Function to lockCalls; see lockCallsOf
	reads       sync.Map // readsKey to []string; see placesRead

	waitersOnce sync.Once
	waiters     waiters // see findWaiters

	dynOnce           sync.Once
	ifaceMethods      map[string]bool
	invokedMethods    map[string]bool // the methods that the package calls or uses through an interface or a type parameter
	usedMethods       map[string]bool // see addUsedMethods
	hasTypeParamIface bool
	funcSigs          map[funcSigKey]bool

	turnOnce   sync.Once
	turns      map[*ssa.Function][]ssa.Instruction // see turnsOf
	sent       map[any]bool                        // see indexSends
	originOnce sync.Once
	origins    origins // see KnowsCallees
	openOnce   sync.Once
	structs    *openStructs // see isOpen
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
	if nr.built != nil {
		return nr.built, nil
	}
	return build(pass, nr), nil
}

// build makes the SSA form of the package. It has no code after a call that nr knows.
func build(pass *analysis.Pass, nr *noReturnResult) *Program {
	files, info := pass.Files, pass.TypesInfo
	if nr.source != nil {
		files, info = nr.source.files, nr.source.info
	}
	self := pass.Pkg
	prog := ssa.NewProgram(pass.Fset, ssa.BuilderMode(0))
	prog.SetNoReturn(func(fn *types.Func) bool { return nr.neverReturns(self, fn) })
	startMeter(prog, self)

	createImports(prog, pass)

	ssapkg := prog.CreatePackage(pass.Pkg, files, info, false)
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
		callMethodsDirectly(initFn)
		for _, lit := range initFn.AnonFuncs {
			addAnons(lit)
		}
	}
	for _, fn := range funcs {
		callMethodsDirectly(fn)
	}

	// Dependency passes release types.Info after SSA construction. Keep
	// only the source-use distinction needed to rule out indirect callers.
	singleUse := make(map[types.Object]bool)
	for _, obj := range pass.TypesInfo.Uses {
		if fn, ok := obj.(*types.Func); ok && fn.Pkg() == self && !fn.Exported() {
			fn = fn.Origin() // each instance of a generic type has its own methods
			_, seen := singleUse[fn]
			singleUse[fn] = !seen
		}
	}

	entries := make([]fileEntry, 0, len(pass.Files))
	seenFiles := make(map[*token.File]bool, len(pass.Files))
	for _, f := range pass.Files {
		if tf := pass.Fset.File(f.FileStart); tf != nil && !seenFiles[tf] {
			seenFiles[tf] = true
			entries = append(entries, fileEntry{
				base: token.Pos(tf.Base()),
				end:  token.Pos(tf.Base() + tf.Size()),
				file: tf,
			})
		}
	}
	slices.SortFunc(entries, func(a, b fileEntry) int { return cmp.Compare(a.base, b.base) })

	links := linked(pass)
	return &Program{
		SSA:            &buildssa.SSA{Pkg: ssapkg, SrcFuncs: funcs},
		Funcs:          funcs,
		GeneratedFiles: generatedFiles(pass.Fset, pass.Files),
		Linked:         links,
		UnusedTests:    unusedTests(pass, links),
		fset:           pass.Fset,
		files:          entries,
		singleUse:      singleUse,
		noReturn:       nr,
	}
}

// SyntaxOf returns the syntax of fn, or nil. Use it in place of fn.Syntax, which can have more statements; see addStops.
func (p *Program) SyntaxOf(fn *ssa.Function) ast.Node {
	syntax := fn.Syntax()
	if p.noReturn != nil && p.noReturn.source != nil {
		if original, ok := p.noReturn.source.originals[syntax]; ok {
			return original
		}
	}
	return syntax
}

// FileOf returns the *token.File for pos without locking the shared
// token.FileSet when pos belongs to this package. It falls back to p.fset for
// positions in imported packages.
func (p *Program) FileOf(pos token.Pos) *token.File {
	if !pos.IsValid() || p == nil {
		return nil
	}
	if len(p.files) > 0 {
		// Binary search for the last fileEntry with base <= pos.
		lo, hi := 0, len(p.files)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if p.files[mid].base <= pos {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		if lo > 0 {
			e := p.files[lo-1]
			if pos <= e.end {
				return e.file
			}
		}
	}
	if p.fset != nil {
		return p.fset.File(pos)
	}
	return nil
}

// Position returns the token.Position for pos using FileOf to avoid global
// FileSet lock contention on package-local positions.
func (p *Program) Position(pos token.Pos) token.Position {
	if f := p.FileOf(pos); f != nil {
		return f.Position(pos)
	}
	return token.Position{}
}

// SingleUse reports whether a private function has exactly one source
// reference in the package. The references to all instances of a generic
// function count together. Without source information it returns false.
func (p *Program) SingleUse(fn *ssa.Function) bool {
	obj, ok := fn.Object().(*types.Func)
	return ok && p.singleUse[obj.Origin()]
}

// addUsedMethods records the methods that code can call through the interface t. all has the methods of a value that the code converts to t:
// if a different package has the interface, or if it has no method, code can also find the other methods of the value.
func (p *Program) addUsedMethods(t types.Type, all *types.MethodSet) {
	if p.usedMethods == nil {
		p.usedMethods = make(map[string]bool)
	}
	iface := t.Underlying().(*types.Interface)
	for method := range iface.Methods() {
		p.usedMethods[method.Name()] = true
	}
	named, ok := types.Unalias(t).(*types.Named)
	if all != nil && (iface.NumMethods() == 0 || ok && (p.SSA == nil || named.Obj().Pkg() != p.SSA.Pkg.Pkg)) {
		for method := range all.Methods() {
			p.usedMethods[method.Obj().Name()] = true
		}
	}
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
		p.invokedMethods = make(map[string]bool)

		// recordInvoked records the method of an interface for which fn is a method value or a method expression.
		recordInvoked := func(fn *ssa.Function) {
			if fn == nil {
				return
			}
			if method, ok := fn.Object().(*types.Func); ok && method.Signature().Recv() != nil && types.IsInterface(method.Signature().Recv().Type()) {
				p.invokedMethods[method.Name()] = true
			}
		}
		recordFuncVal := func(v ssa.Value) {
			recordInvoked(FunctionOf(v))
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
						p.addUsedMethods(mi.Type(), fn.Prog.MethodSets.MethodSet(t))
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
					if assert, ok := instr.(*ssa.TypeAssert); ok && types.IsInterface(assert.AssertedType) {
						p.addUsedMethods(assert.AssertedType, nil)
					}
					if ci, ok := instr.(ssa.CallInstruction); ok {
						c := ci.Common()
						recordInvoked(c.StaticCallee())
						if c.IsInvoke() {
							p.invokedMethods[c.Method.Name()] = true
						}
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
	p.cgOnce.Do(func() { p.cg = buildLocalCallGraph(p.SSA.Pkg, p.Funcs, maxVTAFuncs) })
	return p.cg
}

// dynamicCallees returns the result of targetsOf for a dynamic call. The
// first call resolves all dynamic calls of the package: a search of the edges of
// the caller for each call is slow if the caller has many calls.
func (p *Program) dynamicCallees(call ssa.CallInstruction) []*ssa.Function {
	p.calleesOnce.Do(func() {
		cg := p.CallGraph()
		if cg == nil {
			return
		}
		p.callees = make(map[ssa.CallInstruction][]*ssa.Function)
		bySite := make(map[ssa.CallInstruction][]*callgraph.Edge)
		for _, node := range cg.Nodes {
			clear(bySite)
			for _, edge := range node.Out {
				if edge.Site != nil && edge.Site.Common().StaticCallee() == nil {
					bySite[edge.Site] = append(bySite[edge.Site], edge)
				}
			}
			for site, edges := range bySite {
				if targets := targetsOf(edges); targets != nil {
					p.callees[site] = slices.Clip(targets)
				}
			}
		}
	})
	return p.callees[call]
}

// SoleCallee returns the single function that call may invoke, or nil if
// the callee is unknown or has multiple targets. For static and builtin calls,
// it avoids allocating a slice.
func (p *Program) SoleCallee(call ssa.CallInstruction) *ssa.Function {
	var buf [1]*ssa.Function
	if callees := p.CalleesInto(call, &buf); len(callees) == 1 {
		return callees[0]
	}
	return nil
}

// Callees returns the functions that call may invoke. See
// targetsOf. The package-local call graph is built on the first
// dynamic call that could have a local target. Several analyzers can call
// Callees at the same time. The caller must not change the result.
func (p *Program) Callees(call ssa.CallInstruction) []*ssa.Function {
	return p.CalleesInto(call, nil)
}

// CalleesInto is like Callees, but stores a single static callee in buf
// (when non-nil) instead of allocating a 1-element slice.
func (p *Program) CalleesInto(call ssa.CallInstruction, buf *[1]*ssa.Function) []*ssa.Function {
	if callee := call.Common().StaticCallee(); callee != nil {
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
	return p.dynamicCallees(call)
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

// buildLocalCallGraph runs VTA over the source functions srcFuncs of pkg.
// The graph resolves interface and closure calls whose targets are in the
// package. It has no knowledge of other packages.
//
// The result is nil if there are more than maxFuncs functions or if VTA
// fails. VTA documents that it needs SSA built with ssa.InstantiateGenerics,
// and buildssa does not set that mode, so a failure on unusual generic code
// is treated as "no call graph": every dynamic call is then unknown.
func buildLocalCallGraph(pkg *ssa.Package, srcFuncs []*ssa.Function, maxFuncs int) (cg *callgraph.Graph) {
	if len(srcFuncs) > maxFuncs {
		return nil
	}
	funcs := make(map[*ssa.Function]bool, len(srcFuncs))
	for _, fn := range srcFuncs {
		funcs[fn] = true
	}
	// The package initializer stores the initial values of function-typed
	// globals. Without it VTA misses those targets.
	if pkg != nil {
		if init := pkg.Func("init"); init != nil {
			funcs[init] = true
			if len(funcs) > maxFuncs {
				return nil
			}
		}
		// Include promoted-method wrappers so VTA connects calls through
		// embedded structs and interfaces to their concrete implementations.
		called := wrapperCalls(funcs)
		for _, member := range pkg.Members {
			t, ok := member.(*ssa.Type)
			if !ok {
				continue
			}
			for _, typ := range []types.Type{t.Type(), types.NewPointer(t.Type())} {
				mset := pkg.Prog.MethodSets.MethodSet(typ)
				for i := range mset.Len() {
					sel := mset.At(i)
					if len(sel.Index()) == 1 && !sel.Indirect() || !called[sel.Obj().Name()] {
						continue
					}
					fn := pkg.Prog.MethodValue(sel)
					if fn != nil && len(fn.Blocks) > 0 && isMethodWrapper(fn) {
						funcs[fn] = true
						if len(funcs) > maxFuncs {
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

// UnwrapMethodWrapper returns the method that fn calls, if fn is a function that
// the compiler makes to call a promoted method, or to call a method of T with a
// *T. Otherwise, or if the method is that of an embedded interface, the result
// is nil. The method can be an instance of a generic method.
func UnwrapMethodWrapper(fn *ssa.Function) *ssa.Function {
	if fn == nil || !isMethodWrapper(fn) {
		return nil
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			// The wrapper can also call a builtin that examines its receiver.
			if call, ok := instr.(*ssa.Call); ok {
				if callee := call.Call.StaticCallee(); callee != nil {
					return callee
				}
			}
		}
	}
	return nil
}

// targetsOf returns the targets of the edges of one dynamic call, in a
// deterministic order, if there are between one and maxDynamicTargets.
// In every other case the result is nil and the caller must treat the call
// as unknown.
//
// Each returned function is a declared or anonymous function, of this
// package or another one, whose parameters line up with the call: the
// receiver, if any, is parameter 0.
// An instance of a generic function is replaced by the generic function.
// A call that may reach a compiler-made wrapper (a bound method value, a
// method expression thunk, an interface method wrapper) is unknown,
// because the parameters of a wrapper do not line up with its method.
func targetsOf(edges []*callgraph.Edge) []*ssa.Function {
	var targets []*ssa.Function
	for _, edge := range edges {
		if edge.Callee == nil {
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

// FuncValue returns the function behind a function literal or function name, or nil.
func FuncValue(v ssa.Value) *ssa.Function {
	switch x := v.(type) {
	case *ssa.Function:
		return x
	case *ssa.MakeClosure:
		fn, _ := x.Fn.(*ssa.Function)
		return fn
	}
	return nil
}

// OnlyGo reports whether closure fn is only ever launched directly via a go
// statement (never called synchronously, deferred, stored, or passed as a value).
func OnlyGo(fn *ssa.Function) bool {
	if fn.Parent() == nil || fn.Referrers() == nil {
		return false
	}
	foundGo := false
	checkRefs := func(v ssa.Value) bool {
		if v.Referrers() == nil {
			return false
		}
		for _, ref := range *v.Referrers() {
			switch r := ref.(type) {
			case *ssa.DebugRef:
			case *ssa.Go:
				if r.Call.Value == v {
					foundGo = true
					continue
				}
				return false
			default:
				return false
			}
		}
		return true
	}
	for _, ref := range *fn.Referrers() {
		switch r := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.MakeClosure:
			if !checkRefs(r) {
				return false
			}
		case *ssa.Go:
			if r.Call.Value == fn {
				foundGo = true
				continue
			}
			return false
		default:
			return false
		}
	}
	return foundGo
}
