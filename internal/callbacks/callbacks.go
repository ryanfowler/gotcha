// Package callbacks finds how the code of a package runs the functions that other packages give to it: during the call that
// gets the function, in a goroutine, or in a goroutine for each event of a server. It reads the source of the libraries for
// this. Thus, no list of the servers is necessary.
//
// A function comes to a package in two ways. The caller can pass it to a parameter. The caller can also put it into a slot:
// a named function type, an interface with methods, or a field of a struct.
//
//	pool.Submit(s.work)                   // a parameter
//	dns.HandleFunc(".", s.answer)         // a parameter that goes into the slot dns.HandlerFunc
//	server := &dns.Server{Handler: s.mux} // the slot dns.Handler.ServeDNS
package callbacks

import (
	"go/types"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// Analyzer finds the runs for a package that gotcha examines.
var Analyzer = newAnalyzer(lockset.Analyzer)

// ForDependencies returns the analyzer for the packages that only supply facts. locks is the analyzer that finds their locks.
func ForDependencies(locks *analysis.Analyzer) *analysis.Analyzer {
	if locks == lockset.SummaryAnalyzer {
		return withSummaries
	}
	return withAccesses
}

var withSummaries, withAccesses = newAnalyzer(lockset.SummaryAnalyzer), newAnalyzer(lockset.AccessAnalyzer)

func newAnalyzer(locks *analysis.Analyzer) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:       "gotchacallbacks",
		Doc:        "finds how the functions of a package run the functions that they get",
		Requires:   []*analysis.Analyzer{engine.Analyzer, locks},
		FactTypes:  []analysis.Fact{new(facts.Callbacks)},
		ResultType: reflect.TypeFor[*Runs](),
		Run: func(pass *analysis.Pass) (any, error) {
			r := &Runs{
				prog:   pass.ResultOf[engine.Analyzer].(*engine.Program),
				locks:  pass.ResultOf[locks].(locker),
				params: make(map[param]facts.CallbackRun),
				slots:  make(map[string]facts.CallbackRun),
				known:  make(map[ssa.Value]facts.CallbackRun),
			}
			for _, fact := range pass.AllPackageFacts() {
				if known, ok := fact.Fact.(*facts.Callbacks); ok && fact.Package != pass.Pkg {
					r.add(known)
				}
			}
			r.changed = r.findChanges()
			own := &facts.Callbacks{Slots: newSites(r).slots()}
			r.add(own)
			own.Params = r.ownParams()
			if len(own.Slots)+len(own.Params) > 0 {
				pass.ExportPackageFact(own)
			}
			return r, nil
		},
	}
}

type locker interface {
	MayHoldAt(call ssa.CallInstruction) bool
}

// Runs tells how a package and its dependencies run the functions that they get.
type Runs struct {
	prog   *engine.Program
	locks  locker
	params map[param]facts.CallbackRun // of other packages
	slots  map[string]facts.CallbackRun
	known  map[ssa.Value]facts.CallbackRun // the results of value
	// changed holds what the goroutines change.
	changed changes
}

type param struct {
	fn    string
	index int
}

func (r *Runs) add(f *facts.Callbacks) {
	for _, s := range f.Slots {
		if known, ok := r.slots[s.Slot]; ok {
			s.Run = known.Both(s.Run)
		}
		r.slots[s.Slot] = s.Run
	}
	for _, p := range f.Params {
		r.params[param{p.Func, p.Param}] = p.Run
	}
}

// Method tells how the code runs a method of the values that a package converts to an interface with this method.
func (r *Runs) Method(method *types.Func) facts.CallbackRun { return r.slots[SlotOfMethod(method)] }

// supplied calls run for each function that the instruction gives to a goroutine of a dependency: the function is an argument, or
// the method of a value that the package converts to an interface of the dependency.
func (r *Runs) supplied(instr ssa.Instruction, run func(fn *ssa.Function, how facts.CallbackRun)) {
	supply := func(fn *ssa.Function, how facts.CallbackRun) {
		if fn != nil && how.Has(facts.RunInGoroutine) {
			run(fn, how)
		}
	}
	switch x := instr.(type) {
	case ssa.CallInstruction:
		if callee := x.Common().StaticCallee(); callee == nil || callee.Pkg == r.prog.SSA.Pkg {
			return
		}
		for _, arg := range x.Common().Args {
			if fn := engine.FunctionOf(arg); fn != nil {
				supply(fn, r.Use(arg, x))
			}
		}
	case *ssa.MakeInterface:
		iface, ok := x.Type().Underlying().(*types.Interface)
		if !ok {
			return
		}
		for method := range iface.Methods() {
			if how := r.Method(method); how != 0 {
				supply(r.methodOf(x.X.Type(), method), how)
			}
		}
	}
}

// methodOf returns the method of the type t that a call of the interface method runs, or nil.
func (r *Runs) methodOf(t types.Type, method *types.Func) *ssa.Function {
	obj, _, _ := types.LookupFieldOrMethod(t, true, method.Pkg(), method.Name())
	if fn, ok := obj.(*types.Func); ok {
		return r.prog.SSA.Pkg.Prog.FuncValue(fn.Origin())
	}
	return nil
}

// Slot returns the slot into which the instruction instr puts a function, or "".
func Slot(instr ssa.Instruction) string {
	switch x := instr.(type) {
	case *ssa.ChangeType:
		return slotOfType(x.Type())
	case *ssa.Store:
		if field, ok := x.Addr.(*ssa.FieldAddr); ok {
			return slotOfField(field)
		}
	}
	return ""
}

// Use tells how the code runs the function value v because of the instruction instr, which uses it. The result is not
// known if instr only copies the value.
func (r *Runs) Use(v ssa.Value, instr ssa.Instruction) facts.CallbackRun {
	switch x := instr.(type) {
	case ssa.CallInstruction:
		return r.at(x).Then(r.operand(v, x.Common()))
	case *ssa.Store:
		if x.Val != v {
			return 0
		}
	}
	return r.slots[Slot(instr)]
}

// operand tells how the callee of a call runs its operand v.
func (r *Runs) operand(v ssa.Value, call *ssa.CallCommon) facts.CallbackRun {
	var run facts.CallbackRun
	if call.Value == v {
		run = facts.RunKnown
	}
	for i, arg := range call.Args {
		if arg != v {
			continue
		}
		if run != 0 {
			return 0 // the call uses the function two times
		}
		if run = r.argument(call.StaticCallee(), i); run == 0 {
			return 0
		}
	}
	return run
}

// at tells how the function of call runs the callee.
func (r *Runs) at(call ssa.CallInstruction) facts.CallbackRun {
	run := facts.RunKnown
	if engine.WaitsIn(engine.LoopAround(call)) {
		run |= facts.RunAgain
	}
	if _, ok := call.(*ssa.Go); ok {
		if run |= facts.RunInGoroutine; r.prog.StartsForEvent(call) {
			run |= facts.RunForEvents
		}
	} else if r.locks.MayHoldAt(call) {
		run |= facts.RunLocked
	}
	if r.prog.PossiblyAlone(call) || r.gated(call) {
		run |= facts.RunInTurn
	}
	return run
}

// waited reports whether call starts a goroutine whose end the function can wait for.
func waited(call ssa.CallInstruction) bool { return startsGoroutine(call) && engine.Joins(call) }

func startsGoroutine(call ssa.CallInstruction) bool {
	_, ok := call.(*ssa.Go)
	return ok || engine.StartsArgument(call.Common().StaticCallee())
}

// argument tells how fn runs the function that it gets as argument i.
func (r *Runs) argument(fn *ssa.Function, i int) facts.CallbackRun {
	if fn = engine.Declared(fn); fn == nil {
		return 0
	}
	if fn.Pkg == r.prog.SSA.Pkg && i < len(fn.Params) {
		return r.value(fn.Params[i])
	}
	if run := ofStdlib(fn); run != 0 {
		return run
	}
	return r.params[param{fn.RelString(nil), i}]
}

// ofStdlib tells how a function of the standard library runs its arguments.
func ofStdlib(fn *ssa.Function) facts.CallbackRun {
	switch {
	case engine.StartsArgument(fn):
		return facts.RunKnown | facts.RunInGoroutine
	case fn.Pkg != nil && callers[fn.Pkg.Pkg.Path()], engine.SSAFuncIs(fn, "(*sync.Map).Range"):
		return facts.RunKnown
	}
	return 0
}

// callers holds the packages of the standard library whose functions call their arguments before they return.
var callers = map[string]bool{
	"bytes": true, "go/ast": true, "io/fs": true, "maps": true, "path/filepath": true, "slices": true, "sort": true, "strings": true,
}

// value tells how the package runs the function v, which is a parameter, a variable of a closure, or a closure. All the uses of
// v must agree.
func (r *Runs) value(v ssa.Value) facts.CallbackRun {
	if run, ok := r.known[v]; ok {
		return run
	}
	r.known[v] = 0 // for a recursive function
	run := facts.CallbackRun(0)
	found, agree := false, true
	seen := map[ssa.Value]bool{v: true}
	work := []ssa.Value{v}
	follow := func(copied ssa.Value) {
		if !seen[copied] {
			seen[copied] = true
			work = append(work, copied)
		}
	}
	use := func(next facts.CallbackRun) {
		if found {
			next = run.Both(next)
		}
		run, found, agree = next, true, agree && next != 0
	}
	for i := 0; i < len(work) && agree; i++ {
		if len(work) > engine.MaxSteps {
			return 0
		}
		v := work[i]
		if v.Referrers() == nil {
			return 0
		}
		for _, ref := range *v.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
			case ssa.CallInstruction:
				if waited(x) {
					return 0
				}
				use(r.Use(v, x))
			case *ssa.MakeClosure:
				lit, ok := x.Fn.(*ssa.Function)
				index := slices.Index(x.Bindings, v)
				if !ok || index < 0 || index >= len(lit.FreeVars) {
					return 0
				}
				if inner := r.value(lit.FreeVars[index]); inner != 0 {
					use(r.value(x).Then(inner))
				} else {
					use(0)
				}
			case *ssa.Phi:
				follow(x)
			case *ssa.UnOp: // a load of the variable v
				follow(x)
			case *ssa.ChangeType:
				if slot := slotOfType(x.Type()); slot != "" {
					use(r.slots[slot])
				} else {
					follow(x)
				}
			case *ssa.Store:
				cell, isCell := x.Addr.(*ssa.Alloc)
				switch {
				case x.Addr == v:
					// the value of the variable v, which the code reads elsewhere
				case !isCell:
					use(r.Use(v, x))
				default:
					if sole, ok := engine.SoleValue(cell); !ok || sole != v {
						return 0
					}
					follow(cell)
				}
			default:
				return 0
			}
		}
	}
	if !found || !agree {
		return 0
	}
	r.known[v] = run
	return run
}

// ownParams returns the runs of the parameters of the functions that other packages can call.
func (r *Runs) ownParams() []facts.CallbackParam {
	var out []facts.CallbackParam
	for _, fn := range r.prog.Funcs {
		if fn.Parent() != nil || fn.Object() == nil || !fn.Object().Exported() {
			continue
		}
		for i, p := range fn.Params {
			if _, ok := p.Type().Underlying().(*types.Signature); !ok || slotOfType(p.Type()) != "" {
				continue
			}
			if run := r.value(p); run != 0 {
				out = append(out, facts.CallbackParam{Func: fn.RelString(nil), Param: i, Run: run})
			}
		}
	}
	return out
}

// slotOfType returns the slot of a named function type or of an interface, or "" if t is another type or a type of the
// standard library.
func slotOfType(t types.Type) string {
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj().Pkg() == nil || engine.IsStdlibPkg(named.Obj().Pkg().Path()) || named.Obj().Parent() != named.Obj().Pkg().Scope() {
		return ""
	}
	switch named.Underlying().(type) {
	case *types.Signature, *types.Interface:
		return named.Obj().Pkg().Path() + "." + named.Obj().Name()
	}
	return ""
}

// SlotOfMethod returns the slot of a method of an interface, or "". An interface that embeds another one has the slots of this
// interface.
func SlotOfMethod(method *types.Func) string {
	recv := method.Signature().Recv()
	if recv == nil {
		return ""
	}
	name := slotOfType(recv.Type())
	if name == "" {
		return ""
	}
	return name + "." + method.Name()
}

// slotOfField returns the slot of a field with an unnamed function type.
func slotOfField(field *ssa.FieldAddr) string {
	key, ok := engine.ResolveFieldKey(field)
	v, isVar := engine.FieldVar(field)
	if !ok || !isVar || engine.IsStdlibPkg(key.PkgPath) {
		return ""
	}
	if _, isFunc := types.Unalias(v.Type()).(*types.Signature); !isFunc {
		return ""
	}
	return key.PkgPath + "." + key.String()
}

// InRepository reports whether the package of a slot is probably from the same repository as the package with the path pkg.
func InRepository(slot, pkg string) bool {
	parts := strings.SplitN(pkg, "/", 4)
	rest, ok := strings.CutPrefix(slot, strings.Join(parts[:min(len(parts), 3)], "/"))
	return ok && (strings.HasPrefix(rest, "/") || strings.HasPrefix(rest, "."))
}
