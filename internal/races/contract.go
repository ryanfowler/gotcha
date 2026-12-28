package races

import (
	"fmt"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds a type that breaks the contract of an interface of the standard library. The documentation of net.Conn and of
// http.RoundTripper permits calls from several goroutines at the same time, and the code that gets such an object relies on this:
//
//	func (t *transport) RoundTrip(r *http.Request) (*http.Response, error) {
//		if t.host != r.URL.Host { // reads host
//			t.host = r.URL.Host // two requests change host at the same time
//		}
//		return t.base.RoundTrip(r)
//	}

// contract is an interface whose methods can run at the same time.
type contract struct {
	pkg, name string
	// methods has the kind of each method. Two methods of different kinds can run at the same time. Usual code has only one goroutine
	// that reads from a connection, so two calls of one kind do not count, apart from the kind concurrent.
	methods map[string]int
}

// concurrent is the kind of a method that also runs at the same time as itself.
const concurrent = 0

var contracts = []contract{
	{"net", "Conn", map[string]int{
		"Read": 1, "Write": 2, "Close": 3, "SetDeadline": 4, "SetReadDeadline": 4, "SetWriteDeadline": 4, "LocalAddr": 5, "RemoteAddr": 5,
	}},
	{"net/http", "RoundTripper", map[string]int{"RoundTrip": concurrent}},
}

// contractUse is an access that a method of the contract makes to a field of its receiver.
type contractUse struct {
	method *ssa.Function
	kind   int
	path   string // from the receiver
	*lockset.Touch
	locks claim.Locks
	// steps has the calls that lead to the access, and then the access.
	steps []ssa.Instruction
}

// checkContracts reports the types whose methods change a field while a different method uses it.
func (c *checker) checkContracts() {
	signals := engine.NewSignals(c.prog)
	for _, imported := range c.pass.Pkg.Imports() {
		for _, contract := range contracts {
			if imported.Path() != contract.pkg {
				continue
			}
			iface := imported.Scope().Lookup(contract.name).Type().Underlying().(*types.Interface)
			scope := c.pass.Pkg.Scope()
			for _, name := range scope.Names() {
				typ, ok := scope.Lookup(name).(*types.TypeName)
				if !ok || typ.IsAlias() || types.IsInterface(typ.Type()) || c.skip(typ.Pos()) {
					continue
				}
				if named, ok := typ.Type().(*types.Named); ok && named.TypeParams().Len() == 0 && types.Implements(types.NewPointer(named), iface) {
					c.checkContract(typ, contract, signals)
				}
			}
		}
	}
}

// checkContract reports the first field of a type that two methods of the contract use without an order.
func (c *checker) checkContract(typ *types.TypeName, contract contract, signals *engine.Signals) {
	var uses []contractUse
	methods := c.prog.SSA.Pkg.Prog.MethodSets.MethodSet(types.NewPointer(typ.Type()))
	for i := range methods.Len() {
		sel := methods.At(i)
		kind, ok := contract.methods[sel.Obj().Name()]
		if !ok || len(sel.Index()) != 1 { // a promoted method belongs to a different type
			continue
		}
		if fn := c.prog.SSA.Pkg.Prog.FuncValue(sel.Obj().(*types.Func)); fn != nil {
			w := contractWalk{checker: c, method: fn, kind: kind, seen: make(map[contractStep]bool)}
			w.function(fn, 0, "", claim.NoLocks, nil)
			uses = append(uses, w.uses...)
		}
	}
	for _, write := range uses {
		if write.Kind != facts.AccessWrite {
			continue
		}
		for _, use := range uses {
			// A method that writes a field and never reads it leaves a result there for its caller. Such an object is for one call.
			// Two writes to one map can stop the program, so they always count.
			if use.kind == write.kind && (use.kind != concurrent || use.Kind == facts.AccessWrite && !use.Contents) {
				continue
			}
			if use.path != write.path || !sameData(use.Touch, write.Touch) || use.locks.Meets(write.locks) ||
				waitsFor(use, write, signals) || waitsFor(write, use, signals) {
				continue
			}
			c.reportContract(typ, contract, write, use)
			return
		}
	}
}

func (c *checker) reportContract(typ *types.TypeName, contract contract, write, use contractUse) {
	name, iface := typ.Name(), contract.pkg[strings.LastIndex(contract.pkg, "/")+1:]+"."+contract.name
	verb := "reads"
	if use.Kind == facts.AccessWrite {
		verb = "changes"
	}
	other := fmt.Sprintf("%s %s it at %s", use.method.Name(), verb, c.at(use.Pos))
	if use.at() == write.at() || use.method == write.method {
		other = "a second call uses it"
	}
	c.emit(write.Fn, report.RuleContractRace, write.Pos, name+"."+write.path,
		fmt.Sprintf("%s.%s has no lock, but calls of a %s can run at the same time", name, write.path, iface),
		fmt.Sprintf("%s changes %s.%s without a lock, and %s; the contract of %s permits these calls at the same time", write.method.Name(), name, write.path, other, iface),
		[]report.Evidence{
			{Pos: write.Pos, Label: write.method.Name() + " changes it here", Kind: report.StepConflict},
			{Pos: use.Pos, Label: use.method.Name() + " uses it here", Kind: report.StepConflict},
		})
}

// sameData reports whether use has an effect on the data that write changes: the field itself, or the map in the field.
func sameData(use, write *lockset.Touch) bool {
	if use.Kind == facts.AccessWrite || !write.Contents {
		return use.Contents == write.Contents
	}
	for _, ref := range *use.Addr.Referrers() {
		if load, ok := ref.(*ssa.UnOp); ok && slices.ContainsFunc(*load.Referrers(), func(user ssa.Instruction) bool {
			switch user.(type) {
			case *ssa.Lookup, *ssa.Range:
				return true
			}
			return false
		}) {
			return true
		}
	}
	return false
}

func (u contractUse) at() ssa.Instruction { return u.steps[len(u.steps)-1] }

// waitsFor reports whether use possibly comes only after an operation of the method of other: use first waits for an event that this
// method makes, takes the lock that other has, or reads an atomic variable that this method sets.
func waitsFor(use, other contractUse, signals *engine.Signals) bool {
	gives := slices.DeleteFunc(slices.Clone(signals.Of(other.method)), func(g engine.Signal) bool { return !g.Known() })
	flags := make(map[engine.FieldKey]bool)
	eachCall(other.method, make(map[*ssa.Function]bool), func(call ssa.CallInstruction) {
		if field, reads, ok := atomicField(call); ok && !reads {
			flags[field] = true
		}
	})
	for _, step := range use.steps {
		for _, b := range step.Parent().Blocks {
			for _, instr := range b.Instrs {
				if !engine.MayPrecede(instr, step, nil) {
					continue
				}
				if slices.ContainsFunc(signals.At(instr), func(w engine.Signal) bool { return w.Known() && w.WaitsFor(gives) }) {
					return true
				}
				found := false
				callsAt(instr, make(map[*ssa.Function]bool), func(call ssa.CallInstruction) {
					field, _, ok := atomicField(call)
					found = found || ok && flags[field] || takesOneOf(call, other.locks) || signals.LocksElse(call)
				})
				if found {
					return true
				}
			}
		}
	}
	return false
}

// takesOneOf reports whether call takes a mutex with a name in locks.
func takesOneOf(call ssa.CallInstruction, locks claim.Locks) bool {
	op, ok := engine.MutexCall(call.Common())
	if !ok || !op.Acquire {
		return false
	}
	if key, ok := engine.ResolveLockKey(call.Common().Args[0], nil); ok {
		if id, ok := engine.StoredLockID(call.Parent(), key); ok {
			return locks.Meets(claim.NamedLocks(id))
		}
	}
	return locks != claim.NoLocks
}

// atomicField returns the field that call uses with sync/atomic. reads is true if call does not change the field.
func atomicField(call ssa.CallInstruction) (field engine.FieldKey, reads, ok bool) {
	common := call.Common()
	callee := common.StaticCallee()
	if callee == nil || len(common.Args) == 0 {
		return field, false, false
	}
	if callee = engine.Declared(callee); callee.Pkg == nil || callee.Pkg.Pkg.Path() != "sync/atomic" {
		return field, false, false
	}
	if addr, isField := common.Args[0].(*ssa.FieldAddr); isField {
		field, ok = engine.ResolveFieldKey(addr)
	}
	return field, strings.HasPrefix(callee.Name(), "Load"), ok
}

// eachCall calls do for the calls of fn, and of the functions of the package that it calls.
func eachCall(fn *ssa.Function, seen map[*ssa.Function]bool, do func(ssa.CallInstruction)) {
	if seen[fn] {
		return
	}
	seen[fn] = true
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			callsAt(instr, seen, do)
		}
	}
}

// callsAt is eachCall for one instruction.
func callsAt(instr ssa.Instruction, seen map[*ssa.Function]bool, do func(ssa.CallInstruction)) {
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return
	}
	do(call)
	if callee := engine.Declared(call.Common().StaticCallee()); callee != nil && callee.Pkg == instr.Parent().Pkg {
		eachCall(callee, seen, do)
	}
}

// contractWalk finds the accesses that a method makes to the fields of its receiver, also in the functions of the package that it calls.
type contractWalk struct {
	*checker
	method *ssa.Function
	kind   int
	seen   map[contractStep]bool
	uses   []contractUse
}

// contractStep is a function that gets the receiver, or an object behind it, in a parameter.
type contractStep struct {
	fn    *ssa.Function
	param int
	path  string
	locks claim.Locks
}

// maxContractDepth is the maximum number of calls between the method and an access.
const maxContractDepth = 4

// function adds the accesses of fn. Its parameter param is the object at path from the receiver. locks has the locks of the callers.
func (w *contractWalk) function(fn *ssa.Function, param int, path string, locks claim.Locks, steps []ssa.Instruction) {
	step := contractStep{fn, param, path, locks}
	info := w.infos[fn]
	if info == nil || w.seen[step] || len(steps) > maxContractDepth {
		return
	}
	w.seen[step] = true
	within := func(v ssa.Value) (string, bool) {
		o, ok := claim.ObjectOf(v, fn)
		return claim.Join(path, o.Path), ok && o.Global == "" && o.Param == param && !claim.HasElement(o.Path)
	}
	for _, t := range info.Touches {
		_, isMap := t.Var.Type().Underlying().(*types.Map)
		if t.Atomic || t.Once || t.Private || t.MaybePrivate || t.InTest || (t.Element || t.Pointee || t.Contents) && !isMap {
			continue
		}
		if at, ok := within(t.Addr); ok {
			w.uses = append(w.uses, contractUse{w.method, w.kind, at, t, locks.With(t.HeldState().Names(fn)), append(slices.Clone(steps), t.At())})
		}
	}
	for _, site := range info.Calls {
		callee := site.Instr.Common().StaticCallee()
		if site.Async || callee == nil || callee.Pkg != fn.Pkg {
			continue
		}
		for i, arg := range site.Instr.Common().Args {
			if _, pointer := arg.Type().Underlying().(*types.Pointer); !pointer {
				continue
			}
			if at, ok := within(arg); ok {
				w.function(callee, i, at, locks.With(site.Held.Names(fn)), append(slices.Clone(steps), site.Instr))
			}
		}
	}
}
