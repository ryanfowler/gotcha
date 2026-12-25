package races

import (
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// channel is a set of ways in which one goroutine can tell another that
// it reached a point.
type channel uint8

const (
	// byLock: an unlock in one goroutine and a later lock in another.
	byLock channel = 1 << iota
	// byCancel: the end of a context, which another goroutine then sees
	// on its Done channel. Code that can cancel also has bySignal.
	byCancel
	// bySignal: everything else, such as a channel, a sync.WaitGroup,
	// or an atomic flag. The different kinds are one set, because a
	// third goroutine can pass a signal from one kind to another.
	bySignal
	// byIdle: package testing/synctest waits until the goroutines of a
	// test end or block. They need not signal.
	byIdle

	byAny = byLock | byCancel | bySignal

	// channelSets is the number of different sets of channels.
	channelSets = 1 << 4
)

// order is what an instruction can contribute to the order of events in
// two goroutines. An access A comes before an access B of another
// goroutine only if a release follows A, an acquire comes before B, and
// both use the same channel.
type order struct {
	acquire channel // can wait for, or see, an event of another goroutine
	release channel // can let another goroutine continue
}

func (o order) or(p order) order {
	return order{o.acquire | p.acquire, o.release | p.release}
}

// unknownOrder is the order of code that the analysis cannot see.
var unknownOrder = order{byAny, byAny}

// orders computes the order of instructions. It answers unknownOrder if
// it cannot see what a call does and the call has the means to reach a
// synchronization object: the checks stay silent then.
//
// The first question about an order computes the orders of all functions of
// the package. This reads the complete package and can build its call graph.
// Many checks do not ask, so newOrders does not do this work.
type orders struct {
	pass *analysis.Pass
	prog *engine.Program
	// funcs holds the functions of the package with the union of the
	// order of their instructions. Only the keys are valid before solve.
	funcs map[*ssa.Function]order
	// foreignFacts memoizes imported RaceSummary facts for foreign functions
	// (nil value caches a negative lookup).
	foreignFacts map[*types.Func]*facts.RaceSummary
	// writers holds the methods Write of the types of the package that
	// implement http.ResponseWriter.
	writers []*ssa.Function
	// defers caches the *ssa.Defer instructions in each function that has
	// RunDefers, avoiding repeated full-function scans.
	defers map[*ssa.Function][]*ssa.Defer
	// calls caches the order of the calls for which it cannot change
	// anymore.
	calls map[ssa.CallInstruction]order
	// solving is the state of solve while it runs, and nil at other times.
	solving *orderSolver
	// solved is set when solve starts, so that solve can ask for orders.
	solved bool
}

// orderSolver finds the orders of the functions of a package. The order of a
// function depends on its callees.
type orderSolver struct {
	// fn is the function whose instructions the solver reads.
	fn *ssa.Function
	// usedFuncs is set when an answer uses the order of a function. While the
	// orders grow, such an answer can change.
	usedFuncs bool
	// users holds, for each function, the functions whose order used its order.
	// A function can occur more than once.
	users map[*ssa.Function][]*ssa.Function
	// work holds the functions to read again. queued is the same as a set.
	work   []*ssa.Function
	queued map[*ssa.Function]bool
}

// changed adds the functions that used the order of fn to the work.
func (s *orderSolver) changed(fn *ssa.Function) {
	for _, user := range s.users[fn] {
		if !s.queued[user] {
			s.queued[user] = true
			s.work = append(s.work, user)
		}
	}
}

func newOrders(pass *analysis.Pass, prog *engine.Program) *orders {
	o := &orders{pass: pass, prog: prog, funcs: make(map[*ssa.Function]order, len(prog.Funcs)), calls: make(map[ssa.CallInstruction]order)}
	for _, fn := range prog.Funcs {
		o.funcs[fn] = order{}
	}
	return o
}

// solve computes funcs, if this did not occur before.
func (o *orders) solve() {
	if o.solved {
		return
	}
	o.solved = true
	for _, fn := range o.prog.Funcs {
		if implementsResponseWrite(fn) {
			o.writers = append(o.writers, fn)
		}
	}
	s := &orderSolver{users: make(map[*ssa.Function][]*ssa.Function), queued: make(map[*ssa.Function]bool)}
	o.solving = s
	// The orders only grow, so the iteration ends. After the first pass, only
	// the instructions that use the order of a function of the package can
	// contribute more.
	open := make(map[*ssa.Function][]ssa.Instruction)
	for _, fn := range o.prog.Funcs {
		s.fn = fn
		var sum order
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				s.usedFuncs = false
				sum = sum.or(o.of(instr))
				if s.usedFuncs {
					open[fn] = append(open[fn], instr)
				}
			}
		}
		if sum != (order{}) {
			o.funcs[fn] = sum
			s.changed(fn)
		}
	}
	for len(s.work) > 0 {
		fn := s.work[len(s.work)-1]
		s.work = s.work[:len(s.work)-1]
		s.queued[fn] = false
		s.fn = fn
		before := o.funcs[fn]
		sum := before
		for _, instr := range open[fn] {
			sum = sum.or(o.of(instr))
		}
		if sum != before {
			o.funcs[fn] = sum
			s.changed(fn)
		}
	}
	o.solving = nil
}

// isLocal reports whether fn is a function of the package.
func (o *orders) isLocal(fn *ssa.Function) bool {
	_, ok := o.funcs[fn]
	return ok
}

// local returns the order of a function of the package. It returns false for
// a function of another package.
func (o *orders) local(fn *ssa.Function) (order, bool) {
	if !o.isLocal(fn) {
		return order{}, false
	}
	o.solve()
	if s := o.solving; s != nil {
		s.usedFuncs = true
		if users := s.users[fn]; len(users) == 0 || users[len(users)-1] != s.fn {
			s.users[fn] = append(users, s.fn)
		}
	}
	return o.funcs[fn], true
}

// acquires reports whether a function of the package can wait for an event of
// the channels ch.
func (o *orders) acquires(ch channel) bool {
	o.solve()
	for _, ord := range o.funcs {
		if ord.acquire&ch != 0 {
			return true
		}
	}
	return false
}

// function returns the order of a function of the package. A function of
// another package has no order.
func (o *orders) function(fn *ssa.Function) order {
	ord, _ := o.local(fn)
	return ord
}

// of returns the order of one instruction.
func (o *orders) of(instr ssa.Instruction) order {
	switch x := instr.(type) {
	case *ssa.Send:
		return order{bySignal, bySignal}
	case *ssa.UnOp:
		if x.Op == token.ARROW {
			return receive(x.X)
		}
	case *ssa.Select:
		var sum order
		for _, st := range x.States {
			sum = sum.or(selectCase(st))
		}
		return sum
	case *ssa.Go:
		return order{release: byCancel | bySignal} // the new goroutine can signal
	case *ssa.RunDefers:
		fn := x.Parent()
		ds, ok := o.defers[fn]
		if !ok {
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if d, ok := instr.(*ssa.Defer); ok {
						ds = append(ds, d)
					}
				}
			}
			if o.defers == nil {
				o.defers = make(map[*ssa.Function][]*ssa.Defer)
			}
			o.defers[fn] = ds
		}
		var sum order
		for _, d := range ds {
			sum = sum.or(o.call(d))
		}
		return sum
	case *ssa.Call:
		return o.call(x)
	}
	return order{}
}

// receive returns the order of a receive from a channel.
func receive(ch ssa.Value) order {
	switch {
	case isTimer(ch):
		return order{}
	case isContextDone(ch):
		return order{acquire: byCancel}
	}
	return order{bySignal, bySignal}
}

// selectCase returns the order of one case of a select statement.
func selectCase(st *ssa.SelectState) order {
	if st.Dir == types.RecvOnly {
		return receive(st.Chan)
	}
	return order{bySignal, bySignal}
}

// call returns the order of the function that a call runs.
func (o *orders) call(instr ssa.CallInstruction) order {
	common := instr.Common()
	if b, ok := common.Value.(*ssa.Builtin); ok {
		if b.Name() == "close" {
			return order{release: bySignal}
		}
		return order{}
	}
	if ord, ok := o.calls[instr]; ok {
		return ord
	}
	ord := o.resolve(instr)
	if o.solving == nil || !o.solving.usedFuncs {
		o.calls[instr] = ord
	}
	return ord
}

// resolve computes the order for call. The call is not to a builtin function.
func (o *orders) resolve(instr ssa.CallInstruction) order {
	if use, ok := o.exclusive(instr); ok {
		return use.order
	}
	common := instr.Common()
	if common.IsInvoke() {
		if isNamed(common.Value.Type(), "context", "Context") && common.Method.Name() == "Err" {
			return order{acquire: byCancel}
		}
		if isHarmless(common.Value.Type()) {
			return order{}
		}
		if isNamed(common.Value.Type(), "sync", "Locker") {
			switch common.Method.Name() {
			case "Lock":
				return order{acquire: byLock}
			case "Unlock":
				return order{release: byLock}
			}
		}
	}
	if sc := common.StaticCallee(); sc != nil {
		if ord, ok := syncOrder(sc); ok {
			return ord
		}
		if callee := o.prog.SoleCallee(instr); callee != nil {
			if ord, local := o.local(callee); local {
				return ord
			}
			return o.foreign(callee, common)
		}
		if strings.HasPrefix(sc.Synthetic, "wrapper for ") {
			return o.combineCallees(wrappedCallees(o.prog.CallGraph(), instr), common)
		}
		return unknownOrder
	}
	if !common.IsInvoke() && (isNamed(common.Value.Type(), "context", "CancelFunc") || isNamed(common.Value.Type(), "context", "CancelCauseFunc")) {
		if cancelFuncOriginatesFromContext(common.Value) {
			return order{release: byCancel | bySignal}
		}
	}
	callees := o.prog.Callees(instr)
	if len(callees) == 0 && o.prog.CanResolveDynamic(instr) {
		callees = wrappedCallees(o.prog.CallGraph(), instr)
	}
	if !common.IsInvoke() && !o.prog.KnowsCallees(instr) {
		// Another package can supply the function. Such a callback often
		// waits for a goroutine of this package, or signals one. A method of
		// an interface of another package rarely does: the analysis uses the
		// known methods for it.
		return unknownOrder
	}
	return o.combineCallees(callees, common)
}

func (o *orders) combineCallees(callees []*ssa.Function, common *ssa.CallCommon) order {
	if len(callees) == 0 {
		return unknownOrder
	}
	var sum order
	for _, callee := range callees {
		if ord, local := o.local(callee); local {
			sum = sum.or(ord)
		} else {
			sum = sum.or(o.foreign(callee, common))
		}
	}
	return sum
}

// wrappedCallees resolves dynamic calls that go through promoted-method
// wrappers ("wrapper for ...") using the VTA call graph.
func wrappedCallees(cg *callgraph.Graph, call ssa.CallInstruction) []*ssa.Function {
	if cg == nil {
		return nil
	}
	node := cg.Nodes[call.Parent()]
	if node == nil {
		return nil
	}
	var out []*ssa.Function
	seen := make(map[*ssa.Function]bool)
	var visit func(n *callgraph.Node) bool
	visit = func(n *callgraph.Node) bool {
		if n == nil || n.Func == nil {
			return false
		}
		fn := n.Func
		if origin := fn.Origin(); origin != nil {
			fn = origin
		}
		if seen[fn] {
			return true
		}
		seen[fn] = true
		switch {
		case fn.Synthetic == "", strings.HasPrefix(fn.Synthetic, "from type information"):
			out = append(out, fn)
			return len(out) <= 3
		case strings.HasPrefix(fn.Synthetic, "wrapper for "):
			if len(n.Out) == 0 {
				return false
			}
			for _, edge := range n.Out {
				if !visit(edge.Callee) {
					return false
				}
			}
			return true
		default:
			return false
		}
	}
	for _, edge := range node.Out {
		if edge.Site != call {
			continue
		}
		if !visit(edge.Callee) {
			return nil
		}
	}
	return out
}

// foreign returns the order of a function of another package. Such a
// function can only synchronize with the goroutines of this package
// through an object that it gets, or through a package variable.
func (o *orders) foreign(fn *ssa.Function, call *ssa.CallCommon) order {
	if fn.Object() == nil || fn.Object().Pkg() == nil {
		return unknownOrder
	}
	if rs, ok := o.foreignFact(fn); ok {
		sum := order{acquire: channel(rs.Acquire), release: channel(rs.Release)}
		for _, arg := range call.Args {
			if !isCallable(arg.Type()) {
				continue
			}
			if body := functionValue(arg); body != nil {
				if ord, local := o.local(body); local {
					sum = sum.or(ord)
					continue
				}
			}
			return unknownOrder
		}
		return sum
	}
	pure := purePackages[fn.Object().Pkg().Path()]
	if !pure && len(call.Args) == 0 {
		return unknownOrder
	}
	var sum order
	for i, arg := range call.Args {
		if body := functionValue(arg); body != nil {
			if ord, local := o.local(body); pure && local {
				sum = sum.or(ord)
				continue
			}
		}
		t := arg.Type()
		// The receiver of a method of a pure package holds no
		// synchronization object of this package.
		if pure && (i == 0 && fn.Signature.Recv() != nil || !isCallable(t)) {
			continue
		}
		if canSynchronize(t, nil) {
			return unknownOrder
		}
	}
	return sum
}

// purePackages are the packages whose functions synchronize only
// through the functions and interfaces that they get. Locks that they
// use internally, as package log does, are not a means to order the
// accesses of the caller.
var purePackages = map[string]bool{
	"bytes": true, "cmp": true, "context": true,
	"crypto/hmac": true, "crypto/md5": true, "crypto/sha1": true, "crypto/sha256": true, "crypto/sha512": true, "crypto/subtle": true,
	"encoding/ascii85": true, "encoding/base32": true, "encoding/base64": true, "encoding/binary": true, "encoding/hex": true, "encoding/pem": true,
	"errors": true, "fmt": true,
	"hash/adler32": true, "hash/crc32": true, "hash/crc64": true, "hash/fnv": true, "hash/maphash": true,
	"html": true, "log": true, "maps": true, "math": true, "math/big": true,
	"math/bits": true, "math/rand": true, "math/rand/v2": true, "net/netip": true, "net/url": true,
	"path": true, "path/filepath": true, "regexp": true, "runtime": true, "runtime/debug": true,
	"slices": true, "sort": true, "strconv": true, "strings": true, "time": true,
	"unicode": true, "unicode/utf16": true, "unicode/utf8": true, "unsafe": true,
}

// isCallable reports whether a value of type t can run code that the
// callee does not know: a function, or an interface with methods.
func isCallable(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Signature:
		return true
	case *types.Interface:
		return u.NumMethods() > 0 && !isHarmless(t)
	}
	return false
}

// isHarmless reports whether t is an interface type whose methods do not
// order events: error or context.Context. The channel of a context does,
// but only where the code receives from it.
func isHarmless(t types.Type) bool {
	if types.Identical(t, types.Universe.Lookup("error").Type()) {
		return true
	}
	return isNamed(t, "context", "Context")
}

// canSynchronize reports whether a value of type t can give access to a
// synchronization object or to unknown code.
func canSynchronize(t types.Type, seen map[types.Type]bool) bool {
	if seen[t] || isHarmless(t) || isNamed(t, "time", "Time") {
		return false
	}
	if named, ok := types.Unalias(t).(*types.Named); ok && named.Obj().Pkg() != nil {
		if path := named.Obj().Pkg().Path(); path == "sync" || path == "sync/atomic" {
			return true
		}
	}
	switch u := t.Underlying().(type) {
	case *types.Chan, *types.Signature, *types.Interface:
		return true
	case *types.Basic:
		return u.Kind() == types.UnsafePointer
	case *types.Pointer:
		if seen == nil {
			seen = make(map[types.Type]bool)
		}
		seen[t] = true
		return canSynchronize(u.Elem(), seen)
	case *types.Slice:
		if seen == nil {
			seen = make(map[types.Type]bool)
		}
		seen[t] = true
		return canSynchronize(u.Elem(), seen)
	case *types.Array:
		if seen == nil {
			seen = make(map[types.Type]bool)
		}
		seen[t] = true
		return canSynchronize(u.Elem(), seen)
	case *types.Map:
		if seen == nil {
			seen = make(map[types.Type]bool)
		}
		seen[t] = true
		return canSynchronize(u.Key(), seen) || canSynchronize(u.Elem(), seen)
	case *types.Struct:
		if u.NumFields() == 0 {
			return false
		}
		if seen == nil {
			seen = make(map[types.Type]bool)
		}
		seen[t] = true
		for i := range u.NumFields() {
			if canSynchronize(u.Field(i).Type(), seen) {
				return true
			}
		}
	}
	return false
}

// syncOrder returns the order of a function of package sync,
// sync/atomic, testing/synctest, or errgroup. ok is false for any other function.
func syncOrder(fn *ssa.Function) (ord order, ok bool) {
	obj, _ := fn.Object().(*types.Func)
	if obj == nil || obj.Pkg() == nil {
		return order{}, false
	}
	switch obj.Pkg().Path() {
	case "sync/atomic":
		switch {
		case strings.HasPrefix(obj.Name(), "Load"):
			return order{acquire: bySignal}, true
		case strings.HasPrefix(obj.Name(), "Store"):
			return order{release: bySignal}, true
		}
		return order{bySignal, bySignal}, true
	case "testing":
		// (*testing.PB).Next atomically claims iteration chunks and does not
		// serialize concurrent goroutines running the RunParallel callback.
		if recvName(obj) == "PB" && obj.Name() == "Next" {
			return order{}, true
		}
	case "testing/synctest", "internal/synctest":
		if obj.Name() == "Wait" || obj.Name() == "Sleep" {
			return order{acquire: byIdle | bySignal}, true
		}
	case "sync":
		switch recvName(obj) {
		case "Mutex", "RWMutex":
			switch obj.Name() {
			case "Lock", "RLock", "TryLock", "TryRLock":
				return order{acquire: byLock}, true
			case "Unlock", "RUnlock":
				return order{release: byLock}, true
			}
		case "WaitGroup":
			if obj.Name() == "Wait" {
				return order{acquire: bySignal}, true
			}
			return order{release: bySignal}, true
		case "Pool":
			return order{}, true
		case "Cond":
			switch obj.Name() {
			case "Wait":
				return order{acquire: bySignal | byLock, release: byLock}, true
			case "Signal", "Broadcast":
				return order{release: bySignal}, true
			}
		case "Map":
			switch obj.Name() {
			case "Store", "Delete", "Clear":
				return order{release: bySignal}, true
			case "Load", "Range":
				return order{acquire: bySignal}, true
			default:
				return order{bySignal, bySignal}, true
			}
		}
		return unknownOrder, true
	case "golang.org/x/sync/semaphore":
		if recvName(obj) == "Weighted" {
			switch obj.Name() {
			case "Acquire":
				return order{acquire: bySignal | byCancel}, true
			case "TryAcquire":
				return order{acquire: bySignal}, true
			case "Release":
				return order{release: bySignal}, true
			}
		}
	case "golang.org/x/sync/singleflight":
		if recvName(obj) == "Group" {
			switch obj.Name() {
			case "DoChan", "Forget":
				return order{release: bySignal}, true
			case "Do":
				return order{bySignal, bySignal}, true
			}
		}
	}
	if isGroupMethod(obj) {
		if obj.Name() == "Wait" {
			return order{acquire: bySignal, release: byCancel | bySignal}, true
		}
		return order{release: bySignal}, true
	}
	return order{}, false
}

// isGroupMethod reports whether m is a method of errgroup.Group.
func isGroupMethod(m *types.Func) bool {
	return m.Pkg() != nil && m.Pkg().Path() == "golang.org/x/sync/errgroup" && recvName(m) == "Group"
}

// recvName returns the name of the receiver type of a method, or "".
func recvName(m *types.Func) string {
	recv := m.Signature().Recv()
	if recv == nil {
		return ""
	}
	t := types.Unalias(recv.Type())
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	if named, ok := t.(*types.Named); ok {
		return named.Obj().Name()
	}
	return ""
}

func isNamed(t types.Type, pkg, name string) bool {
	named, ok := types.Unalias(t).(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == pkg && named.Obj().Name() == name
}

// isTimer reports whether ch is a channel on which package time sends.
// A receive from it orders nothing in this program.
func isTimer(ch ssa.Value) bool {
	switch x := ch.(type) {
	case *ssa.UnOp:
		if f, ok := x.X.(*ssa.FieldAddr); ok {
			ptr := f.X.Type().Underlying().(*types.Pointer)
			return isNamed(ptr.Elem(), "time", "Timer") || isNamed(ptr.Elem(), "time", "Ticker")
		}
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		if callee == nil || callee.Object() == nil || callee.Object().Pkg() == nil {
			return false
		}
		return callee.Object().Pkg().Path() == "time"
	}
	return false
}

// isContextDone reports whether ch is the result of ctx.Done().
func isContextDone(ch ssa.Value) bool {
	call, ok := ch.(*ssa.Call)
	return ok && call.Call.IsInvoke() && call.Call.Method.Name() == "Done" &&
		isNamed(call.Call.Value.Type(), "context", "Context")
}

// functionValue returns the function behind a function literal or a
// function name, or nil.
func functionValue(v ssa.Value) *ssa.Function {
	switch x := v.(type) {
	case *ssa.Function:
		return x
	case *ssa.MakeClosure:
		fn, _ := x.Fn.(*ssa.Function)
		return fn
	}
	return nil
}
