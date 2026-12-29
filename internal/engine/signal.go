package engine

import (
	"go/token"
	"go/types"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// This file finds the operations that let another goroutine continue, and the waits for them. The names of two channels can be equal
// although the channels are different. So two operations only possibly have the same object.

// signalKind is what an operation does to its object.
type signalKind int

const (
	sends    signalKind = iota // also a close
	receives                   // from a channel
	puts                       // into a channel that has possibly no room for a second value
	adds                       // the work of a goroutine to a group
	finishes                   // the work of one goroutine of a group
	waits                      // for all the goroutines of a group
	locks
	unlocks
	loads  // an atomic value
	stores // an atomic value
	awaits // a call that waits for something that only a different package can name
	trusts // a call into a different package that gets no object, but that is not completely known
	passes // a channel to a call that the search cannot follow
	shares // a lock, a group, or an atomic value with a call that the search cannot follow
	// unknown is a call that the search cannot follow. It possibly makes a signal for each wait, or waits for each signal.
	unknown
)

// answers has the operation that lets a goroutine continue after its wait.
var answers = map[signalKind]signalKind{receives: sends, puts: receives, waits: finishes, locks: unlocks, loads: stores}

// Signal is an operation on a channel, a lock, or a group of goroutines.
type Signal struct {
	kind signalKind
	// place is the field or the package variable that is a lock or a group, or nil. All objects of a type have the same field. For a
	// channel it is the type of the elements, because two fields can have the same channel.
	place any
	// made is set if the function makes the object itself.
	made made
	// param is the parameter that is the object, or nil.
	param *ssa.Parameter
	// at is the way to the object, or nil. An operation of the package has it only if the way starts at a parameter.
	at *object
	// callee is the function of a different package that makes the operation, or nil.
	callee *types.Func
	// given is true for a channel that a call returns, if the search cannot follow the call.
	given bool
	// stops tells if a return of the function comes after the wait.
	stops certainty
}

// certainty tells which returns of a function come after a wait.
type certainty uint8

const (
	noReturn    certainty = iota // the function does not stop: a goroutine that it starts waits, or a select has a default
	someReturns                  // some returns
	goodReturns                  // each return that has no error
	allReturns                   // each return
)

// object is the way to a channel or a group: the fields and the elements path lead to it from base. field is the last field.
type object struct {
	base  ssa.Value
	path  string
	field FieldKey
}

// Order is a wait or a signal of a function on an object that it gets, in the form that a different package can use. Path leads from the
// parameter Param to the object, and Field is the last field.
type Order struct {
	Kind, Param, Stops uint8
	Path               string
	Field              FieldKey
}

// Others is what NewOrders must know about the program.
type Others struct {
	// Foreign tells if a function of a different package can wait for a goroutine that it gets no object of, and gives its operations on the
	// objects that it gets.
	Foreign func(*types.Func) (Wait, []Order)
	// Stable reports whether the value at an address never changes after the construction of its object.
	Stable func(addr ssa.Value) bool
	// Fails reports whether a return statement surely returns an error.
	Fails func(*ssa.Return) bool
}

// ended is the place of the signal that ends a context.
const ended = "end of a context"

// made is an object that a function makes, or a field of this object.
type made struct {
	object ssa.Value
	path   string
	// call is the call or the go statement whose callee makes the object. Each call makes a different one.
	call ssa.CallInstruction
}

// Signals knows the operations of the functions of a package.
type Signals struct {
	prog  *Program
	known map[*ssa.Function][]Signal
	// holds tells whether a value of a type can lead to a signal; see canHold.
	holds map[types.Type]bool
	// requests tells whether a value belongs to one HTTP request; see ofRequest. Without it, nested calls have an exponential cost.
	requests map[ssa.Value]bool
	// lists tells whether an element of a list of arguments can hold a signal; see canHoldSignal.
	lists map[*ssa.Alloc]bool
	// others is not nil if the operations of NewOrders count too.
	others *Others
	// objects has one pointer for each object, so that two signals are easy to compare.
	objects map[object]*object
	// filled is for isFilled.
	filled map[FieldKey]bool
}

// NewSignals returns the operations of the package of prog. Only one goroutine can use the result.
func NewSignals(prog *Program) *Signals {
	return &Signals{prog: prog, known: make(map[*ssa.Function][]Signal), holds: make(map[types.Type]bool), requests: make(map[ssa.Value]bool), lists: make(map[*ssa.Alloc]bool)}
}

// NewOrders is NewSignals for the question whether two goroutines possibly have an order. An atomic value and each release of a lock can
// also order them, although no goroutine waits for the other one.
func NewOrders(prog *Program, others Others) *Signals {
	s := NewSignals(prog)
	s.others, s.objects = &others, make(map[object]*object)
	return s
}

// Object returns the channel or the variable that is the object of w, if the function makes it, or nil.
func (w Signal) Object() ssa.Value { return w.made.object }

// Blocks reports whether w stops its goroutine until an other goroutine does something.
func (w Signal) Blocks() bool {
	return w.kind == receives || w.kind == waits || w.kind == awaits || w.kind == unknown
}

// Given reports whether w waits on a channel that a call returns, if the search cannot follow the call.
func (w Signal) Given() bool { return w.given }

// WaitsHere reports whether w is a wait that the search knows.
func (w Signal) WaitsHere() bool { return w.Blocks() && w.kind != unknown }

// Waits reports whether WaitsFor can be true.
func (w Signal) Waits() bool {
	_, waits := answers[w.kind]
	return waits || w.kind == awaits || w.kind == trusts || w.kind == passes || w.kind == shares || w.kind == unknown
}

// Loads reports whether w reads an atomic value.
func (w Signal) Loads() bool { return w.kind == loads }

// Made reports whether the function makes the object of w itself.
func (w Signal) Made() bool { return w.made.object != nil }

// Known reports whether the operation is known. An unknown one is a call that the search cannot follow.
func (w Signal) Known() bool { return w.kind != unknown && w.kind != awaits && w.kind != trusts }

// Far reports whether the operation is in a different package.
func (w Signal) Far() bool { return w.callee != nil }

// Callee returns the function of a different package that makes the operation.
func (w Signal) Callee() *types.Func { return w.callee }

// Always reports whether each return of the function comes after the wait. If not, OnSuccess reports whether each return without an error
// does.
func (w Signal) Always() bool    { return w.stops == allReturns }
func (w Signal) OnSuccess() bool { return w.stops >= goodReturns }

// AddsFor reports whether w adds work to the group for which wait waits.
func (w Signal) AddsFor(wait Signal) bool {
	return w.kind == adds && wait.kind == waits && w.Far() && wait.Far() && w.at.field == wait.at.field
}

// TakesLock reports whether w takes a lock.
func (w Signal) TakesLock() bool { return w.kind == locks }

// WaitsFor reports whether w is a wait, possibly for one of the signals.
func (w Signal) WaitsFor(gives []Signal) bool {
	switch w.kind {
	case awaits, trusts:
		return true // the signal is in a different package too
	case unknown:
		return slices.ContainsFunc(gives, func(g Signal) bool {
			return g.kind == unknown || g.gives()
		})
	case passes, shares:
		return slices.ContainsFunc(gives, func(g Signal) bool {
			if g.kind == w.kind {
				return w.place != ended && w.meets(g)
			}
			return (g.kind == sends || g.kind == receives) == (w.kind == passes) && g.gives() && w.meets(g)
		})
	}
	answer, waits := answers[w.kind]
	through := shares
	if w.kind == receives || w.kind == puts {
		through = passes
	}
	return waits && slices.ContainsFunc(gives, func(g Signal) bool {
		return g.kind == unknown && !(w.kind == loads && w.private()) || (g.kind == answer || g.kind == through) && w.meets(g)
	})
}

// gives reports whether w lets a different goroutine continue.
func (w Signal) gives() bool {
	return w.kind == sends || w.kind == receives || w.kind == finishes || w.kind == unlocks || w.kind == stores
}

// private reports whether no other package can name the object of w.
func (w Signal) private() bool {
	switch at := w.place.(type) {
	case *ssa.Global:
		return !token.IsExported(at.Name())
	case FieldKey:
		return !token.IsExported(at.FieldName)
	}
	return false
}

// meets reports whether two operations possibly have the same object.
func (w Signal) meets(o Signal) bool {
	switch {
	case w.Far() || o.Far():
		return w.Far() && o.Far() && w.at.field == o.at.field
	case w.made.object != nil && o.made.object != nil:
		return w.made == o.made
	case w.place != nil && o.place != nil:
		return w.place == o.place
	}
	return true
}

// follows reports whether Of knows the operations of fn.
func (s *Signals) follows(fn *ssa.Function) bool {
	return fn != nil && fn.Pkg == s.prog.SSA.Pkg && len(fn.Blocks) > 0
}

// Of returns the operations of fn, and of the functions of the package that it calls or starts.
func (s *Signals) Of(fn *ssa.Function) []Signal {
	if known, ok := s.known[fn]; ok {
		return known
	}
	s.known[fn] = []Signal{{kind: unknown}} // for a recursive function
	var out []Signal
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			for _, op := range s.At(instr) {
				if op.stops > someReturns {
					op.stops = min(op.stops, s.stopsAt(instr, op))
				}
				if op.Far() && isInside(op.at.base, fn) {
					op.at = s.unique(object{field: op.at.field})
				}
				if !slices.Contains(out, op) {
					out = append(out, op)
				}
			}
		}
	}
	s.known[fn] = out
	return out
}

// isInside reports whether only fn can have the object that v is or leads to, or gotcha does not know which object it is. The callers of fn
// then need only its field, and their lists stay short.
func isInside(v ssa.Value, fn *ssa.Function) bool {
	_, isVariable := v.(*ssa.Alloc)
	return v != nil && v.Parent() == fn && !isVariable && !isParameter(v)
}

// stopsAt returns the certainty of the wait op of instr for the function of instr.
func (s *Signals) stopsAt(instr ssa.Instruction, op Signal) certainty {
	if op.stops == goodReturns {
		return someReturns // the function possibly ignores the error
	}
	entry, out := instr.Parent().Blocks[0].Instrs[0], allReturns
	choice, isSelect := instr.(*ssa.Select)
	if entry == instr && !isSelect {
		return allReturns
	}
	for _, b := range instr.Parent().Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || !Reaches(entry, ret, func(at ssa.Instruction) bool { return at == instr && !isSelect }, func(from, to *ssa.BasicBlock) bool {
			state := SelectedCase(from, to)
			return isSelect && state != nil && slices.Contains(choice.States, state) && s.object(state.Chan) == op.at
		}) {
			continue
		}
		if !s.others.Fails(ret) {
			return someReturns
		}
		out = goodReturns
	}
	return out
}

// At returns the operations that instr makes, also in the functions that it calls or starts.
func (s *Signals) At(instr ssa.Instruction) []Signal {
	out, isDirect := s.direct(instr)
	known := isDirect
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return out
	}
	common := call.Common()
	callee := Declared(common.StaticCallee())
	if callee == nil && !common.IsInvoke() {
		callee = FunctionOf(Origin(common.Value))
	}
	if s.follows(callee) {
		known = true
		out = append(out, s.translate(s.Of(callee), callee, common.Args, call)...)
	}
	if load, ok := common.Value.(*ssa.UnOp); ok && s.others != nil && callee == nil {
		if _, ok := load.X.(*ssa.Global); ok && s.prog.KnowsCallees(call) { // such as var newTicker = time.NewTicker
			known = !slices.ContainsFunc(common.Args, s.canHoldSignal)
			for _, target := range s.prog.Callees(call) {
				out = append(out, s.translate(s.Of(target), target, common.Args, call)...)
			}
		}
	}
	known = known || (callee != nil || common.IsInvoke() && s.ofRequest(common.Value)) && !slices.ContainsFunc(common.Args, s.canHoldSignal)
	if _, bound := Origin(common.Value).(*ssa.MakeClosure); bound && s.others != nil && !s.follows(callee) {
		known = false // a method value such as mu.Lock has its object inside
	}
	for _, arg := range common.Args {
		if fn := s.functionOf(arg); fn != nil {
			ops := s.translate(s.Of(fn), fn, nil, call)
			if s.others != nil && !known { // the call possibly never runs fn, and a lock alone gives no order
				ops = slices.DeleteFunc(slices.Clone(ops), Signal.TakesLock)
			}
			out = append(out, ops...)
		}
	}
	if !isDirect && s.locksElse(common) {
		out = append(out, Signal{kind: locks})
	}
	wait := NoWait
	if s.others != nil && callee != nil && !s.follows(callee) {
		if fn := CalleeOf(common); fn != nil {
			var orders []Order
			wait, orders = s.others.Foreign(fn.Origin())
			out = append(out, s.far(fn, orders, common.Args)...)
		}
	}
	switch {
	case !known && s.others != nil:
		out = append(append(out, passed(common)...), Signal{kind: unknown})
	case !known:
		out = append(out, Signal{kind: unknown})
	case wait == Waits:
		out = append(out, Signal{kind: awaits})
	case wait == MayWait:
		out = append(out, Signal{kind: trusts})
	}
	if _, starts := instr.(*ssa.Go); starts {
		for i := range out {
			out[i].stops = noReturn
		}
	}
	return out
}

// Orders returns the waits and the signals of fn on the objects that it gets. A wait for which fn does not stop does not count. The end of
// work does not count if fn itself adds work to the group, because a wait before the call of fn does not include it.
func (s *Signals) Orders(fn *ssa.Function) (out []Order) {
	ops := s.Of(fn)
	for _, op := range ops {
		if op.at == nil {
			continue
		}
		added := func(o Signal) bool { return o.kind == adds && o.at == op.at }
		param, isParam := op.at.base.(*ssa.Parameter)
		if !isParam || param.Parent() != fn || op.at.field == (FieldKey{}) || op.stops == noReturn && (op.kind == receives || op.kind == waits) ||
			op.kind == finishes && slices.ContainsFunc(ops, added) {
			continue
		}
		o := Order{Kind: uint8(op.kind), Param: uint8(slices.Index(fn.Params, param)), Stops: uint8(op.stops), Path: op.at.path, Field: op.at.field}
		if !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	return out
}

// far returns the operations orders of the function callee of a different package, which gets args.
func (s *Signals) far(callee *types.Func, orders []Order, args []ssa.Value) (out []Signal) {
	for _, o := range orders {
		if int(o.Param) < len(args) {
			at := s.reach(args[o.Param]).then(object{path: o.Path, field: o.Field})
			out = append(out, Signal{kind: signalKind(o.Kind), at: s.unique(at), callee: callee, stops: certainty(o.Stops)})
		}
	}
	return out
}

// reach returns the way to the object v, or to the address v of an object.
func (s *Signals) reach(v ssa.Value) (out object) {
	for range MaxSteps {
		v = Origin(v)
		out.base = v
		switch x := v.(type) {
		case *ssa.FieldAddr:
			if out.field == (FieldKey{}) {
				out.field, _ = ResolveFieldKey(x)
			}
			v, out.path = x.X, "."+strconv.Itoa(x.Field)+out.path
		case *ssa.IndexAddr:
			i, ok := x.Index.(*ssa.Const)
			if !ok {
				return out
			}
			v, out.path = x.X, "["+i.Value.ExactString()+"]"+out.path
		case *ssa.UnOp:
			if x.Op != token.MUL || !s.others.Stable(x.X) {
				return out
			}
			v, out.path = x.X, "*"+out.path
		default:
			return out
		}
	}
	return out
}

// then returns the way at and then the way inner, which starts at the end of at.
func (at object) then(inner object) object {
	at.path += inner.path
	if inner.field != (FieldKey{}) {
		at.field = inner.field
	}
	return at
}

func (s *Signals) unique(at object) *object {
	if s.objects[at] == nil {
		s.objects[at] = &at
	}
	return s.objects[at]
}

// object returns the way to the object v if it starts at a parameter, or nil.
func (s *Signals) object(v ssa.Value) *object {
	if s.others != nil {
		if at := s.reach(v); isParameter(at.base) {
			return s.unique(at)
		}
	}
	return nil
}

func isParameter(v ssa.Value) bool {
	_, ok := v.(*ssa.Parameter)
	return ok
}

// Object returns the way to the object of an operation in a different package, as text that is equal for the same way. calls are the
// calls and the go statements that lead to the function of the operation, from the outer one to the inner one. base is where the way starts.
func (s *Signals) Object(op Signal, calls []ssa.Instruction) (base ssa.Value, path string) {
	at := *op.at
	for _, instr := range slices.Backward(calls) {
		call, ok := instr.(ssa.CallInstruction)
		if !ok {
			continue
		}
		fn := Declared(call.Common().StaticCallee())
		if param, ok := at.base.(*ssa.Parameter); ok && param.Parent() == fn {
			if i := slices.Index(fn.Params, param); i < len(call.Common().Args) {
				at = s.reach(call.Common().Args[i]).then(at)
			}
		}
	}
	return at.base, at.path
}

// passed returns the objects that a call gets which the search cannot follow.
func passed(common *ssa.CallCommon) (out []Signal) {
	args := slices.Clone(common.Args)
	if bound, ok := Origin(common.Value).(*ssa.MakeClosure); ok {
		args = append(args, bound.Bindings...)
	}
	for _, arg := range args {
		if boxed, ok := arg.(*ssa.MakeInterface); ok {
			arg = boxed.X
		}
		op := nameSignal(arg)
		switch _, isChannel := arg.Type().Underlying().(*types.Chan); {
		case isChannel:
			op.kind = passes
		case isContext(arg.Type()):
			op = Signal{kind: passes, place: ended}
		case isSyncObject(arg.Type()):
			op.kind = shares
		default:
			continue
		}
		out = append(out, op)
	}
	return out
}

func isContext(t types.Type) bool { return IsNamed(t, "context", "Context") }

// isSyncObject reports whether t is a type of package sync, sync/atomic, or golang.org/x/sync, or a pointer to it.
func isSyncObject(t types.Type) bool {
	if p, ok := t.Underlying().(*types.Pointer); ok {
		t = p.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj().Pkg() == nil {
		return false
	}
	path := named.Obj().Pkg().Path()
	return path == "sync" || path == "sync/atomic" || strings.HasPrefix(path, "golang.org/x/sync/")
}

// endsContext returns the signals of a function that ends a context.
func endsContext() []Signal {
	return []Signal{{kind: stores, place: ended}, {kind: sends, place: ended}, {kind: sends, place: types.TypeString(types.NewStruct(nil, nil), nil)}}
}

// functionOf returns the function of the package that the argument arg names, or nil.
func (s *Signals) functionOf(arg ssa.Value) *ssa.Function {
	if fn := FunctionOf(Origin(arg)); fn != nil {
		if fn = DeclaredMethod(fn); s.follows(fn) {
			return fn
		}
	}
	return nil
}

// LocksElse reports whether call possibly takes a lock that is not a mutex of package sync, such as a sync.Locker or a semaphore.
func (s *Signals) LocksElse(call ssa.CallInstruction) bool {
	_, isDirect := s.direct(call)
	return !isDirect && s.locksElse(call.Common())
}

func (s *Signals) locksElse(common *ssa.CallCommon) bool {
	return !s.follows(Declared(common.StaticCallee())) && WorksAsLock(common)
}

// canHoldSignal reports whether a function that gets the argument arg can make a signal with it. A function that At follows does not
// count.
func (s *Signals) canHoldSignal(arg ssa.Value) bool {
	if !s.canHold(arg.Type()) || s.functionOf(arg) != nil || s.ofRequest(arg) {
		return false
	}
	switch x := arg.(type) {
	case *ssa.Const:
		return false
	case *ssa.MakeInterface:
		return s.canHoldSignal(x.X)
	case *ssa.Slice: // the other arguments of a function such as log.Print
		if list, ok := x.X.(*ssa.Alloc); ok {
			found, ok := s.lists[list]
			if !ok {
				s.lists[list] = true // for a list that contains itself
				found = slices.ContainsFunc(*list.Referrers(), func(ref ssa.Instruction) bool {
					element, ok := ref.(*ssa.IndexAddr)
					return ok && slices.ContainsFunc(*element.Referrers(), func(ref ssa.Instruction) bool {
						store, ok := ref.(*ssa.Store)
						return !ok || s.canHoldSignal(store.Val)
					})
				})
				s.lists[list] = found
			}
			return found
		}
	}
	return true
}

// ofRequest reports whether v surely belongs to one HTTP request, so that it gives no order between two requests: the writer, the request,
// an object that comes only from them, such as r.Body or json.NewDecoder(r.Body), or a new context.
func (s *Signals) ofRequest(v ssa.Value) bool {
	found, ok := s.requests[v]
	if !ok {
		found = s.findRequest(v)
		s.requests[v] = found
	}
	return found
}

func (s *Signals) findRequest(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Parameter:
		return PointsTo(x.Type(), "net/http.Request") || IsNamed(x.Type(), "net/http", "ResponseWriter")
	case *ssa.FieldAddr:
		return s.ofRequest(x.X)
	case *ssa.UnOp:
		return x.Op == token.MUL && s.ofRequest(x.X)
	case *ssa.MakeInterface:
		return s.ofRequest(x.X)
	case *ssa.ChangeInterface:
		return s.ofRequest(x.X)
	case *ssa.Extract:
		return s.ofRequest(x.Tuple)
	case *ssa.Call:
		callee, args := x.Call.StaticCallee(), x.Call.Args
		if x.Call.IsInvoke() {
			return s.ofRequest(x.Call.Value) && !slices.ContainsFunc(args, s.canHoldSignal)
		}
		if callee == nil || s.follows(Declared(callee)) || slices.ContainsFunc(args, s.canHoldSignal) {
			return false
		}
		// Without an object of the request, a different package can return an object that all the requests share.
		return slices.ContainsFunc(args, s.ofRequest) || callee.Pkg != nil && callee.Pkg.Pkg.Path() == "context"
	}
	return false
}

// canHold reports whether a value of the type t can lead to a channel, a lock, a group, or a function.
func (s *Signals) canHold(t types.Type) bool {
	found, ok := s.holds[t]
	if !ok {
		found = leadsToSignal(t, make(map[types.Type]bool))
		s.holds[t] = found
	}
	return found
}

func leadsToSignal(t types.Type, seen map[types.Type]bool) bool {
	if seen[t] {
		return false
	}
	seen[t] = true
	if named, ok := types.Unalias(t).(*types.Named); ok && named.Obj().Pkg() != nil {
		switch named.Obj().Pkg().Path() {
		case "sync", "golang.org/x/sync/errgroup", "golang.org/x/sync/semaphore":
			return true
		}
	}
	switch x := t.Underlying().(type) {
	case *types.Chan, *types.Signature, *types.Interface:
		return true
	case *types.Pointer:
		return leadsToSignal(x.Elem(), seen)
	case *types.Slice:
		return leadsToSignal(x.Elem(), seen)
	case *types.Array:
		return leadsToSignal(x.Elem(), seen)
	case *types.Map:
		return leadsToSignal(x.Key(), seen) || leadsToSignal(x.Elem(), seen)
	case *types.Struct:
		for field := range x.Fields() {
			if leadsToSignal(field.Type(), seen) {
				return true
			}
		}
	}
	return false
}

// translate returns the operations of callee as the function of call sees them, which passes args.
func (s *Signals) translate(ops []Signal, callee *ssa.Function, args []ssa.Value, call ssa.CallInstruction) []Signal {
	if callee.Parent() != nil && len(callee.Params) == 0 {
		return ops // a function literal has the objects of the function that makes it
	}
	out := slices.Clone(ops)
	for i, op := range ops {
		if param := slices.Index(callee.Params, op.param); op.param != nil && param >= 0 && param < len(args) {
			out[i] = nameSignal(args[param])
			out[i].kind, out[i].at, out[i].stops = op.kind, op.at, op.stops
		} else if op.made.object != nil && callee.Parent() == nil {
			out[i].made.call = call
		}
		if op.at != nil {
			if param := slices.IndexFunc(callee.Params, func(p *ssa.Parameter) bool { return op.at.base == p }); param >= 0 && param < len(args) {
				out[i].at = s.unique(s.reach(args[param]).then(*op.at))
			}
		}
	}
	return out
}

// direct returns the operations of instr itself. known is true if instr is a call that has no other operations.
func (s *Signals) direct(instr ssa.Instruction) (out []Signal, known bool) {
	add := func(kind signalKind, v ssa.Value) {
		op := nameSignal(v)
		op.kind = kind
		op.at = s.object(v)
		if kind == waits && s.others != nil {
			op.stops = allReturns
		}
		out = append(out, op)
	}
	switch x := instr.(type) {
	case *ssa.Send:
		return s.Case(&ssa.SelectState{Dir: types.SendOnly, Chan: x.Chan}), false
	case *ssa.UnOp:
		if x.Op == token.ARROW {
			return s.Case(&ssa.SelectState{Dir: types.RecvOnly, Chan: x.X}), false
		}
	case *ssa.Select:
		for _, state := range x.States {
			for _, op := range s.Case(state) {
				if !x.Blocking {
					op.stops = noReturn
				}
				out = append(out, op)
			}
		}
	case ssa.CallInstruction:
		common := x.Common()
		if b, ok := common.Value.(*ssa.Builtin); ok {
			if b.Name() == "close" {
				add(sends, common.Args[0])
			}
			return out, true
		}
		callee := common.StaticCallee()
		if s.others != nil && (IsNamed(common.Value.Type(), "context", "CancelFunc") || IsNamed(common.Value.Type(), "context", "CancelCauseFunc")) {
			return endsContext(), true
		}
		if s.others != nil && common.IsInvoke() && isContext(common.Value.Type()) && common.Method.Name() == "Err" {
			return []Signal{{kind: loads, place: ended}}, true
		}
		if callee == nil || len(common.Args) == 0 {
			return nil, false
		}
		op, isMutex := MutexCall(common)
		known = true
		switch {
		case isMutex && op.Acquire:
			add(locks, common.Args[0])
		case isMutex:
			if s.others != nil || !takenBefore(x) {
				add(unlocks, common.Args[0])
			}
		case SSAFuncIs(callee, "(*sync.WaitGroup).Wait", "(*golang.org/x/sync/errgroup.Group).Wait"):
			add(waits, common.Args[0])
		case SSAFuncIs(callee, "(*sync.WaitGroup).Add"):
			if n, ok := common.Args[1].(*ssa.Const); !ok || n.Int64() < 0 {
				add(finishes, common.Args[0])
			}
			if s.others != nil {
				add(adds, common.Args[0])
			}
		case SSAFuncIs(callee, "(*sync.WaitGroup).Done"), StartsOnce(x):
			add(finishes, common.Args[0])
			known = !StartsArgument(callee) || s.functionOf(common.Args[len(common.Args)-1]) != nil
		case s.others != nil && callee.Pkg != nil && callee.Pkg.Pkg.Path() == "sync/atomic":
			if !strings.HasPrefix(callee.Name(), "Store") {
				add(loads, common.Args[0])
			}
			if !strings.HasPrefix(callee.Name(), "Load") {
				add(stores, common.Args[0])
			}
		default:
			known = false
		}
		if s.others != nil && callee.Pkg != nil && callee.Pkg.Pkg.Path() == "golang.org/x/sync/errgroup" {
			out = append(out, endsContext()...)
		}
	}
	return out, known
}

// Case returns the operations of one case of a select statement.
func (s *Signals) Case(state *ssa.SelectState) []Signal {
	op := nameSignal(state.Chan)
	op.at = s.object(state.Chan)
	switch {
	case state.Dir == types.SendOnly:
		op.kind = sends
		if out := []Signal{op}; !s.prog.PermitsOne(state.Chan) {
			return out
		}
		put := op
		put.kind = puts
		return []Signal{op, put}
	case IsTimerChannel(state.Chan):
		return nil
	}
	op.kind, op.stops = receives, someReturns
	if op.at != nil && !s.isFilled(op.at.field) {
		op.stops = allReturns
	}
	return []Signal{op}
}

// isFilled reports whether the constructor of an object possibly sends into the channel of field, as for a pool of tokens. A receive then
// does not wait for the send of a different function.
func (s *Signals) isFilled(field FieldKey) bool {
	if s.filled == nil {
		s.filled = make(map[FieldKey]bool)
		for _, fn := range s.prog.Funcs {
			AnyInstr(fn, func(instr ssa.Instruction) bool {
				if store, ok := instr.(*ssa.Store); ok {
					if at, ok := store.Addr.(*ssa.FieldAddr); ok {
						if key, ok := ResolveFieldKey(at); ok {
							ch, isNew := Origin(store.Val).(*ssa.MakeChan)
							s.filled[key] = s.filled[key] || !isNew || slices.ContainsFunc(*ch.Referrers(), func(ref ssa.Instruction) bool {
								_, sends := ref.(*ssa.Send)
								return sends
							})
						}
					}
				}
				return false
			})
		}
	}
	return s.filled[field]
}

// takenBefore reports whether the function of unlock surely took this lock itself, so that it does not release the lock of another
// goroutine.
func takenBefore(unlock ssa.CallInstruction) bool {
	key, ok := ResolveLockKey(unlock.Common().Args[0], nil)
	if !ok {
		return false
	}
	released, _ := MutexCall(unlock.Common())
	for _, b := range unlock.Parent().Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			if op, ok := MutexCall(call.Common()); ok && op.Acquire && op.Shared == released.Shared && Dominates(call, unlock) {
				if taken, ok := ResolveLockKey(call.Call.Args[0], nil); ok && taken == key {
					return true
				}
			}
		}
	}
	return false
}

// nameSignal returns a signal with the names of the object v: a channel, or the address of a group or of a lock.
func nameSignal(v ssa.Value) Signal {
	v = Origin(v)
	op := Signal{made: madeAt(v)}
	op.param, _ = v.(*ssa.Parameter)
	switch x := v.(type) {
	case *ssa.Global:
		op.place = x
	case *ssa.FieldAddr:
		if key, ok := ResolveFieldKey(x); ok {
			op.place = key
		}
	}
	if ch, ok := v.Type().Underlying().(*types.Chan); ok {
		op.given = isGiven(v)
		op.place = types.TypeString(ch.Elem(), nil)
		if fn := v.Parent(); fn != nil && Frame(fn).TypeParams().Len() > 0 {
			op.place = nil // the callers know the type
		}
	}
	return op
}

// isGiven reports whether a function of a different package returns v. The channel of a context does not count: the code that has the
// context can end it.
func isGiven(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	if !ok {
		return false
	}
	if call.Call.IsInvoke() {
		return !isContext(call.Call.Value.Type())
	}
	callee := call.Call.StaticCallee()
	return callee != nil && len(callee.Blocks) == 0
}

// madeAt returns the object of the address or the channel v. It is empty if its function does not make this object.
func madeAt(v ssa.Value) made {
	switch x := Origin(v).(type) {
	case *ssa.Alloc, *ssa.MakeChan:
		return made{object: x}
	case *ssa.FieldAddr:
		at := madeAt(x.X)
		at.path += "." + strconv.Itoa(x.Field)
		return at
	}
	return made{}
}

// DeclaredMethod returns the function of the source that fn calls, if fn is a wrapper that the compiler makes for a method value
// such as c.write. If not, it returns fn itself, without type arguments.
func DeclaredMethod(fn *ssa.Function) *ssa.Function {
	if strings.HasPrefix(fn.Synthetic, "bound method") || strings.HasPrefix(fn.Synthetic, "thunk") {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if call, ok := instr.(*ssa.Call); ok && call.Call.StaticCallee() != nil {
					return Declared(call.Call.StaticCallee())
				}
			}
		}
	}
	return Declared(fn)
}
