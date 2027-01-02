package reach

import (
	"go/token"
	"go/types"
	"maps"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// wrappers finds the request handlers that a function of the package calls with a
// lock held:
//
//	func (s *server) handle(path string, h http.HandlerFunc) {
//		s.mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
//			s.mu.Lock()
//			defer s.mu.Unlock()
//			h(w, r)
//		})
//	}
type wrappers map[*ssa.Function]*lockset.FuncInfo

func newWrappers(res *lockset.Result) wrappers {
	w := make(wrappers)
	for _, fi := range res.Funcs {
		w[fi.Fn] = fi
	}
	return w
}

// follow adds to the entry e what the code between the server and the handler v does, for the use of v in instr. Locked is true if the use
// leads only to calls of v with a lock held. The code of other packages can also hold a lock: Through names their functions that get v, or
// a handler that such a function makes of v. Within names the functions of the package that get v or call it, and the methods of interfaces
// that get it: gates tells whether they possibly hold a lock.
func (s *summarizer) follow(e *entry, v ssa.Value, instr ssa.Instruction) {
	_, isFunc := v.Type().Underlying().(*types.Signature)
	f := &follower{wrappers: s.wrappers, isObject: !isFunc, seen: make(map[place]bool), contents: make(map[*ssa.FieldAddr]*contents)}
	e.Locked = f.use(place{v: v}, instr) && len(f.calls) > 0
	e.Through, e.Within = f.through, f.within
	if s.leaf(v) {
		for _, site := range f.gets {
			s.known[site] = true
		}
	}
}

// gates finds the functions that possibly hold a lock while a request handler runs that they
// get as a parameter, or let only one request run it. holders are the functions that call a handler of any origin with such a lock. around is true if the code does this with a handler from another place, such
// as a router: it can call all the handlers of the program.
func (s *summarizer) gates() (names, holders []string, around bool) {
	locked, fields := s.underLock(), s.handlerFields()
	gates := make(map[*ssa.Parameter]bool)
	passed := make(map[*ssa.Parameter][]ssa.Value) // the arguments of the callers
	holding := make(map[string]bool)
	var work []*ssa.Parameter
	// hold reports whether only the parameters of functions lead to the handler.
	hold := func(handler ssa.Value) bool {
		params, ok := s.sources(handler, fields)
		for _, param := range params {
			if !gates[param] {
				gates[param] = true
				work = append(work, param)
			}
		}
		return ok
	}
	for _, site := range s.sites {
		common := site.Instr.Common()
		held := !site.Async && (site.Held.MayHold() || locked[site.Instr.Parent()] || s.prog.Claimed(site.Instr).Wait != engine.NoWait)
		callee := common.StaticCallee()
		switch {
		case s.runsHandler(common):
			if held {
				holding[claim.FuncID(engine.Frame(site.Instr.Parent()))] = true
				around = !hold(common.Value) || around
			}
		case callee == nil:
		case s.wrappers[callee] != nil && len(callee.Params) == len(common.Args):
			for i, arg := range common.Args {
				if isHandler(arg.Type()) && !isReceiver(callee, i) {
					passed[callee.Params[i]] = append(passed[callee.Params[i]], arg)
				}
			}
		case held && isRequest(common.Signature()): // the call passes the request to the handler
			for _, arg := range common.Args {
				if isHandler(arg.Type()) {
					around = !hold(arg) || around
				}
			}
		}
	}
	for i := 0; i < len(work); i++ {
		for _, arg := range passed[work[i]] {
			hold(arg) // routed looks at the other handlers
		}
	}
	found := make(map[string]bool)
	for param := range gates {
		found[claim.FuncID(param.Parent())] = true
	}
	return sorted(found), sorted(holding), around
}

// handlerFields returns the handlers that the package stores in each struct field. If other code
// gets the address of a field, it can also store a handler there: the address then stands for it.
func (s *summarizer) handlerFields() map[engine.FieldKey][]ssa.Value {
	fields := make(map[engine.FieldKey][]ssa.Value)
	for fn := range s.wrappers {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				fa, ok := instr.(*ssa.FieldAddr)
				if !ok || !isHandler(fa.Type().(*types.Pointer).Elem()) {
					continue
				}
				key, ok := engine.ResolveFieldKey(fa)
				if !ok {
					continue
				}
				for _, ref := range *fa.Referrers() {
					switch ref := ref.(type) {
					case *ssa.UnOp, *ssa.DebugRef:
					case *ssa.Store:
						fields[key] = append(fields[key], ref.Val)
					default:
						fields[key] = append(fields[key], fa)
					}
				}
			}
		}
	}
	return fields
}

// sources returns the parameters of declared functions from which the handler v comes, directly or
// through a field that only this package can set. It is false if v can also be another handler
// that calls handlers.
func (s *summarizer) sources(v ssa.Value, fields map[engine.FieldKey][]ssa.Value) (params []*ssa.Parameter, all bool) {
	values := []ssa.Value{engine.Origin(v)}
	if load, ok := values[0].(*ssa.UnOp); ok {
		if fa, ok := load.X.(*ssa.FieldAddr); ok {
			if key, ok := engine.ResolveFieldKey(fa); ok && !token.IsExported(key.FieldName) {
				values = fields[key]
			}
		}
	}
	all = len(values) > 0
	for _, value := range values {
		value = engine.Origin(value)
		if param, ok := value.(*ssa.Parameter); ok && param.Parent().Parent() == nil {
			params = append(params, param)
		} else {
			all = all && (s.leaf(value) || readyMade(value))
		}
	}
	return params, all
}

// readyMade reports whether v is a handler that a library makes only for this one use, as in
// promhttp.Handler().ServeHTTP(w, r). It then gets no handler of the program.
func readyMade(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	if !ok {
		return false
	}
	callee := call.Call.StaticCallee()
	pkg := packagePath(callee)
	return callee != nil && (pkg == "net/http" || pkg == "github.com/prometheus/client_golang/prometheus/promhttp") && callee.Signature.Recv() == nil && len(*call.Referrers()) == 1 &&
		!slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool { return isHandler(arg.Type()) })
}

// isReceiver reports whether argument i of a call of fn is the object of the method.
func isReceiver(fn *ssa.Function, i int) bool { return i == 0 && fn.Signature.Recv() != nil }

// underLock returns the functions of the package that possibly run with a lock of a caller held.
func (s *summarizer) underLock() map[*ssa.Function]bool {
	locked := make(map[*ssa.Function]bool)
	calls := make(map[*ssa.Function][]*ssa.Function)
	for _, site := range s.sites {
		if site.Async {
			continue
		}
		caller := site.Instr.Parent()
		if site.Held.MayHold() {
			for _, callee := range site.Callees {
				locked[callee] = true
			}
		}
		calls[caller] = append(calls[caller], site.Callees...)
		for _, arg := range site.Instr.Common().Args {
			// The code that gets the function can take a lock for it, as in g.withLock(func() { next(w, r) }).
			if lit, ok := arg.(*ssa.MakeClosure); ok && !isRequest(lit.Fn.(*ssa.Function).Signature) {
				locked[lit.Fn.(*ssa.Function)] = true
			}
		}
	}
	for fn := range s.wrappers {
		if passesLock(fn) {
			locked[fn] = true
		}
	}
	for work := slices.Collect(maps.Keys(locked)); len(work) > 0; {
		fn := work[0]
		work = work[1:]
		for _, callee := range calls[fn] {
			if !locked[callee] {
				locked[callee] = true
				work = append(work, callee)
			}
		}
	}
	return locked
}

// routed names the functions that get a handler from a call, if no handler that follow examined
// gets there. Such a handler can call others, as a router does.
func (s *summarizer) routed() []string {
	found := make(map[string]bool)
	for _, site := range s.sites {
		common := site.Instr.Common()
		callee := common.StaticCallee()
		if callee == nil || s.known[site.Instr] || engine.IsStdlibPkg(packagePath(callee)) {
			continue
		}
		for i, arg := range common.Args {
			if isHandler(arg.Type()) && !isReceiver(callee, i) {
				found[claim.FuncID(callee)] = true
			}
		}
	}
	return sorted(found)
}

// leaf reports whether the handler v is a function or an object of the package that calls no
// other handler.
func (s *summarizer) leaf(v ssa.Value) bool {
	for {
		switch x := v.(type) {
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.ChangeInterface:
			v = x.X
			continue
		case *ssa.MakeClosure:
			v = x.Fn
			continue
		case *ssa.Function:
			if method, ok := x.Object().(*types.Func); ok && isWrapper(x) {
				if x = s.pkg.Prog.FuncValue(method); x == nil {
					return false
				}
			}
			return len(x.Blocks) > 0 && !s.forwards(x, make(map[*ssa.Function]bool))
		}
		sel := s.pkg.Prog.MethodSets.MethodSet(v.Type()).Lookup(nil, "ServeHTTP")
		if sel == nil || types.IsInterface(v.Type()) {
			return false
		}
		method := s.pkg.Prog.FuncValue(sel.Obj().(*types.Func).Origin()) // a generic type has no method value
		if method == nil {
			return false
		}
		v = method
	}
}

// forwards reports whether fn can give its request to another handler, also through functions of
// the package. The code of other packages can do this if it gets the request.
func (s *summarizer) forwards(fn *ssa.Function, seen map[*ssa.Function]bool) bool {
	if seen[fn] {
		return false
	}
	seen[fn] = true
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if lit, ok := instr.(*ssa.MakeClosure); ok {
			return s.forwards(lit.Fn.(*ssa.Function), seen)
		}
		call, ok := instr.(ssa.CallInstruction)
		if !ok {
			return false
		}
		if s.runsHandler(call.Common()) {
			return true
		}
		callee := call.Common().StaticCallee()
		if callee == nil {
			return false
		}
		if s.wrappers[callee] != nil {
			return s.forwards(callee, seen)
		}
		return isRequest(callee.Signature) && !engine.IsStdlibPkg(packagePath(callee))
	})
}

// runsHandler reports whether the call can run a request handler that the package does not
// know: a function value, a method of an interface or of another package, or the next handler of
// Gin and Fiber.
func (s *summarizer) runsHandler(c *ssa.CallCommon) bool {
	callee := c.StaticCallee()
	if callee == nil {
		_, builtin := c.Value.(*ssa.Builtin)
		return !builtin && isRequest(c.Signature())
	}
	switch callee.Name() {
	case "ServeHTTP": // of a router, such as http.ServeMux
		return s.wrappers[callee] == nil
	case "Next":
		recv := callee.Signature.Recv()
		return recv != nil && requestTypes[types.TypeString(recv.Type(), nil)]
	}
	return false
}

// isHandler reports whether t is a function that takes a request, or has the method ServeHTTP.
func isHandler(t types.Type) bool {
	if sig, ok := t.Underlying().(*types.Signature); ok {
		return isRequest(sig)
	}
	method, _, _ := types.LookupFieldOrMethod(t, false, nil, "ServeHTTP")
	return method != nil
}

// follower follows one function value to its calls.
type follower struct {
	wrappers
	isObject bool // the handler is an object with the method ServeHTTP, and no function
	seen     map[place]bool
	contents map[*ssa.FieldAddr]*contents
	calls    []ssa.CallInstruction // the calls of the handler
	through  []string              // see follow
	within   []caller              // see follow
	gets     []ssa.CallInstruction // the calls that pass the handler
}

// place is where the function is: v, or a part of v. v can also be the address of
// the variable that holds the function. The elements of a list are one place.
type place struct {
	v ssa.Value
	// field is nil if v is the function. If not, the function is in this field of v: the code stored it at this address, and
	// follower.contents tells where it is in the field.
	//
	// The place does not have the complete path of fields, because an object can contain itself, as in
	// s.server = http.Server{Handler: s}. There is then no longest path, but the code has a limited number of field addresses.
	field *ssa.FieldAddr
}

func (p place) in(v ssa.Value) place { return place{v, p.field} }

// contents tells what the code stores at the address of a field, and where it reads the field.
type contents struct {
	parts   []*ssa.FieldAddr // where the function is in each stored value; see place.field
	readers []ssa.Value      // the values or addresses of the field
}

// at returns the contents of a field.
func (f *follower) at(field *ssa.FieldAddr) *contents {
	c := f.contents[field]
	if c == nil {
		c = new(contents)
		f.contents[field] = c
	}
	return c
}

// put records that the code stores a value at the address field, with the function in part of the value; see place.field. It then follows
// the function to the known readers of the field.
func (f *follower) put(field, part *ssa.FieldAddr) bool {
	c := f.at(field)
	if slices.Contains(c.parts, part) {
		return true
	}
	c.parts = append(c.parts, part)
	all := true
	for _, reader := range c.readers {
		all = f.uses(place{reader, part}) && all
	}
	return all
}

// read follows the function from p to x, which is field i of p.v or its address. put does the same for each value that the search
// finds later.
func (f *follower) read(p place, x ssa.Value, i int) bool {
	if p.field == nil || p.field.Field != i {
		return true // the function is in another field
	}
	c := f.at(p.field)
	c.readers = append(c.readers, x)
	all := true
	for _, part := range c.parts {
		all = f.uses(place{x, part}) && all
	}
	return all
}

// uses reports whether each use of p leads only to calls with a lock held.
func (f *follower) uses(p place) bool {
	if f.seen[p] {
		return true
	}
	f.seen[p] = true
	if p.v.Referrers() == nil {
		return false
	}
	all := true
	for _, ref := range *p.v.Referrers() {
		all = f.use(p, ref) && all
	}
	return all
}

// use is uses for one instruction.
func (f *follower) use(p place, instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.DebugRef, *ssa.BinOp: // a comparison with nil
		return true
	case *ssa.ChangeType:
		return f.uses(p.in(x))
	case *ssa.MakeInterface:
		return f.uses(p.in(x))
	case *ssa.ChangeInterface:
		return f.uses(p.in(x))
	case *ssa.Phi:
		return f.uses(p.in(x)) // possibly another value, but each use of it counts
	case *ssa.UnOp:
		return x.Op == token.MUL && f.uses(p.in(x))
	case *ssa.FieldAddr:
		return f.read(p, x, x.Field)
	case *ssa.Field:
		return f.read(p, x, x.Field)
	case *ssa.IndexAddr:
		return f.uses(p.in(x))
	case *ssa.Index:
		return f.uses(p.in(x))
	case *ssa.Slice:
		return f.uses(p.in(x))
	case *ssa.Store:
		// Another value that the place gets is not the function.
		return x.Addr == p.v || f.stored(p, x.Addr)
	case *ssa.MakeClosure:
		if x.Fn == p.v {
			return f.uses(p.in(x))
		}
		return f.uses(p.in(x.Fn.(*ssa.Function).FreeVars[slices.Index(x.Bindings, p.v)]))
	case ssa.CallInstruction:
		return f.call(p, x)
	}
	return false
}

// stored follows the function from p, which the code stores at addr, to the uses of
// the local variable that addr is a part of.
func (f *follower) stored(p place, addr ssa.Value) bool {
	all := true
	for {
		switch x := addr.(type) {
		case *ssa.FieldAddr:
			all = f.put(x, p.field) && all
			p.field, addr = x, x.X
		case *ssa.IndexAddr:
			addr = x.X
		case *ssa.Alloc:
			return f.uses(p.in(x)) && all
		default:
			return false
		}
	}
}

// runs reports whether the call c of a value at p runs the handler for a request. The value of a call through an interface can be the
// handler, or an object that holds it, as middleware does. Each method that gets the request can do the work of the handler. A method
// without a request, such as Run, can start a server and then return.
func (f *follower) runs(p place, c *ssa.CallCommon) bool {
	if c.Value != p.v || !c.IsInvoke() {
		return c.Value == p.v
	}
	return isRequest(c.Signature())
}

func (f *follower) call(p place, x ssa.CallInstruction) bool {
	common := x.Common()
	runs := f.runs(p, common)
	// Another method of the handler object gets no handler from here: if it gives the object to a server, its own code shows this.
	if runs || common.Value == p.v && p.field == nil && f.isObject {
		fi := f.wrappers[x.Parent()]
		if fi == nil {
			return false
		}
		i := slices.IndexFunc(fi.Calls, func(site *lockset.CallSite) bool { return site.Instr == x })
		if runs {
			f.calls = append(f.calls, x)
		}
		if i >= 0 && !fi.Calls[i].Async && fi.Calls[i].Held.MustHold() {
			return true
		}
		f.within = append(f.within, caller{Func: claim.FuncID(engine.Frame(x.Parent()))})
		return false
	}
	if b, ok := common.Value.(*ssa.Builtin); ok {
		return b.Name() == "len"
	}
	f.gets = append(f.gets, x)
	callee := common.StaticCallee()
	if callee == nil || f.wrappers[callee] == nil || len(callee.Params) != len(common.Args) {
		if callee != nil && !engine.IsStdlibPkg(packagePath(callee)) {
			f.through = append(f.through, claim.FuncID(callee))
		}
		if common.IsInvoke() {
			f.within = append(f.within, caller{Iface: engine.TypeText(common.Value.Type()), Method: methodKey(common.Method)})
		}
		if made := x.Value(); made != nil && isHandler(made.Type()) {
			f.uses(p.in(made))
		}
		return false
	}
	f.within = append(f.within, caller{Func: claim.FuncID(callee)})
	// The code can pass the function more than one time.
	all := true
	for i, arg := range common.Args {
		if arg == p.v {
			all = f.uses(p.in(callee.Params[i])) && all
		}
	}
	return all
}
