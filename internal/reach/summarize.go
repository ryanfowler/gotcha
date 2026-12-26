package reach

import (
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// Analyzer computes the Summary of a package.
var Analyzer = &analysis.Analyzer{
	Name:       "gotchareach",
	Doc:        "summarizes the calls, the request handlers, and the shared data of a package for the analysis of the whole program",
	Requires:   []*analysis.Analyzer{engine.Analyzer, lockset.Analyzer},
	ResultType: reflect.TypeFor[*Summary](),
	Run: func(pass *analysis.Pass) (any, error) {
		return summarize(pass.ResultOf[engine.Analyzer].(*engine.Program), pass.ResultOf[lockset.Analyzer].(*lockset.Result), pass.TypesSizes), nil
	},
}

// summarize returns the summary of a package. It ignores test code.
func summarize(prog *engine.Program, res *lockset.Result, sizes types.Sizes) *Summary {
	setters := newSetters()
	s := &summarizer{
		Summary:  &Summary{Ifaces: make(map[string][]string), Widened: make(map[string][]string), Boxed: make(map[string]map[string]method), Package: res.Package.Pkg.Path()},
		prog:     prog,
		pkg:      res.Package,
		data:     newData(prog, sizes, setters),
		values:   make(map[string]bool),
		wrappers: newWrappers(res),
		flags:    flagsOf(res),
		setters:  setters,
		waiting:  make(map[*ssa.Function]bool),
		handlers: make(map[string]string),
		entered:  make(map[string][]entry),
	}
	skipPackage := testPackage(res.Package.Pkg.Path())
	s.data.births.function(res.Package.Func("init"))
	settings := newSettings(res.Package.Pkg)
	if !skipPackage {
		settings.examine(res.Package.Func("init")) // a package variable can have the configuration
	}
	for _, fi := range res.Funcs {
		file := filepath.Base(fi.Fn.Prog.Fset.Position(fi.Fn.Pos()).Filename)
		if skipPackage || strings.HasSuffix(file, "_test.go") || strings.Contains(file, "testing") {
			s.hide(fi)
			continue
		}
		locks := guardsOf(fi, prog)
		s.function(fi, locks)
		s.data.function(fi, locks)
		s.data.births.function(fi.Fn)
		settings.examine(fi.Fn)
	}
	s.Settings = settings.found
	if skipPackage {
		s.Data = nil
		s.Values = sorted(s.values)
		return s.Summary
	}
	s.Data = s.data.result()
	births := s.data.births
	s.Bare, s.Made = births.foreign(births.bare), births.foreign(births.made)
	for _, d := range s.Data {
		for _, u := range d.Uses {
			if owner := ownerOf(u.Filled); births.made[owner] && !slices.Contains(s.Made, owner) {
				s.Made = append(s.Made, owner)
			}
		}
	}
	s.Values = sorted(s.values)
	return s.Summary
}

// testPackage reports whether a package is for tests only. A type of such a
// package is not what the program uses behind an interface.
func testPackage(path string) bool {
	return slices.ContainsFunc(strings.Split(path, "/"), func(dir string) bool {
		if strings.Contains(dir, "mock") || strings.Contains(dir, "fake") || strings.HasPrefix(dir, "test") {
			return true
		}
		name := strings.TrimSuffix(dir, "s")
		return strings.HasSuffix(name, "test") && !endsInTest[name[strings.LastIndexAny(name, "-_.")+1:]]
	})
}

// endsInTest holds the words that end in "test" but do not name a test. A name such
// as formattest ends in one of them and is for tests, so only a full word counts.
var endsInTest = map[string]bool{
	"attest": true, "backtest": true, "contest": true, "fastest": true, "greatest": true, "latest": true, "protest": true,
}

type summarizer struct {
	*Summary
	prog     *engine.Program
	pkg      *ssa.Package
	data     *data
	values   map[string]bool
	wrappers wrappers
	flags    flags
	setters  *setters
	waiting  map[*ssa.Function]bool // the results of waitsInLoop
	handlers map[string]string      // the results of record
	entered  map[string][]entry     // Entries by function; see enter
}

// enter adds an entry that the summary does not have yet.
func (s *summarizer) enter(e entry) {
	if slices.ContainsFunc(s.entered[e.Func], func(o entry) bool {
		return o.In == e.In && o.Loop == e.Loop && o.Conn == e.Conn && o.Locked == e.Locked && slices.Equal(o.Frame, e.Frame)
	}) {
		return
	}
	s.entered[e.Func] = append(s.entered[e.Func], e)
	s.Entries = append(s.Entries, e)
}

func (s *summarizer) function(fi *lockset.FuncInfo, locks guards) {
	id := claim.FuncID(fi.Fn)
	called := make(map[*ssa.Function]bool)
	starts := make(map[*ssa.Function]call) // the calls that start a function literal
	passes := passesLock(fi.Fn)
	if slices.ContainsFunc(fi.Fn.Params, func(p *ssa.Parameter) bool { return requestTypes[types.TypeString(p.Type(), nil)] }) {
		s.Serving = append(s.Serving, id)
	}
	if s.waitsInLoop(fi.Fn) {
		s.Loops = append(s.Loops, id)
	}
	for _, site := range fi.Calls {
		c := call{Caller: id, Async: site.Async, Again: s.prog.InLoop(site.Instr), Many: engine.RunsMany(site.Instr), Locked: passes || site.Held.MayHold()}
		if site.Async {
			c.Joined, c.Guarded = joins(site.Instr), reserved(site.Instr, 0)
			c.Single = s.flags.single(fi, site.Instr, site.Instr.Common().StaticCallee())
		} else {
			c.Last = ifLastUser(site.Instr)
			c.Locked, c.Guarded = c.Locked || s.setters.ifNotSet(site.Instr), locks.protect(site.Instr)
		}
		if fn := started(site.Instr); fn != nil {
			start, seen := starts[fn]
			start.Locked, start.Joined = start.Locked || c.Locked, start.Joined || joins(site.Instr)
			start.Single = (!seen || start.Single) && s.flags.single(fi, site.Instr, fn)
			starts[fn] = start
		}
		s.call(c, fi, site, called)
	}
	var ops []*ssa.Value
	for _, b := range fi.Fn.Blocks {
		for _, instr := range b.Instrs {
			if box, ok := instr.(*ssa.MakeInterface); ok {
				s.box(id, box)
			}
			if x, ok := instr.(*ssa.ChangeInterface); ok {
				from, to := types.TypeString(x.X.Type(), nil), types.TypeString(x.Type(), nil)
				if !slices.Contains(s.Widened[to], from) {
					s.Widened[to] = append(s.Widened[to], from)
				}
			}
			if site, ok := instr.(ssa.CallInstruction); ok {
				s.service(id, site.Common())
			}
			if store, ok := instr.(*ssa.Store); ok {
				s.connection(store)
			}
			ops = instr.Operands(ops[:0])
			for i, op := range ops {
				// The first operand of a call is the function to call.
				if _, isCall := instr.(ssa.CallInstruction); !isCall || i > 0 {
					s.value(id, *op, instr)
					s.noteValue(*op)
				}
			}
		}
	}
	for _, lit := range fi.Fn.AnonFuncs {
		if !called[lit] {
			c := call{Caller: id, Callee: claim.FuncID(lit), Same: true, Kept: true}
			if start, ok := starts[lit]; ok {
				c.Async, c.Locked, c.Joined, c.Single, c.Frame = true, start.Locked, start.Joined, start.Single, frameOf(fi.Fn, lit, nil)
			}
			s.Calls = append(s.Calls, c)
		}
	}
}

// started returns the function that a call such as WaitGroup.Go(f) or
// time.AfterFunc(d, f) runs in a goroutine, or nil. The summary uses only the
// function literals. It knows only common packages: a method named Go of other
// code can call f directly.
func started(site ssa.CallInstruction) *ssa.Function {
	common := site.Common()
	callee := common.StaticCallee()
	if !engine.SSAFuncIs(callee, "time.AfterFunc", "(*sync.WaitGroup).Go", "(*golang.org/x/sync/errgroup.Group).Go", "(*golang.org/x/sync/errgroup.Group).TryGo") {
		return nil
	}
	switch f := common.Args[len(common.Args)-1].(type) {
	case *ssa.Function:
		return f
	case *ssa.MakeClosure:
		return f.Fn.(*ssa.Function)
	}
	return nil
}

// joins reports whether the function that starts a goroutine at start later calls
// a method such as WaitGroup.Wait or errgroup.Group.Wait. A method Wait that waits for
// a process or for a rate limit does not wait for a goroutine.
func joins(start ssa.Instruction) bool {
	return engine.AnyInstr(start.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && calledName(call.Common()) == "Wait" &&
			!engine.SSAFuncIs(call.Call.StaticCallee(), "(*os/exec.Cmd).Wait", "(*os.Process).Wait", "(*golang.org/x/time/rate.Limiter).Wait") &&
			engine.MayPrecede(start, call, nil)
	})
}

// calledName returns the name of the function or the method that a call names,
// or "" if the call uses a function value.
func calledName(common *ssa.CallCommon) string {
	if common.IsInvoke() {
		return common.Method.Name()
	}
	if callee := common.StaticCallee(); callee != nil {
		return callee.Name()
	}
	return ""
}

// call records the targets of one call. c has the properties of the call that do
// not depend on the target.
func (s *summarizer) call(c call, fi *lockset.FuncInfo, site *lockset.CallSite, called map[*ssa.Function]bool) {
	common := site.Instr.Common()
	args := common.Args
	if common.IsInvoke() {
		args = append([]ssa.Value{common.Value}, args...)
	}
	last := 0
	for i, arg := range args {
		var obj *claim.Object
		if o, ok := objectOf(arg, site.Caller); ok && refers(arg.Type()) {
			obj, last = &o, i+1
		}
		c.Args = append(c.Args, obj)
		if _, deferred := site.Instr.(*ssa.Defer); site.Async || deferred || !refers(arg.Type()) {
			continue
		}
		if fi.NewAt(arg, site.Instr) {
			c.New = append(c.New, i)
		} else if obj != nil && obj.Global == "" && obj.Path == "" && site.Caller.Parent() == nil && fi.NewIfParamAt(obj.Param, arg, site.Instr) {
			c.Fwd = append(c.Fwd, i)
		}
	}
	c.Args = c.Args[:last]
	switch {
	case common.IsInvoke():
		iface, ok := common.Value.Type().Underlying().(*types.Interface)
		if !ok {
			return // a type parameter
		}
		c.Iface = types.TypeString(common.Value.Type(), nil)
		c.Method = methodKey(common.Method)
		if s.Ifaces[c.Iface] == nil {
			for i := range iface.NumMethods() {
				s.Ifaces[c.Iface] = append(s.Ifaces[c.Iface], methodKey(iface.Method(i)))
			}
		}
		s.Calls = append(s.Calls, c)
	case common.StaticCallee() != nil:
		callee := common.StaticCallee()
		s.hideHidden(callee)
		if site.Async && s.waitsInLoop(callee) {
			s.goroutine(c.Caller, site.Caller, callee, common.Args)
		}
		if site.Async {
			c.Frame = frameOf(site.Caller, callee, common.Args)
			if accept := s.acceptBefore(site.Instr); accept != nil && !c.Joined && !c.Single && !c.Guarded {
				s.enter(entry{Func: claim.FuncID(callee), Frame: s.sharedFrame(c.Frame, common.Args, accept), In: c.Caller, Conn: true})
			}
		}
		c.Callee = claim.FuncID(callee)
		if c.Same = callee.Parent() != nil; c.Same {
			called[callee] = true
			if len(c.Fwd) == 0 {
				c.Args = nil
			}
		}
		s.Calls = append(s.Calls, c)
	}
}

// acceptBefore returns the call that accepts a connection before each run of start, or nil. A server does this in a
// loop, and start starts the goroutine for the connection:
//
//	for {
//		conn, err := listener.Accept()
//		...
//		go s.handle(conn)
//
// Two clients can connect at the same time, so the function of the goroutine is similar to a request handler.
func (s *summarizer) acceptBefore(start ssa.Instruction) (accept *ssa.Call) {
	loops := s.prog.LoopBlocks(start.Parent())
	if !loops[start.Block()] {
		return nil
	}
	engine.AnyInstr(start.Parent(), func(instr ssa.Instruction) bool {
		if call, ok := instr.(*ssa.Call); ok && loops[call.Block()] && acceptsConn(call) && engine.Dominates(call, start) {
			accept = call
		}
		return accept != nil
	})
	return accept
}

// acceptsConn reports whether call is a call of a method such as net.Listener.Accept.
func acceptsConn(call *ssa.Call) bool {
	results := call.Call.Signature().Results()
	return strings.HasPrefix(calledName(&call.Call), "Accept") && results.Len() == 2 && connTypes[types.TypeString(results.At(0).Type(), nil)]
}

// connTypes are the types of the connections that a server accepts.
var connTypes = map[string]bool{"net.Conn": true, "*net.TCPConn": true, "*net.UnixConn": true}

// sharedFrame returns frame without the objects that the server makes for each connection after accept. args are the
// arguments of the goroutine; a function literal has none.
func (s *summarizer) sharedFrame(frame []root, args []ssa.Value, accept *ssa.Call) []root {
	shared := slices.Clone(frame)
	loops := s.prog.LoopBlocks(accept.Parent())
	for i, arg := range args {
		if made, ok := engine.Origin(arg).(ssa.Instruction); ok && i < len(shared) && made.Parent() == accept.Parent() && loops[made.Block()] && !isLoad(made) {
			shared[i] = root{}
		}
	}
	return shared
}

// isLoad reports whether instr reads a field or a variable, which can have an object that all connections share.
func isLoad(instr ssa.Instruction) bool {
	load, ok := instr.(*ssa.UnOp)
	return ok && load.Op == token.MUL
}

// goroutine records a goroutine that runs for a long time.
func (s *summarizer) goroutine(in string, starter, fn *ssa.Function, args []ssa.Value) {
	s.enter(entry{Func: claim.FuncID(fn), Frame: frameOf(starter, fn, args), In: in, Loop: true})
}

// frameOf names the objects behind the parameters of a goroutine fn that gets
// args from starter.
func frameOf(starter, fn *ssa.Function, args []ssa.Value) []root {
	var frame []root
	params := engine.Frame(starter).Params
	if fn.Parent() != nil {
		args = nil
		for _, p := range params {
			frame = append(frame, root{Type: typeName(p.Type())})
		}
	}
	for _, arg := range args {
		r := root{Type: typeName(arg.Type())}
		if o, ok := objectOf(arg, starter); ok && r.Type != "" {
			if o.Global != "" {
				r = root{"var " + o.Global, o.Path}
			} else {
				r = root{typeName(params[o.Param].Type()), o.Path}
			}
		}
		frame = append(frame, r)
	}
	return frame
}

// waitsInLoop reports whether fn waits for an event again and again: the usual
// form of a goroutine that runs as long as the program.
func (s *summarizer) waitsInLoop(fn *ssa.Function) bool {
	known, ok := s.waiting[fn]
	if !ok {
		known = waitsInLoop(fn, s.prog.LoopBlocks(fn))
		s.waiting[fn] = known
	}
	return known
}

func waitsInLoop(fn *ssa.Function, loops map[*ssa.BasicBlock]bool) bool {
	for _, b := range fn.Blocks {
		if !loops[b] {
			continue
		}
		for _, instr := range b.Instrs {
			wait := false
			switch x := instr.(type) {
			case *ssa.Select:
				wait = x.Blocking
			case *ssa.UnOp:
				wait = x.Op == token.ARROW
			case *ssa.Call:
				wait = engine.SSAFuncIs(x.Call.StaticCallee(), "time.Sleep")
			}
			if wait {
				return true
			}
		}
	}
	return false
}

// refers reports whether a value of type t leads to an object that other code
// can share.
func refers(t types.Type) bool {
	switch t.Underlying().(type) {
	case *types.Pointer, *types.Interface, *types.Map, *types.Slice, *types.Struct:
		return true // the copy of a struct has the same maps and pointers
	}
	return false
}

// methodKey names a method by the things that decide whether a type has it. The
// names of the parameters do not count.
func methodKey(m *types.Func) string {
	var key strings.Builder
	key.WriteString(m.Name())
	for _, tuple := range []*types.Tuple{m.Signature().Params(), m.Signature().Results()} {
		key.WriteByte('(')
		for i := range tuple.Len() {
			key.WriteString(types.TypeString(tuple.At(i).Type(), nil) + ",")
		}
		key.WriteByte(')')
	}
	return key.String()
}

// box records a conversion to an interface. A value that has the method ServeHTTP is
// then a request handler, unless the code uses it only as an io.Writer or as another
// interface of package io. An interface of the project can lead to ServeHTTP with a
// type assertion.
func (s *summarizer) box(in string, box *ssa.MakeInterface) {
	t := box.X.Type()
	if handler := s.record(t); handler != "" && !fromIO(box.Type()) {
		s.enter(entry{Func: handler, Frame: []root{{Type: typeName(t)}}, In: in})
	}
}

// record adds the methods of t to Boxed. It returns the method ServeHTTP of t if t
// itself has one that handles a request, or "".
func (s *summarizer) record(t types.Type) (handler string) {
	name := types.TypeString(t, nil)
	if known, ok := s.handlers[name]; ok {
		return known
	}
	methods := make(map[string]method)
	mset := s.pkg.Prog.MethodSets.MethodSet(t)
	for i := range mset.Len() {
		sel := mset.At(i)
		fn := sel.Obj().(*types.Func)
		id := s.methodID(fn)
		methods[methodKey(fn)] = method{Func: id, Path: embeddedPath(sel)}
		if fn.Name() == "ServeHTTP" && len(sel.Index()) == 1 && isRequest(fn.Signature()) {
			handler = id
		}
	}
	if len(methods) > 0 {
		s.Boxed[name] = methods
	}
	s.handlers[name] = handler
	return handler
}

// embeddedPath returns the embedded fields that a method selection goes
// through.
func embeddedPath(sel *types.Selection) string {
	var path []string
	t := sel.Recv()
	for _, i := range sel.Index()[:len(sel.Index())-1] {
		if ptr, ok := t.Underlying().(*types.Pointer); ok {
			t = ptr.Elem()
		}
		st, ok := t.Underlying().(*types.Struct)
		if !ok || i < 0 || i >= st.NumFields() {
			return ""
		}
		field := st.Field(i)
		path = append(path, field.Name())
		t = field.Type()
	}
	return strings.Join(path, ".")
}

// fromIO reports whether t is an interface of package io.
func fromIO(t types.Type) bool {
	named, ok := types.Unalias(t).(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "io"
}

// value records v, which instr uses, as an entry if it is a function that takes a
// request.
func (s *summarizer) value(in string, v ssa.Value, instr ssa.Instruction) {
	var target *ssa.Function
	switch x := v.(type) {
	case *ssa.Function:
		target = x
	case *ssa.MakeClosure:
		target = x.Fn.(*ssa.Function)
	default:
		return
	}
	if !isRequest(target.Signature) {
		return
	}
	e := entry{Func: claim.FuncID(target), In: in, Locked: s.wrappers.lock(v, instr)}
	if target.Parent() != nil {
		for _, p := range engine.Frame(target).Params {
			e.Frame = append(e.Frame, root{Type: typeName(p.Type())})
		}
	} else if method, ok := target.Object().(*types.Func); ok {
		if recv := method.Signature().Recv(); recv != nil {
			if types.IsInterface(recv.Type()) {
				return
			}
			e.Func, e.Frame = s.methodID(method), []root{{Type: typeName(recv.Type())}}
		}
	}
	s.enter(e)
}

// noteValue records a function that the package uses as a value. A method
// value or a method expression stands for its method.
func (s *summarizer) noteValue(v ssa.Value) {
	switch x := v.(type) {
	case *ssa.Function:
		s.values[s.declared(x)] = true
	case *ssa.MakeClosure:
		s.values[s.declared(x.Fn.(*ssa.Function))] = true
	}
}

// declared returns the name of the function that fn stands for: the method of
// a wrapper, such as a method value, or fn itself.
func (s *summarizer) declared(fn *ssa.Function) string {
	if m, ok := fn.Object().(*types.Func); ok && isWrapper(fn) {
		return s.methodID(m)
	}
	return claim.FuncID(fn)
}

// isWrapper reports whether fn is a function that SSA makes to call a method:
// a method value, a method expression, or a promoted method.
func isWrapper(fn *ssa.Function) bool {
	for _, prefix := range []string{"thunk for ", "wrapper for ", "bound method wrapper for "} {
		if strings.HasPrefix(fn.Synthetic, prefix) {
			return true
		}
	}
	return false
}

// methodID names a method in the same way as claim.FuncID, also for a method of an
// instance of a generic type.
func (s *summarizer) methodID(m *types.Func) string {
	if fn := s.pkg.Prog.FuncValue(m.Origin()); fn != nil {
		return claim.FuncID(fn)
	}
	return m.Origin().FullName()
}

// hideHidden records the functions that a call of callee can run without a
// call that the summary shows: the method of a synthetic wrapper, and the
// methods of the type arguments of generic code.
func (s *summarizer) hideHidden(callee *ssa.Function) {
	if isWrapper(callee) {
		s.values[s.declared(callee)] = true
	}
	for _, t := range callee.TypeArgs() {
		s.hideMethods(t)
	}
}

// hideMethods records the methods of t and *t.
func (s *summarizer) hideMethods(t types.Type) {
	if types.IsInterface(t) {
		return
	}
	if _, isParam := t.(*types.TypeParam); isParam {
		return
	}
	all := []types.Type{t}
	if _, isPtr := t.Underlying().(*types.Pointer); !isPtr {
		all = append(all, types.NewPointer(t))
	}
	for _, x := range all {
		ms := s.pkg.Prog.MethodSets.MethodSet(x)
		for i := range ms.Len() {
			if m, ok := ms.At(i).Obj().(*types.Func); ok {
				s.values[s.methodID(m)] = true
			}
		}
	}
}

// hide records what code that the summary skips can call: its callees and
// the functions that it uses as values.
func (s *summarizer) hide(fi *lockset.FuncInfo) {
	for _, site := range fi.Calls {
		for _, callee := range site.Callees {
			s.values[s.declared(callee)] = true
			s.hideHidden(callee)
		}
	}
	var ops []*ssa.Value
	for _, b := range fi.Fn.Blocks {
		for _, instr := range b.Instrs {
			ops = instr.Operands(ops[:0])
			for _, op := range ops {
				s.noteValue(*op)
			}
		}
	}
}

// service records the methods of a gRPC service: RegisterStoreServer(s, impl)
// registers each method that the interface StoreServer has.
func (s *summarizer) service(in string, c *ssa.CallCommon) {
	callee := c.StaticCallee()
	if callee == nil || callee.Signature.Recv() != nil || callee.Signature.Params().Len() != 2 || len(c.Args) != 2 ||
		!strings.HasPrefix(callee.Name(), "Register") || !strings.HasSuffix(callee.Name(), "Server") ||
		!strings.HasPrefix(types.TypeString(callee.Signature.Params().At(0).Type(), nil), "google.golang.org/grpc.") &&
			!strings.HasPrefix(types.TypeString(callee.Signature.Params().At(0).Type(), nil), "*google.golang.org/grpc.") {
		return
	}
	box, ok := c.Args[1].(*ssa.MakeInterface)
	if !ok {
		return
	}
	iface, ok := box.Type().Underlying().(*types.Interface)
	if !ok {
		return
	}
	for i := range iface.NumMethods() {
		sel := s.pkg.Prog.MethodSets.MethodSet(box.X.Type()).Lookup(iface.Method(i).Pkg(), iface.Method(i).Name())
		if sel != nil && len(sel.Index()) == 1 && ast.IsExported(sel.Obj().Name()) {
			s.enter(entry{Func: s.methodID(sel.Obj().(*types.Func)), Frame: []root{{Type: typeName(box.X.Type())}}, In: in})
		}
	}
}

// connection records a handler that the code gives to http2.Server.ServeConn.
func (s *summarizer) connection(store *ssa.Store) {
	field, ok := store.Addr.(*ssa.FieldAddr)
	box, isBox := store.Val.(*ssa.MakeInterface)
	if ok && isBox && typeName(field.X.Type()) == "golang.org/x/net/http2.ServeConnOpts" {
		s.OneClient = append(s.OneClient, typeName(box.X.Type()))
	}
}

// typeName names the type of a shared object, or returns "" for a value that
// each run has for itself.
func typeName(t types.Type) string {
	if !refers(t) || isController(engine.Deref(t)) {
		return ""
	}
	return types.TypeString(engine.Deref(t), nil)
}

// isController reports whether t embeds the controller type of Beego, which
// makes a new controller for each request.
func isController(t types.Type) bool {
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for i := range st.NumFields() {
		f := st.Field(i)
		if !f.Embedded() {
			continue
		}
		if f.Name() == "Controller" && f.Pkg() != nil && strings.Contains(types.TypeString(f.Type(), nil), "/beego") || isController(f.Type()) {
			return true
		}
	}
	return false
}

// requestTypes are the types that a server makes for each request. A function
// that takes one, and that the code keeps as a value, is a request handler.
var requestTypes = map[string]bool{
	"*net/http.Request":                                           true,
	"*github.com/gin-gonic/gin.Context":                           true,
	"*github.com/hashicorp/vault/sdk/framework.FieldData":         true,
	"*github.com/valyala/fasthttp.RequestCtx":                     true,
	"github.com/labstack/echo.Context":                            true,
	"github.com/labstack/echo/v4.Context":                         true,
	"*github.com/labstack/echo/v5.Context":                        true,
	"*github.com/gofiber/fiber.Ctx":                               true,
	"*github.com/gofiber/fiber/v2.Ctx":                            true,
	"github.com/gofiber/fiber/v3.Ctx":                             true,
	"*github.com/modelcontextprotocol/go-sdk/mcp.CallToolRequest": true,
}

// isRequest reports whether a function has the parameters of a request
// handler. A function with only an *http.Request can be a client, such as
// the method RoundTrip.
func isRequest(sig *types.Signature) bool {
	request, writer := false, false
	for i := range sig.Params().Len() {
		name := types.TypeString(sig.Params().At(i).Type(), nil)
		if name == "net/http.ResponseWriter" {
			writer = true
		}
		if requestTypes[name] {
			request = true
			writer = writer || name != "*net/http.Request"
		}
	}
	return request && writer
}

// sorted returns the keys of a map in order.
func sorted[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
