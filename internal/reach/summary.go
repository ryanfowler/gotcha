// Package reach joins the packages of a program. It finds the functions that
// requests run, and the objects that two requests share.
//
// The analysis of one package sees only a part of this: the handler, the
// service, and the store of a server are often in three packages. Each package
// gives a Summary, and a Program joins the summaries.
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

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Summary holds what a Program must know of one package. It is data only, so
// that a cache can keep it.
type Summary struct {
	Entries []entry `json:"entries,omitempty"`
	Calls   []call  `json:"calls,omitempty"`
	// Ifaces holds the methods of each interface that a call uses.
	Ifaces map[string][]string `json:"ifaces,omitempty"`
	// Widened holds, for an interface, the interfaces whose values the package
	// converts to it.
	Widened map[string][]string `json:"widened,omitempty"`
	// Boxed holds the types that the package converts to an interface.
	Boxed map[string]map[string]method `json:"boxed,omitempty"`
	// OneClient holds the types whose values serve a single connection. The
	// client of the connection can avoid two requests at the same time, so the
	// code can depend on that.
	OneClient []string `json:"one_client,omitempty"`
	// Values holds the functions that code which the summaries do not show
	// can call: the functions that the package uses as values, the methods of
	// the type arguments of generic code, and the functions that code which
	// the summary skips calls.
	Values []string `json:"values,omitempty"`
	// Serving holds the functions that have a parameter for a request.
	Serving []string `json:"serving,omitempty"`
	// Loops holds the functions that wait for events in a loop.
	Loops []string `json:"loops,omitempty"`
	// Early holds the functions that the values of the package variables can run: the
	// functions that this code calls or uses as values, and the methods of the types
	// that it converts to an interface.
	Early []string `json:"early,omitempty"`
	// Main is the function main of a command, or "" for another package.
	Main string `json:"main,omitempty"`
	// Package is the path of the package of Data.
	Package string  `json:"package"`
	Data    []datum `json:"data,omitempty"`
	// Bare holds the types of other packages of which this package makes objects without
	// values, and their fields that this package leaves or sets to nil.
	Bare []string `json:"bare,omitempty"`
	// Made holds the types of which this package makes objects with values in some fields: those
	// of other packages, and those of the fields in Data.
	Made []string `json:"made,omitempty"`
}

// entry is a function that a server runs for each request, or a goroutine that
// runs for a long time.
type entry struct {
	Func string `json:"f"`
	// Frame holds the object behind each parameter. All the requests share
	// these objects.
	Frame []root `json:"t,omitempty"`
	In    string `json:"in"` // the function that registers or starts Func
	Loop  bool   `json:"l,omitempty"`
	// Locked is true if the code calls Func only with a lock held.
	Locked bool `json:"k,omitempty"`
}

// root names a shared object by the type of a parameter that leads to it. An
// empty type stands for an object that has no name. A program seldom has two
// such objects of one type: request handlers are methods of a server, and not
// of the elements of a collection.
type root struct {
	Type string `json:"t,omitempty"`
	Path string `json:"p,omitempty"`
}

// call is one call, or the creation of a function literal.
type call struct {
	Caller string `json:"c"`
	Callee string `json:"f,omitempty"`
	Iface  string `json:"i,omitempty"` // for a call of Method through an interface
	Method string `json:"m,omitempty"`
	// Args holds the objects that the call passes, by the index of the
	// parameter. A nil entry is an object that has no name in the caller.
	Args []*report.Object `json:"a,omitempty"`
	// Same is true for a function literal, which uses the frame of Caller.
	Same bool `json:"s,omitempty"`
	// Async is true if the callee runs in a goroutine of its own.
	Async bool `json:"as,omitempty"`
	// Joined is true if Caller can wait for the end of the goroutine.
	Joined bool `json:"j,omitempty"`
	// Last is true for a call that only the last user of an object makes: the
	// caller first removed itself from the count of the users. No other run uses
	// the object during the call.
	Last bool `json:"z,omitempty"`
	// Single is true if only one run of the goroutine can exist at a time; see flags.
	Single bool `json:"o,omitempty"`
	// Frame holds the object behind each parameter of a goroutine.
	Frame []root `json:"r,omitempty"`
	// Kept is true for a function literal that Caller does not call. Other code
	// can call the literal, with any lock held.
	Kept bool `json:"k,omitempty"`
	// Locked is true if Caller can hold a lock during the call, or when it
	// starts the goroutine.
	Locked bool `json:"l,omitempty"`
	// Guarded is true if other runs of Caller possibly cannot make the call at
	// the same time; see guards.
	Guarded bool `json:"b,omitempty"`
	// Again is true for a call in a loop.
	Again bool `json:"g,omitempty"`
	// New holds the indices of the arguments that are new objects, which no
	// other goroutine can see yet. A go or defer statement has none.
	New []int `json:"n,omitempty"`
	// Fwd holds the indices of the arguments that are parameters of Caller, as
	// Args names them, and that are still new at the call if Caller got a new
	// object there.
	Fwd []int `json:"w,omitempty"`
}

// method is a method of a type that the package converts to an interface.
type method struct {
	Func string `json:"f"`
	Path string `json:"p,omitempty"` // the embedded fields that lead to the receiver
}

// funcID names a function in the whole program.
func funcID(fn *ssa.Function) string {
	if origin := fn.Origin(); origin != nil {
		fn = origin
	}
	return fn.RelString(nil)
}

func objectAt(key engine.LockKey) report.Object {
	if key.IsGlobal() {
		return report.Object{Global: key.PkgPath + "." + key.Symbol, Path: key.FieldPath}
	}
	return report.Object{Param: key.ParamIdx, Path: key.FieldPath}
}

// FuncID names a function in the whole program, as in a report.Access.
func FuncID(fn *ssa.Function) string { return funcID(fn) }

// Access describes a use that fn makes of the object with the key, for the
// claim of a finding.
func Access(fn *ssa.Function, key engine.LockKey) report.Access {
	return report.Access{Func: funcID(fn), Object: objectAt(key)}
}

// Analyzer computes the Summary of a package.
var Analyzer = &analysis.Analyzer{
	Name:       "gotchareach",
	Doc:        "summarizes the calls, the request handlers, and the shared data of a package for the analysis of the whole program",
	Requires:   []*analysis.Analyzer{lockset.Analyzer},
	ResultType: reflect.TypeFor[*Summary](),
	Run: func(pass *analysis.Pass) (any, error) {
		return summarize(pass.ResultOf[lockset.Analyzer].(*lockset.Result), pass.Files), nil
	},
}

// summarize returns the summary of a package. It ignores test code.
func summarize(res *lockset.Result, files []*ast.File) *Summary {
	s := &summarizer{
		Summary:  &Summary{Ifaces: make(map[string][]string), Widened: make(map[string][]string), Boxed: make(map[string]map[string]method), Package: res.Package.Pkg.Path()},
		pkg:      res.Package,
		data:     newData(res.Package, files),
		values:   make(map[string]bool),
		wrappers: newWrappers(res),
		flags:    flagsOf(res),
	}
	if main := res.Package.Func("main"); main != nil && res.Package.Pkg.Name() == "main" {
		s.Main = funcID(main)
	}
	s.Early = s.early(res.Package.Func("init"))
	skipPackage := testPackage(res.Package.Pkg.Path())
	s.data.births.function(res.Package.Func("init"))
	for _, fi := range res.Funcs {
		file := filepath.Base(fi.Fn.Prog.Fset.Position(fi.Fn.Pos()).Filename)
		if skipPackage || strings.HasSuffix(file, "_test.go") || strings.Contains(file, "testing") {
			s.hide(fi)
			continue
		}
		s.function(fi)
		s.data.function(fi)
		s.data.births.function(fi.Fn)
	}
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
		return strings.Contains(dir, "mock") || strings.Contains(dir, "fake") || strings.HasPrefix(dir, "test") ||
			strings.HasSuffix(dir, "tests") || strings.HasSuffix(dir, "test") && dir != "latest"
	})
}

type summarizer struct {
	*Summary
	pkg      *ssa.Package
	data     *data
	values   map[string]bool
	wrappers wrappers
	flags    flags
}

func (s *summarizer) function(fi *lockset.FuncInfo) {
	id := funcID(fi.Fn)
	called := make(map[*ssa.Function]bool)
	starts := make(map[*ssa.Function]call) // the calls that start a function literal
	locks := guardsOf(fi)
	passes := passesLock(fi.Fn)
	if slices.ContainsFunc(fi.Fn.Params, func(p *ssa.Parameter) bool { return requestTypes[types.TypeString(p.Type(), nil)] }) {
		s.Serving = append(s.Serving, id)
	}
	if waitsInLoop(fi.Fn) {
		s.Loops = append(s.Loops, id)
	}
	for _, site := range fi.Calls {
		c := call{Caller: id, Async: site.Async, Again: repeats(site.Instr), Locked: passes || site.Held.MayHold()}
		if site.Async {
			c.Joined, c.Guarded = joins(site.Instr), reserved(site.Instr, 0)
			c.Single = s.flags.single(fi, site.Instr, site.Instr.Common().StaticCallee())
		} else {
			c.Last = ifLastUser(site.Instr)
			c.Locked, c.Guarded = c.Locked || ifNotSet(site.Instr), locks.protect(site.Instr)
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
			c := call{Caller: id, Callee: funcID(lit), Same: true, Kept: true}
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
	if callee == nil {
		return nil
	}
	switch callee.RelString(nil) {
	case "time.AfterFunc", "(*sync.WaitGroup).Go", "(*golang.org/x/sync/errgroup.Group).Go", "(*golang.org/x/sync/errgroup.Group).TryGo":
	default:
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
// a method such as WaitGroup.Wait or errgroup.Group.Wait.
func joins(start ssa.Instruction) bool {
	for _, b := range start.Parent().Blocks {
		for _, instr := range b.Instrs {
			if call, ok := instr.(*ssa.Call); ok && calledName(call.Common()) == "Wait" && engine.MayPrecede(start, call, nil) {
				return true
			}
		}
	}
	return false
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
		var obj *report.Object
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
		if site.Async && waitsInLoop(callee) {
			s.goroutine(c.Caller, site.Caller, callee, common.Args)
		}
		if site.Async {
			c.Frame = frameOf(site.Caller, callee, common.Args)
		}
		c.Callee = funcID(callee)
		if c.Same = callee.Parent() != nil; c.Same {
			called[callee] = true
			c.Args = nil
		}
		s.Calls = append(s.Calls, c)
	}
}

// goroutine records a goroutine that runs for a long time.
func (s *summarizer) goroutine(in string, starter, fn *ssa.Function, args []ssa.Value) {
	s.Entries = append(s.Entries, entry{Func: funcID(fn), Frame: frameOf(starter, fn, args), In: in, Loop: true})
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
func waitsInLoop(fn *ssa.Function) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			wait := false
			switch x := instr.(type) {
			case *ssa.Select:
				wait = x.Blocking
			case *ssa.UnOp:
				wait = x.Op == token.ARROW
			case *ssa.Call:
				callee := x.Call.StaticCallee()
				wait = callee != nil && callee.RelString(nil) == "time.Sleep"
			}
			if wait && repeats(instr) {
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
	name := types.TypeString(t, nil)
	if s.Boxed[name] == nil {
		mset := s.pkg.Prog.MethodSets.MethodSet(t)
		if mset.Len() == 0 {
			return
		}
		methods := make(map[string]method)
		for i := range mset.Len() {
			sel := mset.At(i)
			fn := sel.Obj().(*types.Func)
			methods[methodKey(fn)] = method{Func: fn.Origin().FullName(), Path: embeddedPath(sel)}
		}
		s.Boxed[name] = methods
	}
	if fromIO(box.Type()) {
		return
	}
	for i := range s.pkg.Prog.MethodSets.MethodSet(t).Len() {
		sel := s.pkg.Prog.MethodSets.MethodSet(t).At(i)
		if fn := sel.Obj().(*types.Func); fn.Name() == "ServeHTTP" && len(sel.Index()) == 1 && isRequest(fn.Signature()) {
			s.Entries = append(s.Entries, entry{Func: fn.Origin().FullName(), Frame: []root{{Type: typeName(t)}}, In: in})
		}
	}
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
	e := entry{Func: funcID(target), In: in, Locked: s.wrappers.lock(v, instr)}
	if target.Parent() != nil {
		for _, p := range engine.Frame(target).Params {
			e.Frame = append(e.Frame, root{Type: typeName(p.Type())})
		}
	} else if method, ok := target.Object().(*types.Func); ok {
		if recv := method.Signature().Recv(); recv != nil {
			if types.IsInterface(recv.Type()) {
				return
			}
			e.Func, e.Frame = method.Origin().FullName(), []root{{Type: typeName(recv.Type())}}
		}
	}
	if !slices.ContainsFunc(s.Entries, func(o entry) bool { return o.Func == e.Func && o.In == e.In && o.Locked == e.Locked }) {
		s.Entries = append(s.Entries, e)
	}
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

// early returns the functions for Summary.Early. init is the function that SSA makes to
// set the package variables.
func (s *summarizer) early(init *ssa.Function) []string {
	if init == nil {
		return nil
	}
	found := make(map[string]bool)
	var ops []*ssa.Value
	for _, b := range init.Blocks {
		for _, instr := range b.Instrs {
			if box, ok := instr.(*ssa.MakeInterface); ok {
				methods := s.pkg.Prog.MethodSets.MethodSet(box.X.Type())
				for i := range methods.Len() {
					if m, ok := methods.At(i).Obj().(*types.Func); ok {
						found[s.methodID(m)] = true
					}
				}
			}
			ops = instr.Operands(ops[:0])
			for _, op := range ops {
				if fn, ok := (*op).(*ssa.Function); ok {
					found[s.declared(fn)] = true
				}
			}
		}
	}
	return sorted(found)
}

// declared returns the name of the function that fn stands for: the method of
// a wrapper, such as a method value, or fn itself.
func (s *summarizer) declared(fn *ssa.Function) string {
	if m, ok := fn.Object().(*types.Func); ok && isWrapper(fn) {
		return s.methodID(m)
	}
	return funcID(fn)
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

// methodID names a method in the same way as funcID, also for a method of an
// instance of a generic type.
func (s *summarizer) methodID(m *types.Func) string {
	if fn := s.pkg.Prog.FuncValue(m.Origin()); fn != nil {
		return funcID(fn)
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
			for _, op := range instr.Operands(ops[:0]) {
				s.noteValue(*op)
			}
		}
	}
}

// service records the methods of a gRPC service: RegisterStoreServer(s, impl)
// registers each method that the interface StoreServer has.
func (s *summarizer) service(in string, c *ssa.CallCommon) {
	callee := c.StaticCallee()
	if callee == nil || len(c.Args) != 2 || !strings.HasPrefix(callee.Name(), "Register") || !strings.HasSuffix(callee.Name(), "Server") ||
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
			fn := sel.Obj().(*types.Func)
			s.Entries = append(s.Entries, entry{Func: fn.Origin().FullName(), Frame: []root{{Type: typeName(box.X.Type())}}, In: in})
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
	if !refers(t) || isController(deref(t)) {
		return ""
	}
	return types.TypeString(deref(t), nil)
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

func deref(t types.Type) types.Type {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		return ptr.Elem()
	}
	return t
}

func isMap(t types.Type) bool {
	_, ok := t.Underlying().(*types.Map)
	return ok
}

// requestTypes are the types that a server makes for each request. A function
// that takes one, and that the code keeps as a value, is a request handler.
var requestTypes = map[string]bool{
	"*net/http.Request":                                           true,
	"*github.com/gin-gonic/gin.Context":                           true,
	"*github.com/hashicorp/vault/sdk/framework.FieldData":         true,
	"*github.com/valyala/fasthttp.RequestCtx":                     true,
	"github.com/labstack/echo/v4.Context":                         true,
	"*github.com/gofiber/fiber/v2.Ctx":                            true,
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
