package engine

import (
	"testing"

	"golang.org/x/tools/go/ssa"
)

const closedSrc = `package p

import (
	"io"
	"os"
)

type Iface interface{ M() }
type T struct{}
func (T) M() {}

type S struct {
	Hook func()
	hook func()
	set  func()
	leak func()
}

func target() {}

func static()             { target() }
func closure()            { f := func() {}; f() }
func iface()              { var i Iface = T{}; i.M() }
func Param(f func())      { f() }
func ParamIface(i Iface)  { i.M() }
func helper(f func())     { f() }
func callHelper()         { helper(target) }
func mixed(f func())      { f() }
func CallMixed(f func())  { mixed(target); mixed(f) }
func (s *S) exported()    { s.Hook() }
func (s *S) unexported()  { s.hook() }
func (s *S) fromOutside() { s.set() }
func (s *S) exposed()     { s.leak() }

func (s *S) Init(f func()) {
	s.Hook = target
	s.hook = target
	s.set = target
	s.set = f
	s.leak = target
	keep(&s.leak)
}

func keep(*func()) {}

func make1() (func(), error)         { return func() {}, nil }
func pick(f func()) (func(), error)  { return f, nil }
func result()                        { f, _ := make1(); f() }
func MixedResult(f func())           { g, _ := pick(f); g() }

func deferredResult(c bool) (f func()) {
	defer target()
	if c {
		return target
	}
	return func() {}
}
func useDeferredResult(c bool) { deferredResult(c)() }

// The deferred function replaces the result, so the return statement alone does
// not tell what the function returns.
func replacedResult(g func()) (f func()) {
	defer func() { f = g }()
	return target
}
func UseReplacedResult(g func()) { replacedResult(g)() }

var global = target
var Global = target

func useGlobal()         { global() }
func useExportedGlobal() { Global() }

func genericIface[X Iface](x X) {
	var i Iface = x
	i.M()
}

func embedForeign(f *os.File) {
	var c io.Closer = struct{ *os.File }{f}
	c.Close()
}

func embedIface(x Iface) {
	var i Iface = struct{ Iface }{x}
	i.M()
}

func embedLocal() {
	var i Iface = struct{ T }{}
	i.M()
}

type WrapperFile struct{ *os.File }
type WrapperReader struct{ io.Reader }
type WrapperLocal struct {
	*WrapperLocal
	T
}

func embedNamedForeign(f *os.File) {
	var c io.Closer = WrapperFile{f}
	c.Close()
}

func embedNamedIface(r io.Reader) {
	var x io.Reader = WrapperReader{r}
	x.Read(nil)
}

func embedNamedLocal() {
	var i Iface = WrapperLocal{}
	i.M()
}

type Bound struct{}

func (b *Bound) boundCallee(f func()) { f() }

var ExportedBound func(func())

func leakThenCallBound(b *Bound) {
	ExportedBound = b.boundCallee
	fn := b.boundCallee
	fn(target)
}

type selfFn func(selfFn, func())

var ExportedSelf selfFn

func selfArgClosure() {
	var n int
	f := func(self selfFn, cb func()) {
		n++
		ExportedSelf = self
		cb()
	}
	f(f, target)
}
`

func TestKnowsCallees(t *testing.T) {
	p := testProgram(buildSSA(t, closedSrc))
	want := map[string]bool{
		"static": true, "closure": true, "iface": true, "helper": true,
		"unexported": true, "useGlobal": true, "result": true,
		"embedLocal": true, "embedNamedLocal": true,
		"Param": false, "ParamIface": false, "mixed": false, "exported": false,
		"fromOutside": false, "exposed": false, "useExportedGlobal": false,
		"MixedResult": false, "useDeferredResult": true, "UseReplacedResult": false,
		"genericIface": false, "embedForeign": false, "embedIface": false,
		"embedNamedForeign": false, "embedNamedIface": false,
		"boundCallee": false, "selfArgClosure$1": false,
	}
	for _, fn := range p.Funcs {
		known, ok := want[fn.Name()]
		if !ok {
			continue
		}
		delete(want, fn.Name())
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(ssa.CallInstruction)
				if !ok || !known && call.Common().StaticCallee() != nil {
					continue
				}
				if p.KnowsCallees(call) != known {
					t.Errorf("%s: KnowsCallees = %t, want %t", fn.Name(), !known, known)
				}
			}
		}
	}
	if len(want) > 0 {
		t.Errorf("functions without a check: %v", want)
	}
}

func TestOriginsMakeClosureNotClobbered(t *testing.T) {
	// Two MakeClosure instructions sharing the same *ssa.Function: the first
	// escapes (stored to a global), the second is only called directly.
	// Processing the second must not clobber o.asValue[fn] back to false.
	res := buildSSA(t, `package p
var sink func()
func leak() {
	var x int
	f := func() { x++ }
	sink = f
}
func direct() {
	var y int
	g := func() { y++ }
	g()
}
`)
	mc1, ok := findInstr(srcFunc(t, res, "leak"), func(*ssa.MakeClosure) bool { return true })
	if !ok {
		t.Fatal("no MakeClosure in leak")
	}
	mc2, ok := findInstr(srcFunc(t, res, "direct"), func(*ssa.MakeClosure) bool { return true })
	if !ok {
		t.Fatal("no MakeClosure in direct")
	}
	sharedFn := mc1.Fn.(*ssa.Function)
	mc2.Fn = sharedFn

	o := origins{
		calls:          make(map[*ssa.Function][]*ssa.CallCommon),
		asValue:        make(map[*ssa.Function]bool),
		fields:         make(map[FieldKey][]ssa.Value),
		exposedFields:  make(map[FieldKey]bool),
		globals:        make(map[*ssa.Global][]ssa.Value),
		exposedGlobals: make(map[*ssa.Global]bool),
	}
	var ops []*ssa.Value
	o.add(mc1, mc1.Operands(ops[:0]))
	o.add(mc2, mc2.Operands(ops[:0]))
	if !o.asValue[sharedFn] {
		t.Errorf("origins.asValue[%s] = false, want true (clobbered by second MakeClosure)", sharedFn)
	}
}

func TestOriginsClosurePassedAsSelfArg(t *testing.T) {
	// Construct a MakeClosure whose only referrer is a Call where the closure
	// is both the callee (Common().Value) and an argument (Common().Args).
	res := buildSSA(t, `package p
func f() {
	var x int
	g := func() { x++ }
	g()
}
`)
	fn := srcFunc(t, res, "f")
	mc, ok := findInstr(fn, func(*ssa.MakeClosure) bool { return true })
	if !ok {
		t.Fatal("no MakeClosure found")
	}
	call, ok := findInstr(fn, func(c *ssa.Call) bool { return c.Call.Value == mc })
	if !ok {
		t.Fatal("no direct call to MakeClosure found")
	}
	call.Call.Args = append(call.Call.Args, mc)

	o := origins{
		calls:          make(map[*ssa.Function][]*ssa.CallCommon),
		asValue:        make(map[*ssa.Function]bool),
		fields:         make(map[FieldKey][]ssa.Value),
		exposedFields:  make(map[FieldKey]bool),
		globals:        make(map[*ssa.Global][]ssa.Value),
		exposedGlobals: make(map[*ssa.Global]bool),
	}
	var ops []*ssa.Value
	o.add(mc, mc.Operands(ops[:0]))
	closureFn := mc.Fn.(*ssa.Function)
	if !o.asValue[closureFn] {
		t.Errorf("origins.asValue[%s] = false, want true when closure is passed as its own argument", closureFn)
	}
}
