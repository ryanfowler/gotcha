package engine

import (
	"testing"

	"golang.org/x/tools/go/ssa"
)

const closedSrc = `package p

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

var global = target
var Global = target

func useGlobal()         { global() }
func useExportedGlobal() { Global() }
`

func TestKnowsCallees(t *testing.T) {
	p := NewProgram(buildSSA(t, closedSrc))
	want := map[string]bool{
		"static": true, "closure": true, "iface": true, "helper": true,
		"unexported": true, "useGlobal": true, "result": true,
		"Param": false, "ParamIface": false, "mixed": false, "exported": false,
		"fromOutside": false, "exposed": false, "useExportedGlobal": false,
		"MixedResult": false,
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
