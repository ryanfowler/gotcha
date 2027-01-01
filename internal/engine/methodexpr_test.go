package engine

import (
	"testing"

	"golang.org/x/tools/go/ssa"
)

// TestCallMethodsDirectly checks which calls of a method expression get the method itself as their callee.
func TestCallMethodsDirectly(t *testing.T) {
	res := buildSSA(t, `package p

type I interface{ Pointer(int) (int, error) }
type S struct{ n int }
func (s *S) Pointer(k int) (int, error) { return s.n, nil }
func (s S) Value(ks ...int) {}
type G[T any] struct{ v T }
func (g *G[T]) Get() T { return g.v }
type Embeds struct{ S }
type Points struct{ *S }

func pointer(s *S) { (*S).Pointer(s, 1) }
func value(s S) { S.Value(s, 1, 2) }
func started(s *S) { go (*S).Pointer(s, 1) }
func deferred(s *S) { defer (*S).Pointer(s, 1) }
func variable(s *S) { f := (*S).Pointer; f(s, 1) }
func instance(g *G[int]) { (*G[int]).Get(g) }
func generic[T any](g *G[T]) { (*G[T]).Get(g) }

func loaded(s *S) { (*S).Value(s) }
func embedded(e *Embeds) { (*Embeds).Pointer(e, 1) }
func pointed(p Points) { Points.Pointer(p, 1) }
func invoked(i I) { I.Pointer(i, 1) }
`)
	for name, want := range map[string]string{
		"pointer": "Pointer", "value": "Value", "started": "Pointer", "deferred": "Pointer", "variable": "Pointer",
		"instance": "Get", "generic": "Get",
		"loaded": "Value$thunk", "embedded": "Pointer$thunk", "pointed": "Pointer$thunk", "invoked": "Pointer$thunk",
	} {
		fn := res.Pkg.Func(name)
		callMethodsDirectly(fn)
		call := onlyCall(t, fn)
		callee := call.StaticCallee()
		if callee == nil || callee.Name() != want {
			t.Errorf("%s calls %v, want %s", name, callee, want)
		} else if len(call.Args) != len(callee.Params) {
			t.Errorf("%s gives %d arguments to %v, want %d", name, len(call.Args), callee, len(callee.Params))
		}
	}
}

func onlyCall(t *testing.T, fn *ssa.Function) *ssa.CallCommon {
	t.Helper()
	for _, instr := range fn.Blocks[0].Instrs {
		if call, ok := instr.(ssa.CallInstruction); ok {
			return call.Common()
		}
	}
	t.Fatalf("%v has no call", fn)
	return nil
}
