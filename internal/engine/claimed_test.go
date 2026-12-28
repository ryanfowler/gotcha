package engine

import (
	"fmt"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"
)

const claimedSrc = `package p

import (
	"errors"
	"sync"
	"sync/atomic"
)

type item struct{ n int }

type S struct {
	mu         sync.Mutex
	busy       bool
	n, max     int
	cur        *item
	items      map[string]*item
	sem, free  chan bool
	turn       atomic.Bool
}

func mark() {}

func (s *S) err() error { s.mu.Lock(); defer s.mu.Unlock(); if s.busy { return errors.New("busy") }; s.busy = true; return nil }
func (s *S) flag() bool { s.mu.Lock(); defer s.mu.Unlock(); if s.busy { return false }; s.busy = true; return true }
func (s *S) first() (ok bool) { s.mu.Lock(); if !s.busy { s.busy = true; ok = true }; s.mu.Unlock(); return ok }
func (s *S) result() bool { s.mu.Lock(); defer s.mu.Unlock(); ok := !s.busy; s.busy = true; return ok }
func (s *S) locked() bool { if s.busy { return false }; s.busy = true; return true }
func (s *S) outer() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.locked() }
func (s *S) state(i *item) bool { s.mu.Lock(); defer s.mu.Unlock(); if s.cur != nil { return false }; s.cur = i; return true }
func (s *S) limit() bool { s.mu.Lock(); defer s.mu.Unlock(); if s.n >= s.max { return false }; s.n++; return true }
func (s *S) add(k string) bool { s.mu.Lock(); defer s.mu.Unlock(); if s.items[k] != nil { return false }; s.items[k] = &item{}; return true }
func (s *S) send() bool { select { case s.sem <- true: return true; default: return false } }
func (s *S) swap() error { if !s.turn.CompareAndSwap(false, true) { return errors.New("busy") }; return nil }

func (s *S) look() bool { s.mu.Lock(); defer s.mu.Unlock(); return !s.busy }
func (s *S) count() error { s.mu.Lock(); defer s.mu.Unlock(); s.n++; return nil }
func (s *S) lazy() (*item, error) { s.mu.Lock(); defer s.mu.Unlock(); if s.cur != nil { return s.cur, nil }; s.cur = &item{}; return s.cur, nil }
func (s *S) between() bool { s.mu.Lock(); busy := s.busy; s.mu.Unlock(); if busy { return false }; s.mu.Lock(); s.busy = true; s.mu.Unlock(); return true }
func (s *S) even(n int) bool { if n == 0 { return true }; return s.odd(n-1) }
func (s *S) odd(n int) bool { if n == 0 { return false }; return s.even(n-1) }

func (s *S) reset() bool { s.mu.Lock(); defer s.mu.Unlock(); if s.busy { return false }; s.busy = true; s.busy = false; return true }
func (s *S) resetLater() bool { s.mu.Lock(); defer s.mu.Unlock(); if s.busy { return false }; s.busy = true; defer func() { s.busy = false }(); return true }
func (s *S) end() { s.busy = false }
func (s *S) resetByCall() bool { s.mu.Lock(); defer s.mu.Unlock(); if s.busy { return false }; s.busy = true; defer s.end(); return true }
func (s *S) resetIfFull() error { s.mu.Lock(); defer s.mu.Unlock(); if s.busy { return errors.New("busy") }; s.busy = true; if s.n > s.max { s.busy = false; return errors.New("full") }; return nil }

func useReset(s *S) { if s.reset() { mark() } }
func useResetLater(s *S) { if s.resetLater() { mark() } }
func useResetByCall(s *S) { if s.resetByCall() { mark() } }
func useResetIfFull(s *S) { if s.resetIfFull() == nil { mark() } }
func useOwnLock(s *S) { var mu sync.Mutex; mu.Lock(); ok := s.locked(); mu.Unlock(); if ok { mark() } }
func useCallerLock(s *S) { s.mu.Lock(); ok := s.locked(); s.mu.Unlock(); if ok { mark() } }

func useErr(s *S) { if err := s.err(); err != nil { return }; mark() }
func useFlag(s *S) { if !s.flag() { return }; mark() }
func useFirst(s *S) { if s.first() { mark() } }
func useResult(s *S) { if s.result() { mark() } }
func useOuter(s *S) { if s.outer() { mark() } }
func useState(s *S) { if s.state(&item{}) { mark() } }
func useLimit(s *S) { if s.limit() { mark() } }
func useAdd(s *S) { if s.add("a") { mark() } }
func useSend(s *S) { if s.send() { mark() } }
func useSwap(s *S) { if s.swap() == nil { mark() } }
func useFree(s *S) { select { case <-s.free: default: return }; mark() }

func useRefused(s *S) { if s.flag() { return }; mark() }
func useAfter(s *S) { s.flag(); mark() }
func useLook(s *S) { if s.look() { mark() } }
func useCount(s *S) { if s.count() == nil { mark() } }
func useLazy(s *S) { if _, err := s.lazy(); err == nil { mark() } }
func useBetween(s *S) { if s.between() { mark() } }
func useEven(s *S) { if s.even(9) { mark() } }
`

func TestClaimed(t *testing.T) {
	prog := buildProgram(t, claimedSrc)
	for name, want := range map[string]Wait{
		"Err": Waits, "Flag": Waits, "First": Waits, "Outer": Waits, "Result": Waits, "State": MayWait,
		"Limit": MayWait, "Add": MayWait, "Send": MayWait, "Swap": MayWait, "Free": MayWait,
		"Refused": NoWait, "After": NoWait, "Look": NoWait, "Count": NoWait, "Lazy": NoWait, "Between": NoWait,
		"Reset": NoWait, "ResetLater": NoWait, "ResetByCall": NoWait, "OwnLock": NoWait, "CallerLock": Waits, "ResetIfFull": Waits,
		"Even": NoWait,
	} {
		if got := prog.Claimed(markIn(t, prog, "use"+name)).Wait; got != want {
			t.Errorf("use%s: got %v, want %v", name, got, want)
		}
	}
}

// TestTurnExcludes tests that turns of different variables exclude nothing.
func TestTurnExcludes(t *testing.T) {
	prog := buildProgram(t, claimedSrc)
	turn := func(name string) Turn { return prog.Claimed(markIn(t, prog, "use"+name)) }
	for _, tc := range []struct {
		a, b string
		want Wait
	}{
		{"Err", "Flag", Waits}, {"Err", "State", NoWait}, {"State", "Limit", NoWait}, {"State", "State", MayWait}, {"Send", "Free", NoWait}, {"Err", "Look", NoWait},
	} {
		if got := turn(tc.a).Excludes(turn(tc.b)); got != tc.want {
			t.Errorf("%s and %s: got %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// markIn returns the call of mark in a function.
func markIn(t *testing.T, prog *Program, name string) *ssa.Call {
	at, ok := findInstr(srcFunc(t, prog.SSA, name), func(c *ssa.Call) bool {
		callee := c.Call.StaticCallee()
		return callee != nil && callee.Name() == "mark"
	})
	if !ok {
		t.Fatalf("%s: no call of mark", name)
	}
	return at
}

// TestClaimedEnds tests functions that call each other in many ways.
func TestClaimedEnds(t *testing.T) {
	const levels = 40
	src := new(strings.Builder)
	src.WriteString("package p\nfunc mark() {}\nfunc use() { if f0() { mark() } }\n")
	for i := range levels {
		fmt.Fprintf(src, "func f%d() bool { if f%d() { return false }; if !f%d() { return true }; return f%d() }\n", i, (i+1)%levels, (i+2)%levels, (i+3)%levels)
	}
	prog := buildProgram(t, src.String())
	if got := prog.Claimed(markIn(t, prog, "use")).Wait; got != NoWait {
		t.Errorf("got %v, want NoWait", got)
	}
	for _, fn := range prog.Funcs {
		if prog.Claims(fn) {
			t.Errorf("%s gives a turn", fn.Name())
		}
	}
}
