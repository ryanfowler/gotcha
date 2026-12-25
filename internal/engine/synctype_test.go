package engine

import (
	"go/types"
	"testing"

	"golang.org/x/tools/go/ssa"
)

func TestLockOpOf(t *testing.T) {
	prog := buildSSA(t, `package p

import "sync"

type own interface {
	Lock()
	TryLock() bool
	RLock() error
	Unlock(int)
}

func lock(m *sync.Mutex)         { m.Lock() }
func tryLock(m *sync.Mutex)      { m.TryLock() }
func rlock(m *sync.RWMutex)      { m.RLock() }
func tryRLock(m *sync.RWMutex)   { m.TryRLock() }
func unlock(m *sync.RWMutex)     { m.Unlock() }
func runlock(m *sync.RWMutex)    { m.RUnlock() }
func rlocker(m *sync.RWMutex)    { m.RLocker() }
func locker(l sync.Locker)       { l.Lock() }
func ownLock(o own)              { o.Lock() }
func ownTry(o own)               { o.TryLock() }
func ownResult(o own)            { o.RLock() }
func ownParam(o own)             { o.Unlock(1) }
func done(g *sync.WaitGroup)     { g.Done() }
`)
	type result struct {
		op        LockOp
		ok, mutex bool
	}
	for name, want := range map[string]result{
		"lock":      {LockOp{Acquire: true}, true, true},
		"tryLock":   {LockOp{Acquire: true, Try: true}, true, true},
		"rlock":     {LockOp{Acquire: true, Shared: true}, true, true},
		"tryRLock":  {LockOp{Acquire: true, Shared: true, Try: true}, true, true},
		"unlock":    {LockOp{}, true, true},
		"runlock":   {LockOp{Shared: true}, true, true},
		"rlocker":   {},
		"locker":    {LockOp{Acquire: true}, true, false},
		"ownLock":   {LockOp{Acquire: true}, true, false},
		"ownTry":    {LockOp{Acquire: true, Try: true}, true, false},
		"ownResult": {},
		"ownParam":  {},
		"done":      {},
	} {
		call, ok := findInstr(srcFunc(t, prog, name), func(*ssa.Call) bool { return true })
		if !ok {
			t.Fatalf("%s: no call", name)
		}
		m := call.Call.Method
		if m == nil {
			m = call.Call.StaticCallee().Object().(*types.Func)
		}
		var got result
		got.op, got.ok = LockOpOf(m)
		_, got.mutex = MutexOpOf(m)
		if got != want {
			t.Errorf("%s: got %+v, want %+v", name, got, want)
		}
	}
}
