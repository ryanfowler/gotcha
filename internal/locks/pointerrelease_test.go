package locks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
)

// TestReleaseThroughPointer checks functions that release a lock under a different name, because a pointer leads to the same mutex. gotcha then
// does not know that the function still holds the lock. Each case has its own package, because one release can change the result for others.
func TestReleaseThroughPointer(t *testing.T) {
	const head = `

import (
	"errors"
	"sync"
)

var (
	_ = errors.New

	mu, other sync.Mutex
	rw        sync.RWMutex
	p         = &mu
	q         = &rw
	l         sync.Locker = &mu
	s         = new(sync.Mutex) // a different mutex
	n         int
)

type S struct {
	mu sync.Mutex
	p  *sync.Mutex
	n  int
}

func New() *S { s := &S{}; s.p = &s.mu; return s }

func free() { p.Unlock() }

`
	// early returns a function that runs the code before an early return.
	early := func(code, want string) string {
		return `func F(bad bool) error {
	mu.Lock()
	if bad {
		` + code + `
		return errors.New("bad")` + want + `
	}
	n++
	mu.Unlock()
	return nil
}
`
	}
	// again returns a function that runs the code between two calls of Lock.
	again := func(code, want string) string {
		return `func F() {
	mu.Lock()
	n++
	` + code + `
	mu.Lock()` + want + `
	n++
	mu.Unlock()
}
`
	}
	const (
		kept = ` // want "mu was acquired with Lock at .* but this return leaves it locked"`
		held = ` // want "mu is acquired while already held"`
	)
	packages := map[string]string{
		// The pointer possibly leads to the lock.
		"direct":               early("p.Unlock()", ""),
		"returnhelper":         early("free()", ""),
		"returndefer":          early("defer p.Unlock()", ""),
		"returndeferredhelper": early("defer free()", ""),
		"returnlocker":         early("l.Unlock()", ""),
		"again":                again("p.Unlock()", ""),
		"againhelper":          again("free()", ""),
		"againreverse": `func F() {
	p.Lock()
	n++
	mu.Unlock()
	p.Lock()
	n++
	p.Unlock()
}
`,
		"againfield": `func (s *S) F() {
	s.mu.Lock()
	s.n++
	s.p.Unlock()
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}
`,
		"againcall": `func count() { mu.Lock(); n++; mu.Unlock() }

func F() {
	mu.Lock()
	n++
	p.Unlock()
	count()
}
`,
		"loop": `func F() {
	for range 3 {
		mu.Lock()
		n++
		p.Unlock()
	}
}
`,
		"locksofcaller": `func again() {
	p.Unlock()
	mu.Lock()
	n++
}

func F() {
	mu.Lock()
	n++
	again()
	mu.Unlock()
}
`,
		"upgrade": `func F() {
	rw.RLock()
	_ = n
	q.RUnlock()
	rw.Lock()
	n++
	rw.Unlock()
}
`,
		"mode": `func F() {
	rw.RLock()
	_ = n
	q.RUnlock()
	q.Lock()
	n++
	rw.Unlock()
}
`,
		"twice": `func F() {
	mu.Lock()
	n++
	mu.Unlock()
	p.Lock()
	n++
	mu.Unlock()
}
`,
		"order": `func F() {
	mu.Lock()
	n++
	p.Unlock()
	other.Lock()
	other.Unlock()
}

func G() {
	other.Lock()
	mu.Lock()
	n++
	mu.Unlock()
	other.Unlock()
}
`,
		"wait": `func F() {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		mu.Lock()
		n++
		mu.Unlock()
	}()
	mu.Lock()
	n++
	p.Unlock()
	wg.Wait()
}
`,
		// The helper releases the lock of its caller before it takes it.
		"secondread": `func helper() {
	rw.RLock() // want "recursive read locking can deadlock"
	_ = n
	rw.RUnlock()
	q.RUnlock()
	rw.Lock()
	n++
	rw.Unlock()
}

func F() {
	rw.RLock()
	helper()
}
`,
		"secondreadcaller": `func helper() {
	rw.RLock() // want "recursive read locking can deadlock"
	_ = n
	rw.RUnlock()
	q.RUnlock()
}

func F() {
	rw.RLock()
	helper()
	rw.Lock()
	n++
	rw.Unlock()
}
`,
		"deepercall": `func again() { p.Unlock(); count() }

func count() { mu.Lock(); n++; mu.Unlock() }

func F() {
	mu.Lock()
	n++
	again()
}
`,
		// The helper waits for the lock before it releases one through the pointer.
		"releasedlater": `func helper() {
	mu.Lock() // want "mu is acquired while already held"
	n++
	mu.Unlock()
	p.Unlock()
}

func F() {
	mu.Lock()
	helper()
	mu.Unlock()
}
`,
		"releasedlaterif": `func helper(b bool) {
	mu.Lock() // want "mu is acquired while already held"
	n++
	mu.Unlock()
	if b {
		p.Unlock()
	}
}

func F(b bool) {
	mu.Lock()
	helper(b)
	mu.Unlock()
}
`,
		"deferredlater": `func helper() {
	defer q.RUnlock()
	rw.RLock() // want "rw is acquired while already held"
	n++
	rw.RUnlock()
}

func F() {
	rw.Lock()
	helper()
}
`,
		// The function took the lock of the pointer itself, so this is a different mutex.
		"returntaken": early("s.Lock(); s.Unlock()", kept),
		"returntakenbefore": `func F(bad bool) error {
	s.Lock()
	defer s.Unlock()
	mu.Lock()
	if bad {
		return errors.New("bad")` + kept + `
	}
	n++
	mu.Unlock()
	return nil
}
`,
		"againtaken": again("s.Lock(); s.Unlock()", held),
		"againtakenhelper": again("use()", held) + `
func use() { s.Lock(); s.Unlock() }
`,
		"twicetaken": `func F() {
	s.Lock()
	mu.Lock()
	n++
	mu.Unlock()
	mu.Unlock() // want "mu is unlocked again"
	s.Unlock()
}
`,
		// Two variables that contain the mutex are two locks, and a Mutex is no RWMutex.
		"othervariable": again("other.Unlock()", held),
		"othertype":     again("q.Unlock()", held),
	}
	files := make(map[string]string)
	var names []string
	for name, code := range packages {
		files[name+"/"+name+".go"] = "package " + name + head + code
		names = append(names, name)
	}
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{
		"missing-unlock": true, "self-deadlock": true, "double-unlock": true, "mismatched-unlock": true, "lock-order-inversion": true, "wait-with-lock": true,
	}
	analyzertest.Run(t, analyzertest.WriteFiles(t, files), locks.NewAnalyzer(cfg), names...)
}

// TestReleaseInOtherPackage checks functions that call a function of another package, which releases a lock of its own. The caller knows neither the
// variable nor its type. Only a pointer can lead to a lock of the caller.
func TestReleaseInOtherPackage(t *testing.T) {
	files := map[string]string{
		"leaf/leaf.go": `package leaf

import "sync"

var (
	OtherMu sync.Mutex
	PtrMu   *sync.Mutex
	otherMu sync.Mutex
	ptrMu   *sync.Mutex
	locker  sync.Locker
	state   struct {
		mu  sync.Mutex
		ptr *sync.Mutex
	}
)

func Set(mu *sync.Mutex) { PtrMu, ptrMu, locker, state.ptr = mu, mu, mu, mu }

func Value()       { OtherMu.Unlock() }
func Hidden()      { otherMu.Unlock() }
func Field()       { state.mu.Unlock() }
func Pointer()     { PtrMu.Unlock() }
func HiddenPtr()   { ptrMu.Unlock() }
func Locker()      { locker.Unlock() }
func PtrField()    { state.ptr.Unlock() }
`,
		"mid/mid.go": `package mid

import (
	"leaf"
	"sync"
)

func Set(mu *sync.Mutex) { leaf.Set(mu) }

func Value()     { leaf.Value() }
func Hidden()    { leaf.Hidden() }
func Field()     { leaf.Field() }
func Pointer()   { leaf.Pointer() }
func HiddenPtr() { leaf.HiddenPtr() }
func Locker()    { leaf.Locker() }
func PtrField()  { leaf.PtrField() }
`,
	}
	names := []string{"leaf", "mid"}
	for _, from := range []string{"leaf", "mid"} {
		for call, isPointer := range map[string]bool{
			"Value": false, "Hidden": false, "Field": false, "Pointer": true, "HiddenPtr": true, "Locker": true, "PtrField": true,
		} {
			want := ` // want "is acquired while already held"`
			if isPointer {
				want = ""
			}
			name := "app" + from + call
			files[name+"/app.go"] = `package app

import (
	"` + from + `"
	"sync"
)

type S struct {
	mu sync.Mutex
	n  int
}

var (
	mu sync.Mutex
	n  int
)

func init() { ` + from + `.Set(&mu) }

func (s *S) Again() {
	s.mu.Lock()
	s.n++
	` + from + "." + call + `()
	s.mu.Lock()` + want + `
	s.n++
	s.mu.Unlock()
}

func Again() {
	mu.Lock()
	n++
	` + from + "." + call + `()
	mu.Lock()` + want + `
	n++
	mu.Unlock()
}
`
			names = append(names, name)
		}
	}
	runFiles(t, "self-deadlock", files, names...)
}
