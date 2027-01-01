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
