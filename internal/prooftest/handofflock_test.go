package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// worker releases the lock of a caller that holds it, and takes the lock itself for other callers.
const worker = `
var mu sync.Mutex

func worker(held bool) {
	if !held {
		mu.Lock()
	}
	mu.Unlock()
}

func again() {
	mu.Lock()
	mu.Lock()
	mu.Unlock()
}
`

// handoffLockCases have a goroutine that possibly releases the lock of its starter.
var handoffLockCases = []pathCase{
	{name: "handoffgo", code: worker + `
func demo() {
	mu.Lock()
	go worker(true)
	mu.Lock()
	mu.Unlock()
}
`},
	{name: "handoffliteral", code: worker + `
func demo() {
	mu.Lock()
	go func() { worker(true) }()
	mu.Lock()
	mu.Unlock()
}
`},
	{name: "handoffdefer", code: worker + `
func demo() {
	mu.Lock()
	go func() {
		defer worker(true)
		println("works")
	}()
	mu.Lock()
	mu.Unlock()
}
`},
	{name: "handoffwrapped", code: worker + `
func run() { worker(true) }

func demo() {
	mu.Lock()
	go run()
	mu.Lock()
	mu.Unlock()
}
`},
	{name: "handoffcallback", code: worker + `
func run(f func()) { f() }

func demo() {
	mu.Lock()
	go run(func() { worker(true) })
	mu.Lock()
	mu.Unlock()
}
`},
	{name: "handoffcallbackfunc", code: worker + `
func run(f func(bool)) { f(true) }

func demo() {
	mu.Lock()
	go run(worker)
	mu.Lock()
	mu.Unlock()
}
`},
	{name: "handoffvalue", code: worker + `
func demo() {
	f := worker
	if len(os.Args) > 100 {
		f = func(bool) {}
	}
	mu.Lock()
	go f(true)
	mu.Lock()
	mu.Unlock()
}
`},
	{name: "handofftimer", code: worker + `
func demo() {
	mu.Lock()
	time.AfterFunc(time.Millisecond, func() { worker(true) })
	mu.Lock()
	mu.Unlock()
}
`},
	{name: "handoffgroup", code: worker + `
func demo() {
	var wg sync.WaitGroup
	mu.Lock()
	wg.Go(func() { worker(true) })
	mu.Lock()
	mu.Unlock()
	wg.Wait()
}
`},
	{name: "handoffinterface", code: worker + `
type job struct{}

func (job) do() { worker(true) }

func demo() {
	var j interface{ do() } = job{}
	mu.Lock()
	go j.do()
	mu.Lock()
	mu.Unlock()
}
`},
	{name: "handofffield", code: `
type store struct {
	mu sync.Mutex
	n  int
}

func (s *store) step(held bool) {
	if !held {
		s.mu.Lock()
	}
	s.n++
	s.mu.Unlock()
}

func demo() {
	s := new(store)
	s.mu.Lock()
	go s.step(true)
	s.mu.Lock()
	s.mu.Unlock()
}
`},
	{name: "handofftimermethod", code: `
type store struct {
	mu   sync.Mutex
	held bool
}

func (s *store) step() {
	if !s.held {
		s.mu.Lock()
	}
	s.mu.Unlock()
}

func demo() {
	s := &store{held: true}
	s.mu.Lock()
	time.AfterFunc(time.Millisecond, s.step)
	s.mu.Lock()
	s.mu.Unlock()
}
`},
	// The helper runs only in the goroutine of its caller.
	{name: "nohandoff", rule: report.RuleSelfDeadlock, shows: "deadlock", code: worker + `
func demo() {
	mu.Lock()
	worker(true)
	again()
}
`},
	{name: "nohandoffliteral", rule: report.RuleSelfDeadlock, shows: "deadlock", code: worker + `
func demo() {
	mu.Lock()
	func() { worker(true) }()
	again()
}
`},
	{name: "nohandoffcallback", rule: report.RuleSelfDeadlock, shows: "deadlock", code: worker + `
func run(f func()) { f() }

func demo() {
	mu.Lock()
	run(func() { worker(true) })
	again()
}
`},
	// The goroutine takes the lock itself before it calls the helper.
	{name: "nohandoffheld", rule: report.RuleSelfDeadlock, shows: "deadlock", code: worker + `
func work() {
	mu.Lock()
	worker(true)
}

func demo() {
	go work()
	again()
}
`},
	{name: "nohandoffheldliteral", rule: report.RuleSelfDeadlock, shows: "deadlock", code: worker + `
func demo() {
	go func() {
		mu.Lock()
		defer worker(true)
		println("works")
	}()
	again()
}
`},
	// The summary of tidy is doubtful because of the lock in the list, but tidy always takes the lock first.
	{name: "nohandofftakesfirst", rule: report.RuleSelfDeadlock, shows: "deadlock", code: worker + `
func size() {
	mu.Lock()
	defer mu.Unlock()
	println("size")
}

func tidy(locks []sync.Locker, all bool) {
	mu.Lock()
	defer mu.Unlock()
	if all {
		locks[0].Unlock()
		size()
	}
}

func demo() {
	go tidy(nil, false)
	again()
}
`},
}

// TestHandoffLocks checks that the second lock has no finding if a goroutine releases the first one.
func TestHandoffLocks(t *testing.T) {
	t.Parallel()
	checkPaths(t, handoffLockCases)
}
