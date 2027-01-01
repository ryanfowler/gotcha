package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

const store = `
type store struct {
	mu     sync.Mutex
	once   sync.Once
	closed bool
	n      int
}

func try(f func()) {
	defer func() { recover() }()
	f()
}
`

// flush stops before it takes the lock if its argument is true.
const flush = store + `
func (s *store) flush(locked bool) {
	if locked {
		panic("the lock is held")
	}
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func (s *store) save(locked bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flush(locked)
}
`

const saveLater = `
func (s *store) saveLater(locked bool) {
	s.mu.Lock()
	defer s.flush(locked)
	s.n++
}
`

// flush calls a helper that stops if its argument is true.
const assert = store + `
func check(locked bool) {
	if locked {
		panic("the lock is held")
	}
}

func (s *store) flush(locked bool) {
	check(locked)
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func (s *store) save(locked bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flush(locked)
}
`

const flushOpen = store + `
func (s *store) flush() {
	if s.closed {
		panic("the store is closed")
	}
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}
`

// fill calls Do again, if the store is not closed.
const fill = store + `
func (s *store) fill() {
	if s.closed {
		panic("the store is closed")
	}
	s.once.Do(func() { s.n++ })
}
`

// stoppedCallCases have a function that locks a mutex again, or calls Do again, and that stops before this for some calls.
var stoppedCallCases = []pathCase{
	{name: "stopargument", code: flush + `
func demo() { try(func() { new(store).save(true) }) }
`},
	{name: "stopargumentfalse", rule: report.RuleSelfDeadlock, shows: "deadlock", code: flush + `
func demo() { new(store).save(false) }
`},
	{name: "stopargumentboth", rule: report.RuleSelfDeadlock, shows: "deadlock", code: flush + `
func demo() {
	try(func() { new(store).save(true) })
	new(store).save(false)
}
`},
	// The call with false has no lock.
	{name: "stopargumentfree", code: store + `
func (s *store) flush(locked bool) {
	if locked {
		panic("the lock is held")
	}
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func demo() {
	s := new(store)
	s.flush(false)
	try(func() { hold(s) })
}

func hold(s *store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flush(true)
}
`},
	{name: "stopargumentinner", code: store + `
func (s *store) flush(locked bool) {
	if locked {
		panic("the lock is held")
	}
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func (s *store) write(locked bool) { s.flush(locked) }

func demo() {
	s := new(store)
	s.write(false)
	try(func() { hold(s) })
}

func hold(s *store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.write(true)
}
`},
	{name: "stopargumentinnerfalse", rule: report.RuleSelfDeadlock, shows: "deadlock", code: store + `
func (s *store) flush(locked bool) {
	if locked {
		panic("the lock is held")
	}
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func (s *store) write(locked bool) { s.flush(locked) }

func demo() {
	s := new(store)
	try(func() { s.write(true) })
	hold(s)
}

func hold(s *store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.write(false)
}
`},
	// The function examines its argument only when it already waits.
	{name: "stoplater", rule: report.RuleSelfDeadlock, shows: "deadlock", code: store + `
func (s *store) flush(locked bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if locked {
		panic("the lock is held")
	}
	s.n++
}

func demo() {
	hold(new(store))
}

func hold(s *store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flush(true)
}
`},
	{name: "stopfatal", code: store + `
func (s *store) flush(locked bool) {
	if locked {
		log.Fatal("the lock is held")
	}
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func demo() {}

func Save() {
	hold(new(store))
}

func hold(s *store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flush(true)
}
`},
	{name: "stopexit", code: store + `
func (s *store) flush(locked bool) {
	if locked {
		os.Exit(1)
	}
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func demo() {}

func Save() {
	hold(new(store))
}

func hold(s *store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flush(true)
}
`},
	{name: "stopgoexit", code: store + `
func (s *store) flush(locked bool) {
	if locked {
		runtime.Goexit()
	}
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func demo() {}

func Save() {
	hold(new(store))
}

func hold(s *store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flush(true)
}
`},
	{name: "stoploop", code: store + `
func (s *store) flush(locked bool) {
	if locked {
		for {
			time.Sleep(time.Second)
		}
	}
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func demo() {}

func Save() {
	hold(new(store))
}

func hold(s *store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flush(true)
}
`},
	{name: "stopfatalfalse", rule: report.RuleSelfDeadlock, shows: "deadlock", code: store + `
func (s *store) flush(locked bool) {
	if locked {
		log.Fatal("the lock is held")
	}
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func demo() {
	hold(new(store))
}

func hold(s *store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flush(false)
}
`},
	// Go examines the argument of a deferred call at the defer statement.
	{name: "stopdeferred", code: flush + `
func demo() { try(func() { new(store).saveLater(true) }) }
` + saveLater},
	{name: "stopdeferredboth", rule: report.RuleSelfDeadlock, shows: "deadlock", code: flush + `
func demo() {
	try(func() { new(store).saveLater(true) })
	new(store).saveLater(false)
}
` + saveLater},
	// The state can change between the defer statement and the call.
	{name: "stopdeferredfield", rule: report.RuleSelfDeadlock, shows: "deadlock", code: flushOpen + `
func demo() { new(store).save() }

func (s *store) save() {
	s.mu.Lock()
	defer s.flush()
	s.n++
}

func (s *store) Close() { s.closed = true }
`},
	// A helper stops.
	{name: "stophelper", code: assert + `
func demo() { try(func() { new(store).save(true) }) }
`},
	{name: "stophelperfalse", rule: report.RuleSelfDeadlock, shows: "deadlock", code: assert + `
func demo() { new(store).save(false) }
`},
	{name: "stophelperboth", rule: report.RuleSelfDeadlock, shows: "deadlock", code: assert + `
func demo() {
	try(func() { new(store).save(true) })
	new(store).save(false)
}
`},
	{name: "stophelperunclear", rule: report.RuleSelfDeadlock, code: assert + `
func demo() { try(func() { new(store).close() }) }

func (s *store) close() {
	s.closed = true
	s.save(s.closed)
}
`},
	// The helper of the helper stops.
	{name: "stophelperinner", code: store + `
func check(locked bool) {
	if locked {
		panic("the lock is held")
	}
}

func checkAll(locked bool) { check(locked) }

func (s *store) flush(locked bool) {
	checkAll(locked)
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func (s *store) save() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flush(true)
}

func demo() { try(func() { new(store).save() }) }
`},
	// The helper can panic for a different reason.
	{name: "stophelperother", rule: report.RuleSelfDeadlock, shows: "deadlock", code: store + `
func (s *store) add(n int) {
	if n < 0 {
		panic("a negative number")
	}
	s.n += n
}

func (s *store) flush(names []string) {
	s.add(len(names))
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func (s *store) save(names []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flush(names)
}

func demo() { new(store).save(os.Args) }
`},
	// Other packages can also call the function, but this call stops.
	{name: "stopexported", code: store + `
func (s *store) Flush(locked bool) {
	if locked {
		panic("the lock is held")
	}
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func demo() { try(func() { Hold(new(store)) }) }

func Hold(s *store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Flush(true)
}
`},
	// The caller gives the argument to the function that holds the lock.
	{name: "stopoutside", rule: report.RuleSelfDeadlock, shows: "deadlock", code: flush + `
func demo() { new(store).Save(false) }

func (s *store) Save(locked bool) { s.save(locked) }
`},
	// A file is the reason to stop, and it can exist.
	{name: "stoperror", rule: report.RuleSelfDeadlock, shows: "deadlock", code: store + `
func (s *store) flush(name string) {
	if _, err := os.Stat(name); err != nil {
		panic(err)
	}
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func demo() { hold(new(store), ".") }

func hold(s *store, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flush(name)
}
`},
	// A field decides. The search does not know the value that the run stored before, so each result has an assumption.
	{name: "stopfield", rule: report.RuleSelfDeadlock, code: flushOpen + `
func demo() { try(func() { new(store).save() }) }

func (s *store) save() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.flush()
}
`},
	{name: "stopfieldopen", unproven: true, rule: report.RuleSelfDeadlock, shows: "deadlock", code: flushOpen + `
func demo() { new(store).save() }

func (s *store) save() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = false
	s.flush()
}
`},
	{name: "stoponce", rule: report.RuleSelfDeadlock, code: fill + `
func demo() { try(func() { new(store).start() }) }

func (s *store) start() {
	s.closed = true
	s.once.Do(s.fill)
}
`},
	{name: "stoponceopen", unproven: true, rule: report.RuleSelfDeadlock, shows: "deadlock", code: fill + `
func demo() { new(store).start() }

func (s *store) start() {
	s.closed = false
	s.once.Do(s.fill)
}
`},
	// No code closes the store before this.
	{name: "stoponceunset", rule: report.RuleSelfDeadlock, shows: "deadlock", code: fill + `
func demo() { new(store).start() }

func (s *store) start() { s.once.Do(s.fill) }

func (s *store) Close() { s.closed = true }
`},
	{name: "stopfieldunset", rule: report.RuleSelfDeadlock, shows: "deadlock", code: flushOpen + `
func demo() { new(store).save() }

func (s *store) save() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flush()
}

func (s *store) Close() { s.closed = true }
`},
	{name: "stoponcelocal", code: `
func demo() { try(func() { start(true) }) }

func try(f func()) {
	defer func() { recover() }()
	f()
}

func start(closed bool) {
	var once sync.Once
	once.Do(func() {
		if closed {
			panic("closed")
		}
		once.Do(func() { println("filled") })
	})
}
`},
}

// TestStoppedCalls checks that a deadlock in a called function has a proof only if this call gets to it.
func TestStoppedCalls(t *testing.T) {
	t.Parallel()
	checkPaths(t, stoppedCallCases)
}
