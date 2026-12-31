package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// registry has a lock whose methods return the function that releases it.
const registry = `
type registry struct {
	all   sync.RWMutex
	names [4]sync.Mutex
	n     int
}

func (g *registry) lockName(i int) (unlock func()) {
	g.all.RLock()
	g.names[i].Lock()
	return func() {
		g.names[i].Unlock()
		g.all.RUnlock()
	}
}

func (g *registry) lockAll() (unlock func()) {
	g.all.Lock()
	return g.all.Unlock
}

type server struct {
	files registry
	done  sync.WaitGroup
}

type request struct{ server *server }

var shared = &request{&server{}}
`

// counter has the same with one lock, and a function with a deadlock.
const counter = `
type counter struct {
	mu sync.Mutex
	n  int
}

var count counter

func (c *counter) lock() func() {
	c.mu.Lock()
	return c.mu.Unlock
}

func again() {
	count.mu.Lock()
	count.mu.Lock()
	count.n++
}
`

// pair has two locks.
const pair = `
type pair struct {
	first, second sync.Mutex
	n             int
}

var both pair
`

// releaseFuncCases call a function that releases a lock. The function is the result of the call that takes the lock.
var releaseFuncCases = []pathCase{
	{name: "releasecaptured", code: `
func demo() { change(shared, 3) }

func change(r *request, i int) {
	g := &r.server.files
	unlock := g.lockName(i)
	defer func() { unlock() }()
	if i > 2 {
		unlock()
		unlock = g.lockAll()
	}
	g.n++
}
` + registry},
	// The variable gets its function in one of two branches.
	{name: "releasebranch", code: `
func demo() { change(shared, 1) }

func change(r *request, i int) {
	g := &r.server.files
	var unlock func()
	if i > 2 {
		unlock = g.lockAll()
	} else {
		unlock = g.lockName(i)
	}
	g.n++
	unlock()
	unlock = g.lockAll()
	g.n++
	unlock()
}
` + registry},
	{name: "releaseliteral", code: `
func demo() { change(shared) }

func change(r *request) {
	unlock := r.server.files.lockAll()
	release := func() { unlock() }
	release()
	r.server.files.all.Lock()
	r.server.files.n++
	r.server.files.all.Unlock()
}
` + registry},
	{name: "releasefield", code: `
type change struct{ end func() }

func (g *registry) begin() *change {
	g.all.Lock()
	return &change{g.all.Unlock}
}

func demo() { twice(shared) }

func twice(r *request) {
	c := r.server.files.begin()
	r.server.files.n++
	c.end()
	c = r.server.files.begin()
	r.server.files.n++
	c.end()
}
` + registry},
	// The goroutine can take the lock, because the function releases it before it waits.
	{name: "releasewait", code: `
func demo() { wait(shared) }

func wait(r *request) {
	unlock := r.server.files.lockAll()
	release := func() { unlock() }
	r.server.done.Add(1)
	go func() {
		defer r.server.done.Done()
		r.server.files.all.Lock()
		r.server.files.n++
		r.server.files.all.Unlock()
	}()
	release()
	r.server.done.Wait()
}
` + registry},
	// No call releases the lock before the second one.
	{name: "releaselate", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
func demo() { change(shared, 3) }

func change(r *request, i int) {
	unlock := r.server.files.lockAll()
	r.server.files.n++
	if i > 2 {
		unlock = r.server.files.lockAll()
		r.server.files.n++
	}
	unlock()
}
` + registry},
	// The function between the two locks releases nothing.
	{name: "releasenothing", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
func demo() { change(shared, 3, func() {}) }

func change(r *request, i int, note func()) {
	unlock := r.server.files.lockAll()
	r.server.files.n++
	if i > 2 {
		note()
		unlock = r.server.files.lockAll()
		r.server.files.n++
	}
	unlock()
}
` + registry},
	// A literal releases the lock for its own function, and thus does not hide the deadlock in a different function.
	{name: "releasedefer", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
func demo() { add(); again() }

func add() {
	unlock := count.lock()
	defer func() { unlock() }()
	count.n++
}
` + counter},
	// The same with a call of the literal.
	{name: "releasecall", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
func demo() { add(); again() }

func add() {
	unlock := count.lock()
	release := func() { unlock() }
	count.n++
	release()
}
` + counter},
	// The same with a literal in a variable that a different literal calls.
	{name: "releasenested", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
func demo() { add(); again() }

func add() {
	unlock := count.lock()
	release := func() { unlock() }
	defer func() { release() }()
	count.n++
}
` + counter},
	// The same with a direct call of Unlock.
	{name: "releasedirect", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
func demo() { add(); again() }

func add() {
	count.mu.Lock()
	defer func() { count.mu.Unlock() }()
	count.n++
}
` + counter},
	// The deferred literal runs only after the second lock.
	{name: "releaseafter", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
func demo() { change(shared) }

func change(r *request) {
	unlock := r.server.files.lockAll()
	defer func() { unlock() }()
	r.server.files.n++
	r.server.files.all.Lock()
	r.server.files.n++
}
` + registry},
	// The function that comes with a different lock releases nothing.
	{name: "releaseother", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
var other sync.Mutex

func begin() func() {
	other.Lock()
	return func() {}
}

func demo() {
	count.mu.Lock()
	end := begin()
	end()
	count.mu.Lock()
	count.n++
}
` + counter},
	// A goroutine releases the lock: the second lock waits only for it.
	{name: "releasehandoff", code: `
func demo() {
	unlock := count.lock()
	go func() { unlock() }()
	count.mu.Lock()
	count.n++
	count.mu.Unlock()
}
` + counter},
	// The function that the caller supplies releases a different lock than the function that the code shows.
	{name: "releasemixed", code: `
func demo() { change(&both, false, func() func() { return both.second.Unlock }) }

func change(p *pair, c bool, ext func() func()) {
	p.second.Lock()
	unlock := p.lock(c, ext)
	unlock()
	if !c {
		p.second.Lock()
		p.n++
		p.second.Unlock()
	}
}

func (p *pair) lock(c bool, ext func() func()) func() {
	p.first.Lock()
	if c {
		return func() { p.first.Unlock() }
	}
	return ext()
}
` + pair},
	// The same if a helper without a lock selects the function.
	{name: "releasemixedhelper", code: `
func demo() { change(&both, false, func() func() { return both.second.Unlock }) }

func change(p *pair, c bool, ext func() func()) {
	p.second.Lock()
	unlock := p.lock(c, ext)
	unlock()
	if !c {
		p.second.Lock()
		p.n++
		p.second.Unlock()
	}
}

func (p *pair) lock(c bool, ext func() func()) func() {
	p.first.Lock()
	return p.end(c, ext)
}

func (p *pair) end(c bool, ext func() func()) func() {
	if c {
		return func() { p.first.Unlock() }
	}
	return ext()
}
` + pair},
	// No call takes a lock and gives the function: the function possibly releases the first lock, and possibly not.
	{name: "releasemixedend", code: `
func demo() {
	change(&both, true, nil)
	change(&both, false, func() func() { return both.first.Unlock })
}

func change(p *pair, c bool, ext func() func()) {
	p.first.Lock()
	end := p.end(c, ext)
	end()
	p.first.Lock()
	p.n++
	p.first.Unlock()
}

func (p *pair) end(c bool, ext func() func()) func() {
	if c {
		return func() { p.first.Unlock() }
	}
	return ext()
}
` + pair},
}

func TestReleaseFuncs(t *testing.T) {
	t.Parallel()
	checkPaths(t, releaseFuncCases)
}
