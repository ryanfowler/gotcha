package prooftest

import "github.com/ryanfowler/gotcha/internal/report"

// firstCases are servers in which an order excludes the bad run: a flag stops the writers, or only the first run gets to the code. Each
// of them has look-alikes without this order. A race without a rule is one that gotcha does
// not prove.
var firstCases = []proofCase{
	{name: "finalflag", code: account + `
func (a *account) add(w http.ResponseWriter, r *http.Request) { a.mu.Lock(); defer a.mu.Unlock(); if !a.closed { a.sum++ } }
` + closeAccount},
	{name: "finalflagunread", rule: report.RuleProtectedData, shows: "race", code: account + `
func (a *account) add(w http.ResponseWriter, r *http.Request) { a.mu.Lock(); defer a.mu.Unlock(); a.sum++ }
` + closeAccount},
	{name: "finalflagcleared", shows: "race", code: account + `
func (a *account) add(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.closed {
		a.sum++
	}
	a.closed = false
}
` + closeAccount},

	// A read after the release of the lock, if the field had no value before.
	{name: "readifzero", rule: report.RuleUnlockedFieldAccess, shows: "race", code: box + `
func (b *box) set(w http.ResponseWriter, r *http.Request) { b.mu.Lock(); defer b.mu.Unlock(); b.n = len(r.URL.RawQuery) }
`},
	// Each write needs a value, so a field without a value does not change.
	{name: "readiflast", code: box + `
func (b *box) set(w http.ResponseWriter, r *http.Request) { b.mu.Lock(); defer b.mu.Unlock(); if b.n != 0 { b.n = 0 } }
`},

	{name: "firstonce", code: engine + `
func (e *engine) serve(w http.ResponseWriter, r *http.Request) { e.once.Do(func() { e.start() }) }
`},
	{name: "firstoncemethod", code: engine + `
func (e *engine) serve(w http.ResponseWriter, r *http.Request) { e.once.Do(e.start) }
`},
	{name: "firstonceeach", shows: "race", code: engine + `
func (e *engine) serve(w http.ResponseWriter, r *http.Request) { var once sync.Once; once.Do(func() { e.start() }) }
`},
	{name: "firstonceafter", rule: report.RuleRequestRace, shows: "race", code: engine + `
func (e *engine) serve(w http.ResponseWriter, r *http.Request) { e.once.Do(func() {}); e.start() }
`},
	{name: "firstfield", code: engine + `
func (e *engine) serve(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	if e.done != nil {
		e.mu.Unlock()
		return
	}
	e.done = make(chan bool)
	e.mu.Unlock()
	e.start()
}
`},
	{name: "firstfieldcleared", shows: "race", code: engine + `
func (e *engine) serve(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	if e.done != nil {
		e.done = nil
		e.mu.Unlock()
		return
	}
	e.done = make(chan bool)
	e.mu.Unlock()
	e.start()
}
`},
	{name: "firstfieldunlocked", rule: report.RuleRequestRace, shows: "race", code: engine + `
func (e *engine) serve(w http.ResponseWriter, r *http.Request) {
	if e.done != nil && e.starts > 1000 {
		return
	}
	e.done = make(chan bool)
	e.start()
}
`},
}

const account = `
type account struct {
	mu     sync.Mutex
	closed bool
	sum    int
}

func routes() []string {
	a := &account{}
	http.HandleFunc("/add", a.add)
	http.HandleFunc("/get", a.get)
	http.HandleFunc("/close", a.close)
	return []string{"/add", "/get", "/close"}
}

func (a *account) get(w http.ResponseWriter, r *http.Request) { a.mu.Lock(); defer a.mu.Unlock(); _ = a.sum }
`

const closeAccount = `
func (a *account) close(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.closed = true
	a.mu.Unlock()
	_ = a.sum
}
`

const engine = `
type engine struct {
	mu     sync.Mutex
	once   sync.Once
	done   chan bool
	starts int
}

func routes() []string {
	http.HandleFunc("/", (&engine{}).serve)
	return []string{"/"}
}

func (e *engine) start() { e.starts++ }
`

// box has a handler that reads n again after the release of the lock, if n is zero. The handler set is missing.
const box = `
type box struct {
	mu sync.Mutex
	n  int
}

func routes() []string {
	b := &box{n: 1}
	http.HandleFunc("/get", b.get)
	http.HandleFunc("/set", b.set)
	return []string{"/get", "/set"}
}

func (b *box) get(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	if b.n == 0 {
		b.mu.Unlock()
		println(b.n)
		return
	}
	b.mu.Unlock()
}
`
