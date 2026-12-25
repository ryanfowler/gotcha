package races_test

import (
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestWorkerLifecycle tests worker startup and shutdown pairs:
// early launch before initialization vs init before launch, and cancellation
// request alone vs cancellation with a completed join.
func TestWorkerLifecycle(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"worker/worker.go": `package worker

import (
	"context"
	"sync"
)

type Worker struct {
	inst int
	data int
}

// 1. Early launch before initialization (positive) vs init before launch (negative).
func EarlyLaunchBeforeInit() *Worker {
	w := &Worker{}
	go w.readInst()
	w.inst = 42 // want "Worker.inst is written here and read"
	return w
}

func (w *Worker) readInst() int {
	return w.inst
}

func SafeInitBeforeLaunch() *Worker {
	w := &Worker{inst: 42}
	go w.readInst()
	return w
}

// 2. Cancellation request alone (positive) vs cancellation + join (negative).
func CancelWithoutJoin() {
	ctx, cancel := context.WithCancel(context.Background())
	w := &Worker{data: 1}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			default:
				_ = w.data
			}
		}
	}()
	cancel()
	w.data = 2 // want "w.data is written here and read"
}

func SafeCancelWithJoin() {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	w := &Worker{data: 1}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			default:
				_ = w.data
			}
		}
	}()
	cancel()
	wg.Wait()
	w.data = 2
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	analyzertest.Run(t, dir, diagOnly(a), "worker")
}

// TestWaitBeforeInnerStart checks a goroutine that waits, and then starts another
// goroutine that makes the access.
func TestWaitBeforeInnerStart(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

type prover struct {
	value *int
	out   int
	ready chan struct{}
	done  chan struct{}
}

func (p *prover) set()  { p.value = new(int); close(p.ready) }
func (p *prover) pass() { <-p.ready; close(p.done) }

func (p *prover) direct() {
	<-p.ready
	go func() { p.out = *p.value }()
}

// The signal goes through another goroutine.
func (p *prover) indirect() {
	<-p.done
	go func() { p.out = *p.value }()
}

func Direct() {
	p := &prover{ready: make(chan struct{})}
	go p.set()
	go p.direct()
}

func Indirect() {
	p := &prover{ready: make(chan struct{}), done: make(chan struct{})}
	go p.set()
	go p.pass()
	go p.indirect()
}

type early struct {
	value *int
	out   int
	ready chan struct{}
}

func (e *early) set() { e.value = new(int); close(e.ready) } // want "early.value is written"

// The wait comes after the start.
func (e *early) read() {
	go func() { e.out = *e.value }()
	<-e.ready
}

func Early() {
	e := &early{ready: make(chan struct{})}
	go e.set()
	go e.read()
}

type data struct {
	value *int
	out   int
}

// The wait is not for the goroutine that writes.
func Unrelated() {
	d := &data{}
	ready, other := make(chan struct{}), make(chan struct{})
	go func() {
		d.value = new(int) // want "d.value is written"
		close(ready)
	}()
	go func() { close(other) }()
	go func() {
		<-other
		go func() { d.out = *d.value }()
	}()
	<-ready
}

// The wait is not for the function that writes.
func UnrelatedStarter() {
	d := &data{}
	ready, other := make(chan struct{}), make(chan struct{})
	close(other)
	go func() {
		<-other
		go func() { d.out = *d.value }()
	}()
	d.value = new(int) // want "d.value is written"
	close(ready)
}

// The wait is for the function that writes.
func Starter() {
	d := &data{}
	ready := make(chan struct{})
	go func() {
		<-ready
		go func() { d.out = *d.value }()
	}()
	d.value = new(int)
	close(ready)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}

func TestRestartAndExclusiveDefer(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"restart/a.go": `package restart

import "time"

func run(int) error { return nil }

// The goroutine ends before the function starts it again.
func SafeRestart(stop chan struct{}) {
	var n int
	ended := make(chan error)
	start := func() {
		n++
		go func() { ended <- run(n) }()
	}
	start()
	var retry <-chan time.Time
	for {
		select {
		case <-ended:
			retry = time.After(time.Second)
		case <-retry:
			start()
		case <-stop:
			return
		}
	}
}

// Nothing tells that the last goroutine ended.
func BadRestart(stop chan struct{}, retry <-chan time.Time) {
	var n int
	start := func() {
		n++ // want "n is written here"
		go func() { _ = run(n) }()
	}
	start()
	for {
		select {
		case <-retry:
			start()
		case <-stop:
			return
		}
	}
}
`,
		"nogate/a.go": `package nogate

import "time"

func run(int) error { return nil }

// The receive does not delay the next start.
func Bad(stop chan struct{}, retry <-chan time.Time) {
	var n int
	ended := make(chan error)
	start := func() {
		n++ // want "n is written here"
		go func() { ended <- run(n) }()
	}
	start()
	for {
		select {
		case <-ended:
		case <-retry:
			start()
		case <-stop:
			return
		}
	}
}

// The flag tells that no goroutine runs.
func Safe(stop chan struct{}, retry <-chan time.Time) {
	var n int
	ended := make(chan error)
	running := true
	start := func() {
		n++
		go func() { ended <- run(n) }()
	}
	start()
	for {
		select {
		case <-ended:
			running = false
		case <-retry:
			if !running {
				running = true
				start()
			}
		case <-stop:
			return
		}
	}
}
`,
		"exclusive/a.go": `package exclusive

func Safe(ok bool) int {
	ch := make(chan int, 1)
	if ok {
		go func() {
			ch <- 1
			close(ch)
		}()
	} else {
		defer close(ch)
	}
	select {
	case n := <-ch:
		return n
	default:
	}
	return 0
}

func Bad(ok bool) int {
	ch := make(chan int, 1)
	if ok {
		defer close(ch) // want "ch is closed here"
	}
	go func() {
		ch <- 1
		close(ch)
	}()
	select {
	case n := <-ch:
		return n
	default:
	}
	return 0
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true, report.RuleCloseRace: true}})
	analyzertest.Run(t, dir, diagOnly(a), "restart", "nogate", "exclusive")
}

// TestSetBeforeStart checks a function that sets a pointer before it starts a
// goroutine, and only if the pointer is nil.
func TestSetBeforeStart(t *testing.T) {
	src := func(typ, guard, reset string) string {
		return `
type ` + typ + ` struct {
	conn *int
	id   int
}

func (t *` + typ + `) open() bool {
	t.conn = new(int)
	t.id = len(names)
	return t.id < 3
}

func (t *` + typ + `) pump() { println(*t.conn, t.id) }

func (t *` + typ + `) serve(in []int) {
	for _, n := range in {
		if n == 1 {
			` + guard + `
			if !t.open() {
				return
			}
			go t.pump()
		}
		` + reset + `
	}
}

func Serve` + typ + `(in []int) { (&` + typ + `{}).serve(in) }
`
	}
	bad := func(s string) string {
		s = strings.Replace(s, "t.conn = new(int)", "t.conn = new(int) // want \"t.conn is written\"", 1)
		return strings.Replace(s, "t.id = len(names)", "t.id = len(names) // want \"t.id is written\"", 1)
	}
	guard := "if t.conn != nil {\n\t\t\t\treturn\n\t\t\t}"
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": "package p\n\nvar names []string\n" +
			src("once", guard, "") +
			bad(src("again", "", "")) +
			bad(src("other", "if len(names) != 0 {\n\t\t\t\treturn\n\t\t\t}", "")) +
			// Other code can set the pointer to nil.
			bad(src("mayBeNil", guard, "")) + "func (t *mayBeNil) load() { t.conn = find() }\nfunc find() *int { return nil }\n" +
			bad(src("address", guard, "")) + "var kept **int\nfunc (t *address) keep() { kept = &t.conn }\n" +
			bad(src("whole", guard, "")) + "func (t *whole) clear() { *t = whole{} }\n" +
			src("dialed", guard, "") + "func (t *dialed) dial() {\n\tconn, err := dial()\n\tif err != nil {\n\t\treturn\n\t}\n\tif t.id > 1 {\n\t\tconn = wrap(conn)\n\t}\n\tt.conn = conn\n\tstop = func() { println(conn) }\n}\nvar stop func()\nfunc wrap(n *int) *int { m := *n; return &m }\nfunc dial() (*int, error) { return new(int), nil }\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}

// TestRunsOnce checks a flag that permits only one start of a goroutine.
func TestRunsOnce(t *testing.T) {
	src := func(name, vars, guard, more string) string {
		return `
type ` + name + ` struct{ id int }

func (t *` + name + `) run() {
	t.id = len(names)
	go func() { println(t.id) }()
}

type ` + name + `Flag struct{ started bool }

` + vars + `

func ` + name + `Serve(t *` + name + `, f *` + name + `Flag, in []*` + name + `Flag) {
	for _, n := range in {
		if n == nil {
			continue
		}
		` + guard + `
			t.run()
		}
	}
}

func Call` + name + `() { ` + name + `Serve(&` + name + `{}, &` + name + `Flag{}, nil) }
` + more
	}
	bad := func(s string) string {
		return strings.Replace(s, "t.id = len(names)", "t.id = len(names) // want \"t.id is written\"", 1)
	}
	field := "if !f.started {\n\t\t\tf.started = true"
	global := func(name string) string { return "if " + name + " == false {\n\t\t\t" + name + " = true" }
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": "package p\n\nvar names []string\n" +
			src("field", "", field, "") +
			src("global", "var isStart bool", global("isStart"), "") +
			bad(src("noflag", "", "if len(names) > 1 {", "")) +
			// The code sets no flag, or not the flag that it reads.
			bad(src("notSet", "", "if !f.started {", "")) +
			bad(src("setsOther", "var other bool", "if !f.started {\n\t\t\tother = true", "")) +
			bad(src("clears", "", field, "func (f *clearsFlag) stop() { f.started = false }\n")) +
			bad(src("clearsVar", "var isOpen bool", global("isOpen"), "func Stop() { isOpen = false }\n")) +
			bad(src("exported", "var IsOpen bool", global("IsOpen"), "")) +
			bad(src("address", "var isKept bool", global("isKept"), "var kept = &isKept\n")) +
			strings.Replace(src("local", "", field, ""), "for _, n", "f = &localFlag{}\n\tfor _, n", 1) +
			bad(strings.Replace(src("exportedField", "", strings.ReplaceAll(field, "started", "Started"), ""), "started bool", "Started bool", 1)) +
			// The call can panic before the code sets the flag.
			bad(strings.Replace(src("late", "", "if !f.started {", ""), "t.run()\n", "t.run()\n\t\t\tf.started = true\n", 1)) +
			// Each iteration has a different flag.
			bad(strings.Replace(src("fresh", "", field, ""), "if !f.", "f = &freshFlag{}\n\t\tif !f.", 1)) +
			bad(src("each", "", "if !n.started {\n\t\t\tn.started = true", "")) +
			// The flag permits one run, but the write is after the start in that run.
			`
type after struct{ id int }

var isAfter bool

func (t *after) run() {
	go func() { println(t.id) }()
	t.id = len(names) // want "t.id is written"
}

func After(in []int) {
	t := &after{}
	for range in {
		if !isAfter {
			isAfter = true
			t.run()
		}
	}
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}

// TestSetVariableBeforeStart checks a store to a local variable that runs only if the
// variable is nil. The variable is not nil after the start of the goroutines.
func TestSetVariableBeforeStart(t *testing.T) {
	src := func(name, set, reset, want string) string {
		return `
func ` + name + `(jobs, stored []int) (sum int) {
	var results chan int
	if len(jobs) > 0 {
		` + set + `
		for _, n := range jobs {
			go func() { results <- n }()
		}
	}
	` + reset + `
	if len(stored) > 0 {
		if results == nil {
			results = make(chan int, len(stored))` + want + `
		}
		for _, n := range stored {
			go func() { results <- n }()
		}
	}
	for range len(jobs) + len(stored) {
		sum += <-results
	}
	return sum
}
`
	}
	const want = " // want \"results is written\""
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": "package p\n\nfunc open() chan int { return nil }\n" + `
// Each iteration has a new variable, which is nil again.
func Remade(jobs []int, last *int) {
	for _, n := range jobs {
			var results chan int
			if n > 0 {
				results = make(chan int, 1)
				go func() { results <- *last }()
			}
			if results == nil {
				*last = n // want "last is written"
			}
	}
}
` +
			src("Once", "results = make(chan int, len(jobs))", "", "") +
			src("Reset", "results = make(chan int, len(jobs))", "if len(jobs) > 9 {\n\t\tresults = nil // want \"results is written\"\n\t}", "") +
			src("Unknown", "results = open()", "", want),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}

// TestStoppedTimer checks a timer that the code stops directly after the call that
// makes it. A later call of Reset starts it.
func TestStoppedTimer(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": `package p

import "time"

type client struct {
	limit time.Duration
	timer *time.Timer

	dial  func()
}

func (c *client) connect() {
	c.dial()
	c.timer.Reset(c.limit)
}

func Good(limit time.Duration, dial func()) *client {
	c := &client{limit: limit}
	c.timer = time.AfterFunc(c.limit, func() { c.connect() })
	c.timer.Stop()
	c.dial = dial
	return c
}

func BadOther(limit time.Duration, dial func(), other *time.Timer) *client {
	c := &client{limit: limit}
	c.timer = time.AfterFunc(c.limit, func() { c.connect() }) // want "c.timer is written"
	other.Stop()
	c.dial = dial // want "c.dial is written"
	return c
}

// BadSameField stops the timer in the same field of a different object.
func BadSameField(limit time.Duration, dial func(), other *client) *client {
	c := &client{limit: limit}
	c.timer = time.AfterFunc(c.limit, func() { c.connect() }) // want "c.timer is written"
	other.timer.Stop()
	c.dial = dial // want "c.dial is written"
	return c
}

// GoodLong stores the timer a long time before it fires.
func GoodLong(limit time.Duration) *client {
	c := &client{limit: limit, dial: func() {}}
	c.timer = time.AfterFunc(30*time.Minute, func() { c.connect() })
	return c
}

func BadShort(limit time.Duration) *client {
	c := &client{limit: limit, dial: func() {}}
	c.timer = time.AfterFunc(time.Millisecond, func() { c.connect() }) // want "c.timer is written"
	return c
}

func Bad(limit time.Duration, dial func()) *client {
	c := &client{limit: limit}
	c.timer = time.AfterFunc(c.limit, func() { c.connect() }) // want "c.timer is written"
	c.dial = dial // want "c.dial is written"
	return c
}
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}
