package prooftest

import "github.com/ryanfowler/gotcha/internal/report"

// startCases are servers in which each request starts a goroutine that changes s.n. The lock and the waits of the request can put the
// goroutines of two requests in an order, and there is no proof then. Some races look the same to gotcha: the names of two objects are
// equal, or the signal comes too early. The other races have a proof: the wait is for something else, or it comes too late.
var startCases = []proofCase{
	// The request holds a lock until the goroutine ends.
	{name: "startjoin", rule: report.RuleRequestRace, code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.group.Add(1)
	go s.work(&s.group)
	s.group.Wait()
	s.mu.Unlock()
}
`},
	{name: "startjoinchannel", rule: report.RuleRequestRace, code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	errs := make(chan error, 1)
	go func() { s.n++; errs <- nil }()
	if err := <-errs; err != nil {
		return
	}
}
`},
	{name: "startjoinhelper", rule: report.RuleRequestRace, code: starter + `
func (s *server) wait() { s.group.Wait() }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.group.Add(1)
	go s.work(&s.group)
	s.other.Lock()
	s.other.Unlock()
	s.wait()
	s.mu.Unlock()
}
`},
	{name: "startjoindeferred", rule: report.RuleRequestRace, code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.group.Wait()
	s.group.Add(1)
	go s.work(&s.group)
}
`},
	{name: "startjoingroup", rule: report.RuleRequestRace, code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var group sync.WaitGroup
	group.Go(func() { s.n++ })
	group.Wait()
}
`},
	{name: "startjoinstored", rule: report.RuleRequestRace, code: starter + `
func (s *server) finish() { s.n++; close(s.done) }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	done := make(chan bool)
	s.done = done
	go s.finish()
	<-done
}
`},
	{name: "startjoinreader", rule: report.RuleRequestRace, code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.group.Add(1)
	go s.work(&s.group)
	s.group.Wait()
	s.mu.Unlock()
	s.mu.Lock()
	_ = s.n
	s.mu.Unlock()
}
`},
	{name: "startlocked", rule: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.group.Add(1)
	go s.work(&s.group)
	s.mu.Unlock()
}
`},
	{name: "startjoinlate", rule: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	var group sync.WaitGroup
	s.mu.Lock()
	group.Add(1)
	go s.work(&group)
	s.mu.Unlock()
	group.Wait()
}
`},
	{name: "startjoinother", rule: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.group.Add(1)
	go s.work(&s.group)
	s.second.Wait()
}
`},
	{name: "startjoinread", doubt: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.readers.RLock()
	defer s.readers.RUnlock()
	var group sync.WaitGroup
	group.Add(1)
	go s.work(&group)
	group.Wait()
}
`},
	{name: "startjoinown", rule: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) run() {
	done := make(chan bool)
	go func() { close(done) }()
	<-done
}

func (s *server) both() { s.run(); s.n++ }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	go s.both()
	s.run()
	s.mu.Unlock()
}
`},
	{name: "startjoinreturn", doubt: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	done := make(chan bool)
	go func() { s.n++; close(done) }()
	if s.count++; s.count%2 == 0 {
		return
	}
	<-done
}
`},
	{name: "startjointimeout", doubt: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	done := make(chan bool)
	go func() { s.n++; close(done) }()
	select {
	case <-done:
	case <-time.After(time.Nanosecond):
	}
}
`},

	{name: "startjoinnew", rule: report.RuleRequestRace, code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &pool{}
	p.group.Add(1)
	go func() { s.n++; p.group.Done() }()
	p.group.Wait()
}
`},
	{name: "startjoinnewargument", rule: report.RuleRequestRace, code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &pool{}
	p.group.Add(1)
	go s.work(&p.group)
	p.group.Wait()
}
`},
	{name: "startjoinnewother", rule: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var one, two pool
	one.group.Add(1)
	two.group.Add(1)
	go one.group.Done()
	go s.work(&two.group)
	one.group.Wait()
}
`},

	// The lock or the signal comes too early.
	{name: "startearlydone", doubt: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.group.Add(1)
	go func() { s.group.Done(); s.n++ }()
	s.group.Wait()
}
`},
	{name: "startearlyunlock", doubt: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	go func() { s.mu.Unlock(); s.n++ }()
}
`},
	{name: "startearlydefer", doubt: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	var group sync.WaitGroup
	s.mu.Lock()
	defer group.Wait()
	defer s.mu.Unlock()
	group.Add(1)
	go s.work(&group)
}
`},
	{name: "startearlyhelper", doubt: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) unlock() { s.mu.Unlock() }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	var group sync.WaitGroup
	s.mu.Lock()
	group.Add(1)
	go s.work(&group)
	s.unlock()
	group.Wait()
}
`},

	// The lock or the group of each request is a new object, or one of two objects.
	{name: "startnewlock", rule: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) { p := &pool{}; p.mu.Lock(); go p.free(s) }
`},
	{name: "startnewjoin", doubt: report.RuleRequestRace, shows: "race", code: starter + `
func (p *pool) run(s *server) {
	p.mu.Lock()
	p.group.Add(1)
	go s.work(&p.group)
	p.group.Wait()
	p.mu.Unlock()
}

func (s *server) serve(w http.ResponseWriter, r *http.Request) { p := &pool{}; p.run(s) }
`},
	{name: "startnewhandover", doubt: report.RuleRequestRace, shows: "race", code: starter + `
func (p *pool) run(s *server) { p.mu.Lock(); go p.free(s) }

func (s *server) serve(w http.ResponseWriter, r *http.Request) { p := &pool{}; p.run(s) }
`},
	{name: "startnewlast", doubt: report.RuleRequestRace, shows: "race", code: starter + `
func (p *pool) run(s *server) { p.group.Wait(); p.group.Add(1); go s.work(&p.group) }

func (s *server) serve(w http.ResponseWriter, r *http.Request) { p := &pool{}; p.run(s); p.run(s) }
`},
	{name: "starttwolocks", doubt: report.RuleRequestRace, shows: "race", code: starter + `
var pools [2]pool

func (p *pool) run(s *server) { p.mu.Lock(); go p.free(s) }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	pools[time.Now().UnixNano()/1000%2].run(s)
}
`},

	// The goroutine releases the lock.
	{name: "starthandover", rule: report.RuleRequestRace, code: starter + `
func (s *server) free() { s.mu.Unlock() }

func (s *server) both() { defer s.free(); s.n++ }

func (s *server) serve(w http.ResponseWriter, r *http.Request) { s.mu.Lock(); go s.both() }
`},
	{name: "starthandovertry", rule: report.RuleRequestRace, code: starter + `
func (s *server) both() { defer s.mu.Unlock(); s.n++ }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	if s.mu.TryLock() {
		go s.both()
	}
}
`},
	{name: "starthandovernone", rule: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) both() { s.n++; s.mu.Lock(); s.count++; s.mu.Unlock() }

func (s *server) serve(w http.ResponseWriter, r *http.Request) { s.mu.Lock(); go s.both(); s.mu.Unlock() }
`},

	// The request waits for the goroutine of the last request, or for a slot.
	{name: "startlast", rule: report.RuleRequestRace, code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.group.Wait()
	s.group.Add(1)
	go s.work(&s.group)
	s.mu.Unlock()
}
`},
	{name: "startlastchannel", rule: report.RuleRequestRace, code: starter + `
func (s *server) finishes(done chan bool) { s.n++; close(done) }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done != nil {
		<-s.done
	}
	s.done = make(chan bool)
	go s.finishes(s.done)
}
`},
	{name: "startslot", rule: report.RuleRequestRace, code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.slot <- true
	go func() {
		defer func() { <-s.slot }()
		s.n++
	}()
}
`},
	{name: "startslottwo", rule: report.RuleRequestRace, code: starter + `
func (s *server) up()   { s.n++; <-s.slot }
func (s *server) down() { s.n--; <-s.slot }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.slot <- true
	if r.Method == "GET" {
		go s.up()
	} else {
		go s.down()
	}
}
`},
	{name: "startslots", rule: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.slots <- true
	go func() {
		defer func() { <-s.slots }()
		s.n++
	}()
}
`},
	{name: "startlastother", rule: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.second.Wait()
	s.group.Add(1)
	go s.work(&s.group)
	s.mu.Unlock()
}
`},
	{name: "startready", rule: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	<-s.ready
	s.group.Add(1)
	go s.work(&s.group)
}
`},
	{name: "startlastobject", doubt: report.RuleRequestRace, shows: "race", code: starter + `
type job struct{ group sync.WaitGroup }

var jobs = []*job{{}, {}}

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	jobs[0].group.Wait()
	jobs[1].group.Add(1)
	go s.work(&jobs[1].group)
	s.mu.Unlock()
}
`},
	{name: "startlastsender", doubt: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) tell() { s.events <- true }

func (s *server) both() { s.n++; s.events <- true }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	go s.tell()
	<-s.events
	go s.both()
	s.mu.Unlock()
}
`},
	{name: "startlastsome", doubt: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.count++; s.count%2 == 0 {
		s.group.Wait()
	}
	s.group.Add(1)
	go s.work(&s.group)
	s.mu.Unlock()
}
`},

	// gotcha cannot follow the call that makes the signal. Without a wait for it, the race has a proof.
	{name: "startlocker", rule: report.RuleRequestRace, code: starter + `
var locker sync.Locker = &sync.Mutex{}

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	locker.Lock()
	go func() { defer locker.Unlock(); s.n++ }()
}
`},
	{name: "startlockerfree", rule: report.RuleRequestRace, shows: "race", code: starter + `
var locker sync.Locker = &sync.Mutex{}

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	locker.Lock()
	locker.Unlock()
	go func() { s.n++ }()
}
`},
	{name: "startlockerjoin", rule: report.RuleRequestRace, code: starter + `
var locker sync.Locker = &sync.Mutex{}

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	locker.Lock()
	defer locker.Unlock()
	s.group.Add(1)
	go s.work(&s.group)
	s.group.Wait()
}
`},
	{name: "startfunction", rule: report.RuleRequestRace, code: starter + `
var signal func()

func init() { signal = func() { last <- true } }

var last = make(chan bool, 1)

func init() { last <- true }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	<-last
	go func() { s.n++; signal() }()
	s.mu.Unlock()
}
`},
	{name: "startfunctionfree", rule: report.RuleRequestRace, shows: "race", code: starter + `
var signal func()

func init() { signal = func() {} }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	go func() { s.n++; signal() }()
	s.mu.Unlock()
}
`},
	{name: "startgeneric", rule: report.RuleRequestRace, code: starter + `
type queue[T any] struct{ ch chan T }

func (q queue[T]) put(v T) { q.ch <- v }

func put[T any](ch chan<- T, v T) { ch <- v }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.slot <- true
	go func() { s.n++; take(s.slot) }()
}

func take[T any](ch <-chan T) { <-ch }
`},
	{name: "startgenericfield", rule: report.RuleRequestRace, code: starter + `
type queue[T any] struct{ ch chan T }

func (q queue[T]) put(v T) { q.ch <- v }

func put[T any](ch chan<- T, v T) { ch <- v }

var last = queue[bool]{make(chan bool, 1)}

func init() { last.put(true) }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	<-last.ch
	go func() { s.n++; last.put(true) }()
	s.mu.Unlock()
}
`},
	{name: "startgenericfree", rule: report.RuleRequestRace, shows: "race", code: starter + `
type queue[T any] struct{ ch chan T }

func (q queue[T]) put(v T) { q.ch <- v }

func put[T any](ch chan<- T, v T) { ch <- v }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	go func() { s.n++; put(s.events, true) }()
	s.mu.Unlock()
}
`},
	{name: "startcancel", rule: report.RuleRequestRace, code: starter + `
var last = context.Background()

func init() {
	ctx, cancel := context.WithCancel(last)
	cancel()
	last = ctx
}

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	<-last.Done()
	ctx, cancel := context.WithCancel(context.Background())
	last = ctx
	go func() { s.n++; cancel() }()
	s.mu.Unlock()
}
`},
	{name: "startcancelfree", rule: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, cancel := context.WithCancel(context.Background())
	go func() { s.n++; cancel() }()
}
`},
	{name: "startmethodvalue", rule: report.RuleRequestRace, code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.group.Add(1)
	go func() { s.n++; time.AfterFunc(0, s.group.Done) }()
	s.group.Wait()
}
`},
	{name: "startinterface", rule: report.RuleRequestRace, code: starter + `
type semaphore interface {
	Acquire()
	Release()
}

type slots chan bool

func (s slots) Acquire() { s <- true }

func (s slots) Release() { <-s }

var limit semaphore = make(slots, 1)

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	limit.Acquire()
	go func() { s.n++; limit.Release() }()
}
`},
	// The request itself calls a function that waits, and the search cannot follow it.
	{name: "startwaitfunction", rule: report.RuleRequestRace, code: starter + `
var all sync.WaitGroup

var wait = func() { all.Wait() }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all.Add(1)
	go s.work(&all)
	wait()
}
`},
	{name: "starttokenfunction", rule: report.RuleRequestRace, code: starter + `
var token = make(chan bool, 1)

var acquire = func() { token <- true }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	acquire()
	go func() { s.n++; <-token }()
}
`},
	{name: "startwaitfree", rule: report.RuleRequestRace, shows: "race", code: starter + `
var name = func() string { return "a" }

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	name()
	go func() { s.n++ }()
}
`},
	{name: "startwriter", rule: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	r.Body.Close()
	w.Write([]byte(r.FormValue("name")))
	s.group.Add(1)
	go s.work(&s.group)
}
`},
	{name: "startsleep", rule: report.RuleRequestRace, shows: "race", code: starter + `
func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.group.Wait()
	go func() { s.n++; time.Sleep(1) }()
}
`},

	// One goroutine runs all the tasks.
	{name: "starttasks", rule: report.RuleRequestRace, code: starter + `
type task struct{ run func() }

var tasks = make(chan task)

func init() {
	go func() {
		for t := range tasks {
			t.run()
		}
	}()
}

func (s *server) up() { s.n++ }

func post(run func()) { tasks <- task{run} }

func (s *server) serve(w http.ResponseWriter, r *http.Request) { post(s.up) }
`},
	{name: "starttasksgo", doubt: report.RuleRequestRace, shows: "race", code: starter + `
type task struct{ run func() }

var tasks = make(chan task)

func init() {
	go func() {
		for t := range tasks {
			go t.run()
		}
	}()
}

func (s *server) up() { s.n++ }

func post(run func()) { tasks <- task{run} }

func (s *server) serve(w http.ResponseWriter, r *http.Request) { post(s.up) }
`},
}

const starter = `
type server struct {
	mu, other     sync.Mutex
	readers       sync.RWMutex
	group, second sync.WaitGroup
	done, ready   chan bool
	slot, slots   chan bool
	events        chan bool
	n, count      int
}

type pool struct {
	mu    sync.Mutex
	group sync.WaitGroup
}

func (p *pool) free(s *server) { s.n++; p.mu.Unlock() }

func routes() []string {
	s := &server{ready: make(chan bool), slot: make(chan bool, 1), slots: make(chan bool, 10), events: make(chan bool, 100000)}
	close(s.ready)
	http.HandleFunc("/", s.serve)
	return []string{"/"}
}

func (s *server) work(group *sync.WaitGroup) { defer group.Done(); s.n++ }
`
