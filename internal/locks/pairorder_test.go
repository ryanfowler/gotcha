package locks_test

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestPairOrders checks two runs that take the locks of two objects in opposite orders. Each case changes one part of the code. A
// case without a finding has an event, a lock, or a condition that can separate the runs, or possibly has other objects.
func TestPairOrders(t *testing.T) {
	const want = ` // want "lock A.a is acquired while holding B.b, opposite to the order at a.go:\\d+ for the same two objects; the runs from a.go:\\d+ and a.go:\\d+ can cause a deadlock"`
	const code = `package PKG

import (
	"sync"
	"time"
)

var _ = time.Sleep

type A struct {
	a  sync.Mutex
	n  int
	in B
}

type B struct {
	b sync.RWMutex
	n int
}

type gate struct{ mu sync.Mutex }

func swap1(x *A, y *B) {
	x.a.Lock()
	defer x.a.Unlock()
	y.b.Lock()
	defer y.b.Unlock()
	x.n, y.n = y.n, x.n
}

func swap2(y *B, x *A) {
	y.b.Lock()
	defer y.b.Unlock()
	x.a.Lock() // here
	defer x.a.Unlock()
	x.n, y.n = y.n, x.n
}

func Start(x, x2 *A, y, y2 *B, g *gate, c chan int, wg *sync.WaitGroup, ok bool) {
	go swap1(x, y)
	go swap2(y, x)
}
`
	files := make(map[string]string)
	var names []string
	add := func(name string, report bool, changes ...string) {
		text := code
		for i := 0; i < len(changes); i += 2 {
			if !strings.Contains(text, changes[i]) {
				t.Fatalf("%s: no text %q", name, changes[i])
			}
			text = strings.ReplaceAll(text, changes[i], changes[i+1])
		}
		text = strings.Replace(text, "package PKG", "package "+name, 1)
		if report {
			text = strings.Replace(text, " // here", want, 1)
		}
		files[name+"/a.go"] = text
		names = append(names, name)
	}
	const first, second = "	go swap1(x, y)\n", "	go swap2(y, x)\n"
	const entry1, entry2 = "func swap1(x *A, y *B) {\n", "func swap2(y *B, x *A) {\n"

	add("direct", true)
	add("starts_reversed", true, first+second, second+first, " // here", "", "	y.b.Lock()\n	defer y.b.Unlock()\n	x.n",
		"	y.b.Lock() // want `lock B.b is acquired while holding A.a, opposite`\n	defer y.b.Unlock()\n	x.n")
	add("second_is_call", true, second, "	swap2(y, x)\n")
	add("second_inline", true, second, "	y.b.Lock()\n	x.a.Lock() // want `A.a is acquired while holding B.b`\n	x.a.Unlock()\n	y.b.Unlock()\n", " // here", "")
	add("literals", true, first, "	wg.Add(2)\n	go func() { defer wg.Done(); swap1(x, y) }()\n", second, "	go func() { defer wg.Done(); swap2(y, x) }()\n	wg.Wait()\n")
	add("group_go", true, first, "	wg.Go(func() { swap1(x, y) })\n", second, "	wg.Go(func() { swap2(y, x) })\n")
	// A caller holds a lock that the runs also take. They wait until it releases the lock, and can then block each other.
	add("caller_holds_lock", true, "func Start(", "func Call(l sync.Locker, x *A, y *B) {\n	l.Lock()\n	defer l.Unlock()\n	start(x, y)\n}\n\nfunc start(x *A, y *B) {\n"+first+second+"}\n\nfunc unused(",
		"ok bool) {\n"+first+second, "ok bool) {\n")
	add("local_objects", true, first, "	p, q := &A{}, &B{}\n	go swap1(p, q)\n", second, "	go swap2(q, p)\n")
	add("in_loop", true, first, "	for range 3 {\n	go swap1(x, y)\n", second, "	go swap2(y, x)\n	}\n")
	add("helper", true, "	x.a.Lock() // here\n	defer x.a.Unlock()\n", "	x.touch()\n",
		"type gate", "func (x *A) touch() {\n	x.a.Lock() // here\n	defer x.a.Unlock()\n}\n\ntype gate")
	add("sleep_between_locks", true, "	x.a.Lock() // here", "	time.Sleep(1)\n	x.a.Lock() // here")
	add("one_reader", true, "	y.b.Lock()\n	defer y.b.Unlock()\n	x.n", "	y.b.RLock()\n	defer y.b.RUnlock()\n	x.n")
	add("join_after_both", true, second, second+"	wg.Wait()\n	<-c\n")
	// The caller names the mutexes of two objects.
	add("mutexes", true, first, "	go both(&x.a, &x2.in.b)\n", second, "	go both2(&x2.in.b, &x.a)\n", " // here", "",
		"type gate", "func both(p *sync.Mutex, q *sync.RWMutex) { p.Lock(); q.Lock(); q.Unlock(); p.Unlock() }\n\n"+
			"func both2(q *sync.RWMutex, p *sync.Mutex) { q.Lock(); p.Lock(); p.Unlock(); q.Unlock() } // want `A.a is acquired while holding B.b`\n\ntype gate")

	// Other objects.
	add("other_first", false, second, "	go swap2(y, x2)\n")
	add("other_second", false, second, "	go swap2(y2, x)\n")
	add("same_order", false, second, first)
	add("only_one_run", false, second, "")
	add("new_object", false, second, "	x = &A{}\n	go swap2(y, x)\n")
	add("phi_object", false, second, "	if ok { x = x2 }\n	go swap2(y, x)\n")
	// Functions that no code starts together.
	add("separate_starts", false, second, "}\n\nfunc Other(x *A, y *B) {\n	go swap2(y, x)\n")
	// An order between the runs.
	add("sequential", false, first, "	swap1(x, y)\n")
	add("join_between", false, first, "	wg.Add(1)\n	go func() { defer wg.Done(); swap1(x, y) }()\n	wg.Wait()\n")
	add("receive_between", false, first, "	go func() { swap1(x, y); c <- 1 }()\n	<-c\n")
	add("unknown_call_between", false, second, "	wait()\n	go swap2(y, x)\n", "type gate", "var wait func()\n\ntype gate")
	add("sleep_between_starts", false, second, "	time.Sleep(1)\n	go swap2(y, x)\n")
	add("receive_in_run", false, first, "	go func() { swap1(x, y); close(c) }()\n", second, "	go func() { <-c; swap2(y, x) }()\n")
	add("receive_between_locks", false, "	x.a.Lock() // here", "	<-recv\n	x.a.Lock()", "type gate", "var recv chan int\n\ntype gate")
	add("semaphore", false, first, "	go func() { c <- 1; swap1(x, y); <-c }()\n", second, "	go func() { c <- 1; swap2(y, x); <-c }()\n")
	// A common lock.
	add("gate", false, first, "	go func() { g.mu.Lock(); defer g.mu.Unlock(); swap1(x, y) }()\n", second, "	go func() { g.mu.Lock(); defer g.mu.Unlock(); swap2(y, x) }()\n")
	add("gate_of_package", false, entry1, entry1+"	all.Lock()\n	defer all.Unlock()\n", entry2, entry2+"	all.Lock()\n	defer all.Unlock()\n",
		"type gate", "var all sync.Mutex\n\ntype gate")
	add("gate_as_interface", false, entry1, entry1+"	all.Lock()\n	defer all.Unlock()\n", entry2, entry2+"	all.Lock()\n	defer all.Unlock()\n",
		"type gate", "var all sync.Locker = new(sync.Mutex)\n\ntype gate")
	// The runs do not take the lock of their starter.
	add("starter_holds_lock", true, first, "	g.mu.Lock()\n	defer g.mu.Unlock()\n"+first)
	// No run holds one lock while it waits for the other one.
	add("released_first", false, "	y.b.Lock()\n	defer y.b.Unlock()\n	x.a.Lock() // here", "	y.b.Lock()\n	y.b.Unlock()\n	x.a.Lock()")
	add("released_in_helper", false, "	y.b.Lock()\n	defer y.b.Unlock()\n	x.a.Lock() // here", "	y.touch()\n	x.a.Lock()",
		"type gate", "func (y *B) touch() { y.b.Lock(); defer y.b.Unlock(); y.n++ }\n\ntype gate")
	add("try_lock", false, "	x.a.Lock() // here", "	if !x.a.TryLock() { return }")
	add("two_readers", false, "	y.b.Lock()\n	defer y.b.Unlock()\n", "	y.b.RLock()\n	defer y.b.RUnlock()\n")
	// The second lock depends on a condition.
	add("condition", false, "	x.a.Lock() // here", "	if x == nil { return }\n	x.a.Lock()")
	// errgroup.Group has such a method, and it can have a limit of one goroutine.
	add("limited_group", false, first, "	l.Go(func() { swap1(x, y) })\n", second, "	l.Go(func() { swap2(y, x) })\n",
		"type gate", "type limited struct{ sem chan int }\n\nvar l limited\n\nfunc (l limited) Go(f func()) { l.sem <- 1; go func() { f(); <-l.sem }() }\n\ntype gate")

	runFiles(t, report.RuleLockOrder, files, names...)
}

// TestPairOrdersOneField checks runs that take the same lock field of two objects.
func TestPairOrdersOneField(t *testing.T) {
	const decl = `
import "sync"

type S struct {
	mu sync.Mutex
	id int
}

type P struct{ l, r S }

`
	const move = decl + "func move(from, to *S) {\n	from.mu.Lock()\n	defer from.mu.Unlock()\n	to.mu.Lock() // here\n	defer to.mu.Unlock()\n	from.id, to.id = to.id, from.id\n}\n\n"
	reported := strings.Replace(move, "// here", "// want `lock S.mu is acquired while holding S.mu, opposite`", 1)
	runRule(t, report.RuleLockOrder, map[string]string{
		"new_objects": reported + "func Start() { a, b := &S{}, &S{}; go move(a, b); go move(b, a) }\n",
		"variables":   reported + "func Start() { var a, b S; go move(&a, &b); go move(&b, &a) }\n",
		"globals":     reported + "var a, b S\n\nfunc Start() { go move(&a, &b); go move(&b, &a) }\n",
		"one_parent":  reported + "func Start(p *P) { go move(&p.l, &p.r); go move(&p.r, &p.l) }\n",
		// Two parameters can be one object.
		"parameters": move + "func Start(a, b *S) { go move(a, b); go move(b, a) }\n",
		// The function gives the locks an order.
		"sorted": move + "func sorted(a, b *S) { if a.id > b.id { a, b = b, a }; move(a, b) }\n\n" +
			"func Start() { a, b := &S{id: 1}, &S{id: 2}; go sorted(a, b); go sorted(b, a) }\n",
		"sorted_branches": move + "func sorted(a, b *S) { if a.id > b.id { move(b, a) } else { move(a, b) } }\n\n" +
			"func Start() { a, b := &S{id: 1}, &S{id: 2}; go sorted(a, b); go sorted(b, a) }\n",
	})
}

// TestPairOrdersByType checks pairs that the rule also compares by the types of the objects. A pair gets only one finding. But if
// that comparison reports nothing, the two runs still count.
func TestPairOrdersByType(t *testing.T) {
	runRule(t, report.RuleLockOrder, map[string]string{
		"one_object": "\nimport \"sync\"\n\ntype S struct{ a, b sync.Mutex }\n\n" + order("a", "b", "") + order("b", "a", "lock S.a is acquired while holding S.b, opposite") +
			"\nfunc (s *S) Start() { go s.AB(); go s.BA() }\n",
		// Each loop holds the lock g in its second iteration, so g is possibly a common lock. It is not in the first one.
		"lock_of_next_iteration": `
import "sync"

type S struct {
	a, b, g sync.Mutex
	n       int
}

func (s *S) AB() {
	for {
		s.a.Lock()
		s.b.Lock()
		s.b.Unlock()
		s.a.Unlock()
		if s.n > 3 {
			return
		}
		s.g.Lock()
	}
}

func (s *S) BA() {
	for {
		s.b.Lock()
		s.a.Lock() // want "lock S.a is acquired while holding S.b, opposite to the order at a.go:\\d+ for the same two objects"
		s.a.Unlock()
		s.b.Unlock()
		if s.n > 3 {
			return
		}
		s.g.Lock()
	}
}

func (s *S) Start() { go s.AB(); go s.BA() }
`,
		"group_functions": `
import "sync"

type S struct{ mu sync.Mutex }

var x, y S

func ab() { lock(&x, &y) }
func ba() { lock(&y, &x) }

func lock(p, q *S) {
	p.mu.Lock()
	defer p.mu.Unlock()
	q.mu.Lock() // want "lock S.mu is acquired while holding S.mu, opposite"
	defer q.mu.Unlock()
}

func Start(wg *sync.WaitGroup) { wg.Go(ab); wg.Go(ba) }
`,
		"group_methods": `
import "sync"

type S struct{ l, r T }

type T struct{ mu sync.Mutex }

func (s *S) lr() { lock(&s.l, &s.r) }
func (s *S) rl() { lock(&s.r, &s.l) }

func lock(p, q *T) {
	p.mu.Lock()
	defer p.mu.Unlock()
	q.mu.Lock() // want "lock T.mu is acquired while holding T.mu, opposite"
	defer q.mu.Unlock()
}

func Start(wg *sync.WaitGroup, s *S) { wg.Go(s.lr); wg.Go(s.rl) }
`,
	})
}
