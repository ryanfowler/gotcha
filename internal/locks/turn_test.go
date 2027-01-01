package locks_test

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestLockOrderTurns checks two methods that take two locks in opposite orders, and that first send on a channel. The order is a defect
// unless the channel permits only one of them at a time.
func TestLockOrderTurns(t *testing.T) {
	const base = `package PKG

import "sync"

type server struct {
	a, b sync.Mutex
	slot chan bool
	more chan bool
	next *server
}

func newServer() *server { return &server{slot: make(chan bool, 1), more: make(chan bool, 1)} }

func (s *server) ab() {
	s.slot <- true
	s.a.Lock()
	s.b.Lock()
	s.b.Unlock()
	s.a.Unlock()
	<-s.slot
}

func (s *server) ba() {
	GET
	s.b.Lock()
	s.a.Lock() MARK
	s.a.Unlock()
	s.b.Unlock()
	PUT
}
`
	const size = "slot: make(chan bool, 1)"
	const send, receive = "s.slot <- true", "<-s.slot"
	tests := []struct {
		name     string
		safe     bool
		get, put string // in ba; send and receive if empty
		old, now string // a change of the program
		more     string // other code of the package
	}{
		{name: "plain", safe: true},
		{name: "deferred", safe: true, get: send + "\n\tdefer func() { <-s.slot }()", put: "_ = 0"},
		{name: "literal", safe: true, get: "func() { v := s.slot; v <- true }()"},
		{name: "release_with_default", safe: true, put: "select {\n\tcase <-s.slot:\n\tdefault:\n\t}"},
		{name: "try", safe: true, get: "select {\n\tcase s.slot <- true:\n\tdefault:\n\t\treturn\n\t}"},
		{name: "returns_with_turn", safe: true, put: "if len(s.slot) == 0 {\n\t\treturn\n\t}\n\t<-s.slot"},
		{name: "called_lock", safe: true, old: "s.a.Lock() MARK", now: "s.lockA() MARK", more: "func (s *server) lockA() { s.a.Lock() }"},

		{name: "nested_literal", safe: true, get: send + "\n\tdefer func() { func() { <-s.slot }() }()", put: "_ = 0"},

		// The search does not follow other functions, so the finding stays. The last ones are defects.
		{name: "methods", get: "s.lock()", put: "s.unlock()",
			more: "func (s *server) lock() { s.slot <- true }\nfunc (s *server) unlock() { <-s.slot }"},
		{name: "deferred_method", get: "s.lock()\n\tdefer s.unlock()", put: "_ = 0",
			more: "func (s *server) lock() { s.slot <- true }\nfunc (s *server) unlock() { <-s.slot }"},
		{name: "wrapped_release", old: "s.a.Lock() MARK", now: "s.done()\n\ts.a.Lock() MARK", put: "_ = 0",
			more: "func (s *server) done() { s.unlock() }\nfunc (s *server) unlock() { <-s.slot }"},
		{name: "mutual_recursion", get: "s.lock(3)", put: "_ = 0",
			more: "func (s *server) lock(n int) { if n > 0 { s.other(n - 1); return }; s.slot <- true }\nfunc (s *server) other(n int) { if n > 0 { s.lock(n - 1) } }"},

		// The capacity.
		{name: "user_init", more: "var wide *server\nfunc init() { wide = &server{slot: make(chan bool, 2)} }"},
		{name: "user_init_drains", more: "var wide = newServer()\nfunc init() { go func() { <-wide.slot }() }"},
		{name: "two_slots", old: size, now: "slot: make(chan bool, 2)"},
		{name: "no_buffer", old: size, now: "slot: make(chan bool)"},
		{name: "unknown_size", old: size, now: "slot: make(chan bool, size)", more: "var size = 1"},
		{name: "second_constructor", more: "func wide() *server { return &server{slot: make(chan bool, 2)} }"},
		{name: "package_variable", more: "var wide = &server{slot: make(chan bool, 2)}"},
		{name: "given_channel", more: "func with(c chan bool) *server { return &server{slot: c} }"},
		{name: "never_made", old: size + ", ", now: ""},

		// The identity.
		{name: "other_channel", get: "s.more <- true", put: "<-s.more"},
		{name: "other_object", get: "s.next.slot <- true", put: "<-s.next.slot"},
		{name: "replaced", more: "func (s *server) reset() { s.slot = make(chan bool, 1) }"},
		{name: "replaced_object", more: "func (s *server) reset(o *server) { *s = *o }"},
		{name: "exported", old: "slot", now: "Slot", get: "s.Slot <- true", put: "<-s.Slot"},
		{name: "local_locks", old: "a, b sync.Mutex", now: "a, b *sync.Mutex"},

		// The order of the operations.
		{name: "no_send", get: "_ = 0", put: "_ = 0"},
		{name: "late_send", get: "_ = 0", put: send + "\n\t" + receive},
		{name: "released_before", get: send + "\n\t" + receive, put: "_ = 0"},
		{name: "released_between", old: "s.a.Lock() MARK", now: receive + "\n\ts.a.Lock() MARK", put: "_ = 0"},
		{name: "released_by_method", old: "s.a.Lock() MARK", now: "s.unlock()\n\ts.a.Lock() MARK", put: "_ = 0", more: "func (s *server) unlock() { <-s.slot }"},
		{name: "released_in_locker", old: "s.a.Lock() MARK", now: "s.swap() MARK", put: "_ = 0", more: "func (s *server) swap() { <-s.slot; s.a.Lock() }"},
		{name: "on_one_path", get: "if s.next != nil {\n\t\ts.slot <- true\n\t}", put: "_ = 0"},
		{name: "try_without_return", get: "select {\n\tcase s.slot <- true:\n\tdefault:\n\t}", put: "_ = 0"},
		{name: "sometimes_taken", get: "s.lock()", put: "_ = 0", more: "func (s *server) lock() { if s.next == nil { s.slot <- true } }"},
		{name: "taken_before_panic", get: "s.lock()", put: "_ = 0", more: "func (s *server) lock() { defer func() { recover() }(); check(); s.slot <- true }\nfunc check() { panic(1) }"},

		// Other receives.
		{name: "drained", more: "func (s *server) drain() { <-s.slot }"},
		{name: "drained_with_select", more: "func (s *server) drain() {\n\tselect {\n\tcase <-s.slot:\n\tdefault:\n\t}\n}"},
		{name: "drained_twice", put: receive + "\n\tselect {\n\tcase <-s.slot:\n\tdefault:\n\t}"},
		{name: "drained_in_loop", more: "func (s *server) drain() {\n\ts.slot <- true\n\tfor range 2 {\n\t\t<-s.slot\n\t}\n}"},
		{name: "drained_by_range", more: "func (s *server) drain() {\n\tfor range s.slot {\n\t}\n}"},
		{name: "drained_by_goroutine", get: send + "\n\tgo func() { <-s.slot }()", put: "_ = 0"},
		{name: "drained_by_started_method", get: send + "\n\tgo s.unlock()", put: "_ = 0", more: "func (s *server) unlock() { <-s.slot }"},
		{name: "drained_by_value", more: "func (s *server) unlock() { <-s.slot }\nfunc (s *server) late() func() { return s.unlock }"},
		{name: "drained_by_expression", more: "func (s *server) unlock() { <-s.slot }\nfunc drain(s *server) { (*server).unlock(s) }"},
		{name: "drained_by_interface", more: "func (s *server) unlock() { <-s.slot }\nfunc drain(s interface{ unlock() }) { s.unlock() }"},
		{name: "drained_by_variable", more: "func (s *server) unlock() { <-s.slot }\nvar drain = (*server).unlock"},
		{name: "drained_by_exported", get: "s.lock()", put: "s.Unlock()", more: "func (s *server) lock() { s.slot <- true }\nfunc (s *server) Unlock() { <-s.slot }"},
		{name: "drained_by_caller", more: "func (s *server) unlock() { <-s.slot }\nfunc drain(s *server) { s.unlock() }"},
		{name: "recursive", get: "s.lock(2)", put: "_ = 0", more: "func (s *server) lock(n int) {\n\tif n > 0 {\n\t\ts.lock(n - 1)\n\t\treturn\n\t}\n\tif n == 0 {\n\t\treturn\n\t}\n\ts.slot <- true\n}"},

		// A type with the same fields has different field variables.
		{name: "converted_pointer", more: "type other struct {\n\ta, b sync.Mutex\n\tslot chan bool\n\tmore chan bool\n\tnext *server\n}\nfunc drain(s *server) { <-(*other)(s).slot }"},
		{name: "converted_copy", more: "type other struct {\n\ta, b sync.Mutex\n\tslot chan bool\n\tmore chan bool\n\tnext *server\n}\nfunc drain(s *server) {\n\to := other(*s)\n\t<-o.slot\n}"},
		{name: "converted_replaced", more: "type other struct {\n\ta, b sync.Mutex\n\tslot chan bool\n\tmore chan bool\n\tnext *server\n}\nfunc (o *other) reset() { o.slot = make(chan bool, 1) }\nfunc reset(s *server) { (*other)(s).reset() }"},
		{name: "converted_from", more: "type other struct {\n\ta, b sync.Mutex\n\tslot chan bool\n\tmore chan bool\n\tnext *server\n}\nfunc wide() *server { return (*server)(&other{slot: make(chan bool, 2)}) }"},
		{name: "converted_unnamed", more: "func drain(s *server) {\n\t<-(*struct {\n\t\ta, b sync.Mutex\n\t\tslot chan bool\n\t\tmore chan bool\n\t\tnext *server\n\t})(s).slot\n}"},
		{name: "converted_unsafe", old: `import "sync"`, now: "import (\n\t\"sync\"\n\t\"unsafe\"\n)", more: "type other struct {\n\ta, b sync.Mutex\n\tslot chan bool\n\tmore chan bool\n\tnext *server\n}\nfunc drain(p unsafe.Pointer) { <-(*other)(p).slot }\nfunc start(s *server) { drain(unsafe.Pointer(s)) }"},
		{name: "same_fields_only", safe: true, more: "type other struct {\n\ta, b sync.Mutex\n\tslot chan bool\n\tmore chan bool\n\tnext *server\n}\nfunc drain(o *other) { <-o.slot }"},
		{name: "generic_replaced", more: "func set[T any](p *T, v T) { *p = v }\nfunc reset(s *server) { set(s, server{}) }"},
		{name: "copied_over", more: "func reset(all []server, from []server) { copy(all, from) }"},

		{name: "released_in_literal", old: "s.a.Lock() MARK", now: "func() { <-s.slot; s.a.Lock() }() MARK", put: "_ = 0"},
		{name: "drained_in_literal_loop", get: send + "\n\tdefer func() {\n\t\tfor range 2 {\n\t\t\t<-s.slot\n\t\t}\n\t}()", put: "_ = 0"},
		{name: "literal_sends_sometimes", get: "func() {\n\t\tif s.next != nil {\n\t\t\ts.slot <- true\n\t\t}\n\t}()", put: "_ = 0"},
		{name: "literal_recovers", get: "func() {\n\t\tdefer func() { recover() }()\n\t\tnewServer()\n\t\ts.slot <- true\n\t}()", put: "_ = 0"},
		{name: "literal_starts", get: "go func() { s.slot <- true }()", put: "_ = 0"},
		{name: "released_and_deferred", get: send + "\n\tdefer func() { <-s.slot }()"},
		{name: "deferred_in_loop", get: "for range 2 {\n\t\tdefer func() { <-s.slot }()\n\t}\n\t" + send, put: "_ = 0"},
		{name: "closed", more: "func (s *server) stop() { close(s.slot) }"},
		{name: "given_away", more: "func (s *server) wait() <-chan bool { return s.slot }"},
		{name: "address", more: "func (s *server) where() *chan bool { return &s.slot }"},
	}
	files, names := make(map[string]string), []string(nil)
	for _, tc := range tests {
		get, put, mark := tc.get, tc.put, `// want "lock server.a is acquired"`
		if get == "" {
			get = send
		}
		if put == "" {
			put = receive
		}
		if tc.safe {
			mark = ""
		}
		code := base
		if tc.old != "" {
			if !strings.Contains(code, tc.old) {
				t.Fatalf("%s: the program does not have %q", tc.name, tc.old)
			}
			code = strings.ReplaceAll(code, tc.old, tc.now)
		}
		code = strings.NewReplacer("PKG", tc.name, "GET", get, "PUT", put, "MARK", mark).Replace(code)
		files[tc.name+"/a.go"] = code + "\n" + tc.more + "\n"
		names = append(names, tc.name)
	}
	runFiles(t, report.RuleLockOrder, files, names...)
}

// TestLockCycleTurns checks a cycle of three or four lock orders. Each goroutine of the cycle has to wait at the same time, so the cycle
// cannot occur if two of them need the turn of one channel.
func TestLockCycleTurns(t *testing.T) {
	const decl = `
import "sync"

type S struct {
	a, b, c, d sync.Mutex
	slot, more chan bool
}

func New() *S { return &S{slot: make(chan bool, SIZE), more: make(chan bool, 1)} }

`
	const completes = "which completes a cycle of lock orders"
	// with is order for a method that has the turn of a channel.
	with := func(channel, from, to, want string) string {
		return strings.Replace(order(from, to, want), "{ ", "{ s."+channel+" <- true; defer func() { <-s."+channel+" }(); ", 1)
	}
	one, two := strings.Replace(decl, "SIZE", "1", 1), strings.Replace(decl, "SIZE", "2", 1)
	runRule(t, report.RuleLockOrder, map[string]string{
		"all":          one + with("slot", "a", "b", "") + with("slot", "b", "c", "") + with("slot", "c", "a", ""),
		"first_two":    one + with("slot", "a", "b", "") + with("slot", "b", "c", "") + order("c", "a", ""),
		"last_two":     one + order("a", "b", "") + with("slot", "b", "c", "") + with("slot", "c", "a", ""),
		"first_last":   one + with("slot", "a", "b", "") + order("b", "c", "") + with("slot", "c", "a", ""),
		"two_slots":    two + with("slot", "a", "b", "") + with("slot", "b", "c", "") + with("slot", "c", "a", completes),
		"only_one":     one + with("slot", "a", "b", "") + order("b", "c", "") + order("c", "a", completes),
		"two_channels": one + with("slot", "a", "b", "") + with("more", "b", "c", "") + order("c", "a", completes),
		"drained": one + with("slot", "a", "b", "") + with("slot", "b", "c", "") + with("slot", "c", "a", completes) +
			"func (s *S) Drain() { <-s.slot }\n",
		// A second method without the turn completes the cycle.
		"way_around": one + with("slot", "a", "b", "") + with("slot", "b", "c", "") + order("c", "a", completes) +
			"func (s *S) Other() { s.b.Lock(); defer s.b.Unlock(); s.c.Lock(); s.c.Unlock() }\n",
		// Other parameters are other objects.
		"second_parameter": one + with("slot", "a", "b", "") + order("c", "a", "") +
			"func BC(x, s *S) { s.slot <- true; defer func() { <-s.slot }(); s.b.Lock(); defer s.b.Unlock(); s.c.Lock(); s.c.Unlock() }\n",
		"other_parameter": one + with("slot", "a", "b", "") + order("c", "a", completes) +
			"func BC(x, s *S) { x.slot <- true; defer func() { <-x.slot }(); s.b.Lock(); defer s.b.Unlock(); s.c.Lock(); s.c.Unlock() }\n",
		"four": one + with("slot", "a", "b", "") + with("slot", "b", "c", "") + order("c", "d", "") + order("d", "a", ""),
		// The two methods with the turn have no lock in common, so the code does not show that they use the same object.
		"four_apart": one + with("slot", "a", "b", "") + order("b", "c", "") + with("slot", "c", "d", "") + order("d", "a", completes),
	})
}

// ignoreErrors runs an analyzer without a check of the want comments.
type ignoreErrors struct{}

func (ignoreErrors) Errorf(string, ...any) {}

// TestLockOrderTwoObjects checks functions with two objects of one type. The channels are then different, and the deadlock is real.
func TestLockOrderTwoObjects(t *testing.T) {
	const decl = `
import "sync"

type S struct {
	a, b sync.Mutex
	slot chan bool
}

func New() *S { return &S{slot: make(chan bool, 1)} }

`
	// Each function uses the locks of one object, and only the channel is of a different one.
	runRule(t, report.RuleLockOrder, map[string]string{"crossed": decl + `
func AB(x, y *S) { y.slot <- true; x.a.Lock(); x.b.Lock(); x.b.Unlock(); x.a.Unlock(); <-y.slot }
func BA(y, x *S) { y.slot <- true; x.b.Lock(); x.a.Lock(); x.a.Unlock(); x.b.Unlock(); <-y.slot } // want "lock S.a is acquired while holding S.b"
`})

	// Each function takes a lock of each object. The rule does not find this deadlock yet; see validOrderPair. The test requires only
	// that the channels hide no finding that the same functions have without them.
	findings := func(name, code string) int {
		dir := analyzertest.WriteFiles(t, map[string]string{name + "/a.go": "package " + name + decl + code})
		cfg := locks.DefaultConfig()
		cfg.Rules = map[string]bool{report.RuleLockOrder: true}
		results := analyzertest.Run(ignoreErrors{}, dir, locks.NewAnalyzer(cfg), name)
		if len(results) != 1 {
			t.Fatalf("%s: got %d results, want 1", name, len(results))
		}
		return len(results[0].Diagnostics)
	}
	without := findings("without", `
func Swap1(x, y *S) { x.a.Lock(); y.b.Lock(); y.b.Unlock(); x.a.Unlock() }
func Swap2(y, x *S) { y.b.Lock(); x.a.Lock(); x.a.Unlock(); y.b.Unlock() }
`)
	with := findings("with", `
func Swap1(x, y *S) { x.slot <- true; x.a.Lock(); y.b.Lock(); y.b.Unlock(); x.a.Unlock(); <-x.slot }
func Swap2(y, x *S) { y.slot <- true; y.b.Lock(); x.a.Lock(); x.a.Unlock(); y.b.Unlock(); <-y.slot }
`)
	if with != without {
		t.Errorf("got %d findings with the channels, want %d as without them", with, without)
	}
}
