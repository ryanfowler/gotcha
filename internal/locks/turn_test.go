package locks_test

import (
	"strings"
	"testing"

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
		{name: "methods", safe: true, get: "s.lock()", put: "s.unlock()",
			more: "func (s *server) lock() { s.slot <- true }\nfunc (s *server) unlock() { <-s.slot }"},
		{name: "deferred_method", safe: true, get: "s.lock()\n\tdefer s.unlock()", put: "_ = 0",
			more: "func (s *server) lock() { s.slot <- true }\nfunc (s *server) unlock() { <-s.slot }"},
		{name: "literal", safe: true, get: "func() { v := s.slot; v <- true }()"},
		{name: "release_with_default", safe: true, put: "select {\n\tcase <-s.slot:\n\tdefault:\n\t}"},
		{name: "try", safe: true, get: "select {\n\tcase s.slot <- true:\n\tdefault:\n\t\treturn\n\t}"},
		{name: "returns_with_turn", safe: true, put: "if len(s.slot) == 0 {\n\t\treturn\n\t}\n\t<-s.slot"},
		{name: "called_lock", safe: true, old: "s.a.Lock() MARK", now: "s.lockA() MARK", more: "func (s *server) lockA() { s.a.Lock() }"},

		// The capacity.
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
