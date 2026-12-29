package integration

import (
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// clientPrelude is a library. Its goroutine reads stop without the lock with which Shutdown writes it.
const clientPrelude = `package server

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
)

type Server struct {
	mu      sync.Mutex
	stop    bool
	started bool
	n       int
	l       net.Listener
	conns   map[string]net.Conn
	wg      sync.WaitGroup
	done    chan struct{}
	ready   chan struct{}
	cancel  func()
	inner   *Server
	users   int32
	gate    Gate
}

type Option func(*Server)

type Gate interface{ Enter() }

var _, _ = context.Background, atomic.AddInt32

func (s *Server) Count() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
`

// Parts of the cases.
const (
	clientNew = `
func New(l net.Listener) *Server {
	s := &Server{l: l, conns: map[string]net.Conn{}}
	go s.listen()
	return s
}
`
	clientListen = `
func (s *Server) listen() {
	for {
		c, err := s.l.Accept()
		if err != nil {
			if s.stop {
				return
			}
			continue
		}
		s.mu.Lock()
		s.conns[c.RemoteAddr().String()] = c
		s.n++
		s.mu.Unlock()
	}
}
`
	clientShutdown = `
func (s *Server) Shutdown() { s.mu.Lock(); defer s.mu.Unlock(); s.stop = true; s.l.Close() }
`
)

// TestClientRuns tells when the call of an exported method, which only a client of the library makes, supports a finding.
func TestClientRuns(t *testing.T) {
	t.Parallel()
	const usual = clientNew + clientListen + clientShutdown
	started := strings.Replace(clientNew, "\tgo s.listen()\n", "", 1) + "\nfunc (s *Server) Start() { go s.listen() }\n"
	for _, tc := range []struct {
		name string
		code string
		want string // a part of the assumption, or "" if there is no support
	}{
		{"a method beside the goroutine of the constructor", usual,
			"A client calls (*server.Server).Shutdown while the goroutine that server.New started still runs."},
		{"a method beside the goroutine of Start", started + clientListen + clientShutdown,
			"A client calls (*server.Server).Shutdown while the goroutine that (*server.Server).Start started still runs."},
		{"a constructor with a helper that starts the goroutine", strings.Replace(usual, "go s.listen()", "s.launch()", 1) + "\nfunc (s *Server) launch() { go s.listen() }\n",
			"that server.New started"},
		{"a constructor that returns the result of a helper", strings.Replace(usual, "func New(", "func build(", 1) + "\nfunc New(l net.Listener) (*Server, error) { s := build(l); return s, nil }\n",
			"that server.New started"},
		{"a helper of the method", clientNew + clientListen + "\nfunc (s *Server) Shutdown() { s.end() }\nfunc (s *Server) end() { s.mu.Lock(); s.stop = true; s.mu.Unlock() }\n",
			"A client calls (*server.Server).Shutdown"},
		{"a method of the object that has the server", strings.Replace(usual, "return s\n", "return &Server{inner: s}\n", 1) + "\nfunc (s *Server) Stop() { s.inner.Shutdown() }\n",
			"A client calls (*server.Server).Stop while the goroutine that server.New started"},
		{"a flag that only the method sets", clientNew + clientListen + "\nfunc (s *Server) Shutdown() { s.mu.Lock(); defer s.mu.Unlock(); if s.started { return }; s.started = true; s.stop = true }\n",
			"A client calls (*server.Server).Shutdown"},
		{"a constructor that sets the flag only before it fails", strings.Replace(strings.Replace(usual, "\treturn s\n", "\tif l == nil {\n\t\ts.Shutdown()\n\t\treturn nil\n\t}\n\treturn s\n", 1), "s.stop = true;", "if s.started { return }; s.started = true; s.stop = true;", 1),
			"A client calls (*server.Server).Shutdown"},
		{"a wait before the start", strings.Replace(usual, "go s.listen()", "<-s.ready\n\tgo s.listen()", 1), "that server.New started"},
		{"a test of a channel", strings.Replace(clientNew, "l: l, ", "l: l, done: make(chan struct{}), ", 1) + clientListen +
			"\nfunc (s *Server) closed() bool { select { case <-s.done: return true; default: return false } }\nfunc (s *Server) Shutdown() { if s.closed() { return }; s.mu.Lock(); s.stop = true; s.mu.Unlock() }\n",
			"A client calls (*server.Server).Shutdown"},
		{"a constructor with a deferred call that does not wait", strings.Replace(usual, "go s.listen()", "s.mu.Lock()\n\tdefer s.mu.Unlock()\n\tgo s.listen()", 1),
			"that server.New started"},
		{"a deferred access", clientNew + clientListen + "\nfunc (s *Server) Shutdown() { s.mu.Lock(); defer s.mu.Unlock(); defer func() { s.stop = true }(); s.l.Close() }\n",
			"A client calls (*server.Server).Shutdown"},
		{"a wait that runs after the deferred access", clientNew + clientListen + "\nfunc (s *Server) Shutdown() { defer s.wg.Wait(); defer s.end(); s.l.Close() }\nfunc (s *Server) end() { s.mu.Lock(); s.stop = true; s.mu.Unlock() }\n",
			"A client calls (*server.Server).Shutdown"},
		{"a wait after the access", clientNew + clientListen + "\nfunc (s *Server) Shutdown() { s.mu.Lock(); s.stop = true; s.mu.Unlock(); s.l.Close(); s.wg.Wait() }\n",
			"A client calls (*server.Server).Shutdown"},

		// The method waits for the end of the goroutine.
		{"a wait group", clientNew + clientListen + "\nfunc (s *Server) Shutdown() { s.l.Close(); s.wg.Wait(); s.mu.Lock(); s.stop = true; s.mu.Unlock() }\n", ""},
		{"a channel", clientNew + clientListen + "\nfunc (s *Server) Shutdown() { s.l.Close(); <-s.done; s.mu.Lock(); s.stop = true; s.mu.Unlock() }\n", ""},
		{"a context and a wait", clientNew + clientListen + "\nfunc (s *Server) Shutdown() { s.cancel(); <-s.done; s.mu.Lock(); s.stop = true; s.mu.Unlock() }\n", ""},
		{"a wait in a helper", clientNew + clientListen + "\nfunc (s *Server) Shutdown() { s.join(); s.mu.Lock(); s.stop = true; s.mu.Unlock() }\nfunc (s *Server) join() { s.l.Close(); s.wg.Wait() }\n", ""},
		{"a wait before the helper with the access", clientNew + clientListen + "\nfunc (s *Server) Shutdown() { s.l.Close(); s.wg.Wait(); s.end() }\nfunc (s *Server) end() { s.mu.Lock(); s.stop = true; s.mu.Unlock() }\n", ""},
		{"a wait in a deferred call", clientNew + clientListen + "\nfunc (s *Server) Shutdown() { defer func() { s.wg.Wait(); s.mu.Lock(); s.stop = true; s.mu.Unlock() }(); s.l.Close() }\n", ""},
		{"a wait after a defer statement", clientNew + clientListen + "\nfunc (s *Server) Shutdown() { s.mu.Lock(); defer s.mu.Unlock(); defer func() { s.stop = true }(); s.l.Close(); s.wg.Wait() }\n", ""},
		{"a wait after a defer statement with a method", clientNew + clientListen + "\nfunc (s *Server) Shutdown() { defer s.end(); s.l.Close(); s.wg.Wait() }\nfunc (s *Server) end() { s.mu.Lock(); s.stop = true; s.mu.Unlock() }\n", ""},
		{"a wait in a later defer statement", clientNew + clientListen + "\nfunc (s *Server) Shutdown() { defer s.end(); defer s.wg.Wait(); s.l.Close() }\nfunc (s *Server) end() { s.mu.Lock(); s.stop = true; s.mu.Unlock() }\n", ""},
		{"a goroutine that waits after a defer statement", strings.Replace(clientNew, "go s.listen()", "go s.later()", 1) + clientShutdown +
			"\nfunc (s *Server) later() { defer s.last(); s.n++; <-s.ready }\nfunc (s *Server) last() { s.mu.Lock(); s.n++; s.mu.Unlock(); if s.stop { println() } }\n", ""},

		// The goroutine ends before the client gets the object.
		{"a constructor that calls an unknown function", strings.Replace(usual, "go s.listen()", "go s.listen()\n\ts.cancel()", 1), ""},
		{"a constructor that waits in a loop", strings.Replace(usual, "go s.listen()", "go s.listen()\n\tfor range s.ready {\n\t}", 1), ""},
		{"a constructor that waits behind an interface", strings.Replace(usual, "go s.listen()", "go s.listen()\n\ts.gate.Enter()", 1) +
			"\ntype room struct{ free chan struct{} }\n\nfunc (r *room) Enter() { <-r.free }\n\nfunc newGate() Gate { return &room{} }\n", ""},
		{"a constructor that waits with a wait group", strings.Replace(usual, "go s.listen()", "s.wg.Go(s.listen)\n\ts.wg.Wait()", 1), ""},
		{"a constructor that waits in a deferred call", strings.Replace(usual, "go s.listen()", "defer s.wg.Wait()\n\tgo s.listen()", 1), ""},
		{"a constructor that waits in a deferred function literal", strings.Replace(usual, "go s.listen()", "go s.listen()\n\tdefer func() { <-s.done }()", 1), ""},
		{"a constructor that waits in a deferred helper", strings.Replace(usual, "go s.listen()", "defer s.join()\n\tgo s.listen()", 1) + "\nfunc (s *Server) join() { s.wg.Wait() }\n", ""},
		{"a constructor that waits for a channel", strings.Replace(usual, "go s.listen()", "go s.listen()\n\t<-s.done", 1), ""},
		{"a constructor that waits after its helper", strings.Replace(usual, "go s.listen()", "s.launch()\n\ts.wg.Wait()", 1) + "\nfunc (s *Server) launch() { go s.listen() }\n", ""},
		{"a method that waits for its goroutine", started[:strings.Index(started, "\nfunc (s *Server) Start")] + "\nfunc (s *Server) Serve() { go s.listen(); s.wg.Wait() }\n" + clientListen + clientShutdown, ""},

		// The goroutine waits for the client.
		{"a goroutine that waits for the method", strings.Replace(usual, "go s.listen()", "go s.later()", 1) + "\nfunc (s *Server) later() { <-s.ready; s.listen() }\n", ""},

		// The method can run only before the start.
		{"a method that a flag permits only before the start", strings.Replace(clientNew, "go s.listen()", "s.started = true\n\tgo s.listen()", 1) + clientListen +
			"\nfunc (s *Server) Shutdown() { s.mu.Lock(); defer s.mu.Unlock(); if s.started { return }; s.stop = true }\n", ""},
		{"a flag that a helper of the constructor sets", strings.Replace(clientNew, "go s.listen()", "s.launch()", 1) + clientListen +
			"\nfunc (s *Server) launch() { s.mark(&s.started); go s.listen() }\nfunc (s *Server) mark(flag *bool) { *flag = true }\n" +
			"func (s *Server) Shutdown() { if s.started { return }; s.mu.Lock(); s.stop = true; s.mu.Unlock() }\n", ""},
		{"a flag that a function literal of the constructor sets", strings.Replace(clientNew, "go s.listen()", "set := func() { s.started = true }; set(); go s.listen()", 1) + clientListen +
			"\nfunc (s *Server) Shutdown() { if s.started { return }; s.mu.Lock(); s.stop = true; s.mu.Unlock() }\n", ""},
		{"a flag that a method sets before the constructor returns the object", strings.Replace(strings.Replace(usual, "\treturn s\n", "\ts.Shutdown()\n\treturn s\n", 1), "s.stop = true;", "if s.started { return }; s.started = true; s.stop = true;", 1), ""},
		{"a method that panics after the start", strings.Replace(started, "go s.listen()", "s.started = true; go s.listen()", 1) + clientListen +
			"\nfunc (s *Server) Shutdown() { if s.started { panic(\"started\") }; s.end() }\nfunc (s *Server) end() { s.mu.Lock(); s.stop = true; s.mu.Unlock() }\n", ""},
		{"a test of a flag that the client possibly sets before Start", started + clientListen +
			"\nfunc (s *Server) Shutdown() { s.mu.Lock(); defer s.mu.Unlock(); if s.started { return }; s.stop = true }\n", ""},
		{"a method that prepares the object", clientNew + clientListen + strings.Replace(clientShutdown, "Shutdown", "InitStop", 1), ""},
		{"the last user of the object", started[:strings.Index(started, "\nfunc (s *Server) Start")] + clientListen + clientShutdown +
			"\nfunc (s *Server) Release() { if atomic.AddInt32(&s.users, -1) == 0 { go s.listen() } }\n", ""},
		{"a function literal that possibly never runs", strings.Replace(usual, "go s.listen()", "s.cancel = func() { go s.listen() }", 1), ""},
		{"an option", clientNew + clientListen + "\nfunc WithStop() Option { return func(s *Server) { s.halt() } }\nfunc (s *Server) halt() { s.mu.Lock(); s.stop = true; s.mu.Unlock() }\n", ""},
		{"a method without a lock beside Start", started + "\nfunc (s *Server) listen() { for { s.l.Accept(); s.mu.Lock(); s.n++; s.mu.Unlock() } }\n" +
			"func (s *Server) Reset() { s.mu.Lock(); s.n = 0; s.mu.Unlock() }\nfunc (s *Server) Add() { s.mu.Lock(); s.n++; s.mu.Unlock() }\nfunc (s *Server) Peek() int { return s.n }\n", ""},

		// No client gets the object, or can call the method.
		{"an object that does not leave the function", strings.NewReplacer("func New(l net.Listener) *Server {", "func Run(l net.Listener) {", "\treturn s\n", "").Replace(usual), ""},
		{"an object of the caller", strings.NewReplacer("func New(l net.Listener) *Server {", "func Attach(s *Server) *Server {", "\ts := &Server{l: l, conns: map[string]net.Conn{}}\n", "").Replace(usual), ""},
		{"a different object", strings.Replace(usual, "return s\n", "return &Server{l: l}\n", 1), ""},
		{"an object behind a field without a method for it", strings.Replace(usual, "return s\n", "return &Server{inner: s}\n", 1), ""},
		{"a field that gets a different object", strings.Replace(usual, "return s\n", "o := &Server{inner: s}\n\to.inner = &Server{l: l}\n\treturn o\n", 1) + "\nfunc (s *Server) Stop() { s.inner.Shutdown() }\n", ""},
		{"a result that is not the object", strings.Replace(strings.Replace(usual, "return s\n", "return s, &Server{l: l}\n", 1), "func New(l net.Listener) *Server {", "func New(l net.Listener) *Server {\n\t_, o := build(l)\n\treturn o\n}\n\nfunc build(l net.Listener) (_, _ *Server) {", 1), ""},
		{"a constructor without an exported name", strings.Replace(usual, "func New(", "func build(", 1), ""},
		{"a method without an exported name", clientNew + clientListen + strings.Replace(clientShutdown, "Shutdown", "shutdown", 1), ""},
		{"a type without an exported name", strings.NewReplacer("*Server", "*server", "&Server", "&server", "type Server", "type server").Replace(usual), ""},
		{"a method that starts the goroutine itself", started[:strings.Index(started, "\nfunc (s *Server) Start")] + clientListen + strings.Replace(clientShutdown, "Shutdown", "shutdown", 1) +
			"\nfunc (s *Server) Reset() { s.shutdown(); go s.listen() }\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			prelude := clientPrelude
			if strings.Contains(tc.code, "*server)") {
				prelude = strings.NewReplacer("*Server", "*server", "type Server", "type server").Replace(prelude)
			}
			checkClient(t, map[string]string{"server/server.go": prelude + tc.code}, tc.want)
		})
	}
	for _, tc := range []struct{ name, code string }{
		{"a method that waits in an object of another package", clientNew + clientListen + "\nfunc (s *Server) Shutdown() { s.gate.Enter(); s.mu.Lock(); s.stop = true; s.mu.Unlock() }\n"},
		{"a constructor that waits in an object of another package", strings.Replace(usual, "go s.listen()", "go s.listen()\n\ts.gate.Enter()", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checkClient(t, map[string]string{
				"server/server.go": clientPrelude + tc.code,
				"room/room.go":     "package room\n\nimport \"example.com/demo/server\"\n\ntype Room struct{ free chan struct{} }\n\nfunc (r *Room) Enter() { <-r.free }\n\nfunc New() server.Gate { return &Room{} }\n",
			}, "")
		})
	}
	for _, tc := range []struct{ name, dir, pkg string }{
		{"an internal package", "internal/server", "server"},
		{"a command", "server", "main"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code := strings.Replace(clientPrelude, "package server", "package "+tc.pkg, 1) + usual
			if tc.pkg == "main" {
				code += "\nfunc main() { println(New(nil), (*Server).Shutdown == nil) }\n"
			}
			checkClient(t, map[string]string{tc.dir + "/server.go": code}, "")
		})
	}
}

// checkClient checks that a default run on the files has a finding with the assumption want, and not a proven one. If want is "",
// the finding must have no support, but it must exist, so that the case tests the support.
func checkClient(t *testing.T, files map[string]string, want string) {
	t.Helper()
	dir := clitest.WriteModule(t, files)
	find := func(args ...string) []report.Finding {
		return slices.DeleteFunc(clitest.JSONReportIn(t, dir, append(args, "./...")...).Findings, func(f report.Finding) bool {
			return f.Rule != report.RuleUnlockedOutlier && f.Rule != report.RuleProtectedData
		})
	}
	found := find()
	if want == "" {
		if len(found) > 0 {
			t.Errorf("a finding with support: %s %q", found[0].Message, found[0].Assumptions)
		}
		if len(find("--confidence=unsupported")) == 0 {
			t.Error("no finding without support")
		}
		return
	}
	if len(found) == 0 {
		t.Fatal("no finding")
	}
	if f := found[0]; f.Confidence != report.ConfidenceLikely || len(f.Assumptions) != 1 || !strings.Contains(f.Assumptions[0], want) {
		t.Errorf("confidence %s, assumptions %q, want one with %q", f.Confidence, f.Assumptions, want)
	}
}
