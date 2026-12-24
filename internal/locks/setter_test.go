package locks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestConfiguredField checks fields that the code sets before other goroutines use the
// object.
func TestConfiguredField(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": `package p

import (
	"fmt"
	"sync"
)

type server struct {
	mu     sync.Mutex
	count  int
	root   string
	name   string
	limit  int
	conn   *fmt.Stringer
	id     []byte
	state  *int
	clock  *int
}

func (s *server) SetRoot(root string) { s.root = root }

func (s *server) A() { s.mu.Lock(); defer s.mu.Unlock(); s.count++; fmt.Println(s.root) }
func (s *server) B() { s.mu.Lock(); defer s.mu.Unlock(); s.count++; fmt.Println(s.root) }
func (s *server) C() { s.mu.Lock(); defer s.mu.Unlock(); s.count++; fmt.Println(s.root) }
func (s *server) D() { s.mu.Lock(); defer s.mu.Unlock(); s.count++; fmt.Println(s.root) }

// SetName has no lock, but Name takes the lock only for this field.
func (s *server) SetName(name string) {
	s.name = name // want "field server.name is written without holding server.mu"
}

func (s *server) Name() string { s.mu.Lock(); defer s.mu.Unlock(); return s.name }
func (s *server) E()           { s.mu.Lock(); defer s.mu.Unlock(); s.count++; fmt.Println(s.name) }
func (s *server) F()           { s.mu.Lock(); defer s.mu.Unlock(); s.count++; fmt.Println(s.name) }
func (s *server) G()           { s.mu.Lock(); defer s.mu.Unlock(); s.count++; fmt.Println(s.name) }

func (s *server) WithLimit(limit int) *server {
	s.limit = limit
	return s
}

func (s *server) H() { s.mu.Lock(); defer s.mu.Unlock(); s.limit++ }
func (s *server) I() { s.mu.Lock(); defer s.mu.Unlock(); s.limit = 0 }
func (s *server) J() { s.mu.Lock(); defer s.mu.Unlock(); fmt.Println(s.limit) }

func (s *server) Start(conn *fmt.Stringer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conn = conn
	go func() { fmt.Println(s.conn) }()
}

func (s *server) K() { s.mu.Lock(); defer s.mu.Unlock(); fmt.Println(s.conn) }
func (s *server) L() { s.mu.Lock(); defer s.mu.Unlock(); fmt.Println(s.conn) }
func (s *server) M() { s.mu.Lock(); defer s.mu.Unlock(); fmt.Println(s.conn) }

func (s *server) StartEarly(state *int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	go func() {
		fmt.Println(s.state) // want "field server.state is read without holding server.mu"
	}()
	s.state = state
}

func (s *server) N() { s.mu.Lock(); defer s.mu.Unlock(); fmt.Println(s.state) }
func (s *server) O() { s.mu.Lock(); defer s.mu.Unlock(); fmt.Println(s.state) }
func (s *server) P() { s.mu.Lock(); defer s.mu.Unlock(); fmt.Println(s.state) }

func (s *server) ensureID() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.id) == 0 {
		s.id = make([]byte, 10)
	}
}

func (s *server) next() { s.mu.Lock(); defer s.mu.Unlock(); s.count++ }

func (s *server) Create() string {
	s.ensureID()
	s.next()
	return string(s.id)
}

func (s *server) SetClockForTest(clock *int) { s.mu.Lock(); defer s.mu.Unlock(); s.clock = clock }

func (s *server) Now() int {
	s.mu.Lock()
	s.count++
	s.mu.Unlock()
	return *s.clock
}
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedOutlier: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}
