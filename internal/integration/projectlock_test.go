package integration_test

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestProjectLock has a mutex that is a channel, in a different package and in the package that uses it. Such a lock protects a field.
// It gives no finding about the lock itself, because the analysis does not know its behavior.
func TestProjectLock(t *testing.T) {
	const mutex = `
type Mutex struct{ ch chan struct{} }

func New() *Mutex        { return &Mutex{make(chan struct{}, 1)} }
func (m *Mutex) Lock()   { m.ch <- struct{}{} }
func (m *Mutex) Unlock() { <-m.ch }
func (m *Mutex) TryLock() bool {
	select {
	case m.ch <- struct{}{}:
		return true
	default:
		return false
	}
}

// NoCopy has the methods only for go vet.
type NoCopy struct{}

func (*NoCopy) Lock()   {}
func (*NoCopy) Unlock() {}
`
	const code = `
type Store struct {
	mu    *MUTEX
	other sync.Mutex
	none  NOCOPY
	n     int
}

func (s *Store) One()   { s.LOCK.Lock(); defer s.LOCK.Unlock(); s.n++ }
func (s *Store) Two()   { s.LOCK.Lock(); s.n++; s.LOCK.Unlock() }
func (s *Store) Three() { s.LOCK.Lock(); s.n++; s.LOCK.Unlock() }
func (s *Store) Four()  { s.LOCK.Lock(); s.n++; s.LOCK.Unlock() }
func (s *Store) Last()  { LAST }

func (s *Store) Again()   { s.mu.Lock(); s.mu.Lock(); s.mu.Unlock(); s.mu.Unlock() }
func (s *Store) Call()    { s.mu.Lock(); s.One(); s.mu.Unlock() }
func (s *Store) Missing() { s.mu.Lock(); if s.other.TryLock() { return }; s.mu.Unlock() }
func (s *Store) Double()  { s.mu.Lock(); s.mu.Unlock(); s.mu.Unlock() }
func (s *Store) First()   { s.mu.Lock(); s.other.Lock(); s.other.Unlock(); s.mu.Unlock() }
func (s *Store) Second()  { s.other.Lock(); s.mu.Lock(); s.mu.Unlock(); s.other.Unlock() }
func (s *Store) Loop()    { for range 2 { s.mu.Lock() } }
`
	for _, tc := range []struct {
		name, lock, last string
		want             bool
	}{
		{name: "one access without the lock", lock: "mu", last: "s.n++", want: true},
		{name: "one access with only a different lock", lock: "other", last: "s.mu.Lock(); s.n++; s.mu.Unlock()"},
		{name: "one access after TryLock", lock: "other", last: "if !s.mu.TryLock() { return }; s.n++; s.mu.Unlock()"},
		{name: "one access after a failed TryLock", lock: "other", last: "if s.mu.TryLock() { s.mu.Unlock(); return }; s.n++", want: true},
		{name: "one access after the unlock", lock: "other", last: "s.mu.Lock(); s.mu.Unlock(); s.n++", want: true},
		{name: "methods without code", lock: "none", last: "s.n++"},
		{name: "no lock in methods without code", lock: "other", last: "s.none.Lock(); s.n++; s.none.Unlock()", want: true},
	} {
		for _, foreign := range []bool{true, false} {
			place, prefix := "one package", ""
			if foreign {
				place, prefix = "two packages", "sem."
			}
			t.Run(tc.name+" in "+place, func(t *testing.T) {
				t.Parallel()
				body := strings.NewReplacer("MUTEX", prefix+"Mutex", "NOCOPY", prefix+"NoCopy", "LOCK", tc.lock, "LAST", tc.last).Replace(code)
				files := map[string]string{"store.go": "package store\n\nimport \"sync\"\n" + body + mutex}
				if foreign {
					files = map[string]string{
						"store.go":   "package store\n\nimport (\n\t\"sync\"\n\n\t\"example.com/demo/sem\"\n)\n" + body,
						"sem/sem.go": "package sem\n" + mutex,
					}
				}
				dir := clitest.WriteModule(t, files)
				_, out, errOut := clitest.RunIn(t, dir, "--enable=races,locks,"+report.RuleUnlockedOutlier, "--confidence=unsupported", "./...")
				if strings.Contains(out, report.RuleUnlockedOutlier) != tc.want {
					t.Errorf("want %t, got:\n%s%s", tc.want, out, errOut)
				}
				for line := range strings.Lines(out) {
					if strings.HasPrefix(line, "store.go:") && !strings.Contains(line, "["+report.RuleUnlockedOutlier+"]") {
						t.Errorf("a finding about the lock itself: %s", line)
					}
				}
			})
		}
	}
}
