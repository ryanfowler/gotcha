package races_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

const foreignGuard = `package guard

import "sync"

var (
	on  bool
	all sync.Mutex
	Big = new(sync.Mutex)

	One, Two sync.Mutex

	first  = new(sync.Mutex)
	second = first
)

func Configure(v bool) { on = v }

func Enter(mu *sync.Mutex) { mu.Lock() }
func Leave(mu *sync.Mutex) { mu.Unlock() }

func Nothing(mu *sync.Mutex) {}
func Brief(mu *sync.Mutex)   { mu.Lock(); mu.Unlock() }
func First(a, b *sync.Mutex) { a.Lock() }

func EnterAny(l sync.Locker) { l.Lock() }
func LeaveAny(l sync.Locker) { l.Unlock() }

func EnterRead(mu *sync.RWMutex)  { mu.RLock() }
func LeaveRead(mu *sync.RWMutex)  { mu.RUnlock() }
func EnterWrite(mu *sync.RWMutex) { mu.Lock() }
func LeaveWrite(mu *sync.RWMutex) { mu.Unlock() }

// A caller does not see this condition.
func Perhaps(mu *sync.Mutex) { if on { mu.Lock() } }
func PerhapsLeave(mu *sync.Mutex) { if on { mu.Unlock() } }

func EnterIf(mu *sync.Mutex, really bool) { if really { mu.Lock() } }
func LeaveIf(mu *sync.Mutex, really bool) { if really { mu.Unlock() } }

func Attempt(mu *sync.Mutex) bool { return mu.TryLock() }

func EnterAll() { all.Lock() }
func LeaveAll() { all.Unlock() }
func EnterBig() { Big.Lock() }
func LeaveBig() { Big.Unlock() }

func EnterOne()    { One.Lock() }
func EnterFirst()  { first.Lock() }
func LeaveFirst()  { first.Unlock() }
func EnterSecond() { second.Lock() }
func LeaveSecond() { second.Unlock() }

type Gate struct{ mu sync.Mutex }

func (g *Gate) Enter() { g.mu.Lock() }
func (g *Gate) Leave() { g.mu.Unlock() }

type Shared struct{ mu *sync.Mutex }

func NewShared() *Shared { return &Shared{mu: new(sync.Mutex)} }

func (g *Shared) Enter() { g.mu.Lock() }
func (g *Shared) Leave() { g.mu.Unlock() }

type Box[T any] struct {
	mu sync.Mutex
	v  T
}

func (b *Box[T]) Enter() { b.mu.Lock() }
func (b *Box[T]) Leave() { b.mu.Unlock() }
`

// TestForeignLockHelpers checks accesses in two goroutines that helpers of another package protect, or not. The names of the helpers do
// not tell that they use a lock.
func TestForeignLockHelpers(t *testing.T) {
	tests := []struct {
		name string
		race bool
		// Each goroutine runs one of these.
		a, b string
	}{
		{"function", false, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", ""},
		{"deferred", false, "guard.Enter(&s.mu); defer guard.Leave(&s.mu); s.n++", ""},
		{"direct", false, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "s.mu.Lock(); s.n++; s.mu.Unlock()"},
		{"mixed", false, "guard.Enter(&s.mu); s.n++; s.mu.Unlock()", "s.mu.Lock(); s.n++; guard.Leave(&s.mu)"},
		{"method", false, "s.gate.Enter(); s.n++; s.gate.Leave()", ""},
		{"methodvalue", false, "enter := s.gate.Enter; enter(); s.n++; s.gate.Leave()", ""},
		{"embedded", false, "s.Gate.Enter(); s.n++; s.Leave()", "s.Enter(); s.n++; s.Gate.Leave()"},
		{"pointer", false, "s.ptr.Enter(); s.n++; s.ptr.Leave()", ""},
		{"inner", false, "s.shared.Enter(); s.n++; s.shared.Leave()", ""},
		{"generic", false, "s.box.Enter(); s.n++; s.box.Leave()", ""},
		{"locker", false, "guard.EnterAny(&s.mu); s.n++; guard.LeaveAny(&s.mu)", ""},
		{"hiddenvariable", false, "guard.EnterAll(); s.n++; guard.LeaveAll()", ""},
		{"variable", false, "guard.EnterBig(); s.n++; guard.LeaveBig()", "guard.Big.Lock(); s.n++; guard.Big.Unlock()"},
		{"samepointer", false, "guard.EnterFirst(); s.n++; guard.LeaveFirst()", "guard.EnterSecond(); s.n++; guard.LeaveSecond()"},
		{"write", false, "guard.EnterWrite(&s.rw); s.n++; guard.LeaveWrite(&s.rw)", "guard.EnterRead(&s.rw); println(s.n); guard.LeaveRead(&s.rw)"},
		{"asked", false, "guard.EnterIf(&s.mu, true); s.n++; guard.LeaveIf(&s.mu, true)", ""},
		{"attempt", false, "if guard.Attempt(&s.mu) { s.n++; guard.Leave(&s.mu) }", ""},
		{"far", false, "s.far.Add()", ""},

		{"nolock", true, "s.n++", "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)"},
		{"after", true, "guard.Enter(&s.mu); guard.Leave(&s.mu); s.n++", ""},
		{"aftermixed", true, "s.mu.Lock(); guard.Leave(&s.mu); s.n++", ""},
		{"aftermethod", true, "s.gate.Enter(); s.gate.Leave(); s.n++", ""},
		{"afterinner", true, "s.shared.Enter(); s.shared.Leave(); s.n++", ""},
		{"afterhiddenvariable", true, "guard.EnterAll(); guard.LeaveAll(); s.n++", ""},
		{"wrongmutex", true, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "guard.Enter(&s.other); s.n++; guard.Leave(&s.other)"},
		{"wrongargument", true, "guard.First(&s.mu, &s.other); s.n++; guard.Leave(&s.mu)", "guard.First(&s.other, &s.mu); s.n++; guard.Leave(&s.other)"},
		{"wrongrelease", false, "guard.Enter(&s.mu); guard.Leave(&s.other); s.n++; guard.Leave(&s.mu)", ""},
		{"wronggate", true, "s.gate.Enter(); s.n++; s.gate.Leave()", "s.Gate.Enter(); s.n++; s.Gate.Leave()"},
		{"wrongvariable", true, "guard.EnterOne(); s.n++; guard.One.Unlock()", "guard.Two.Lock(); s.n++; guard.Two.Unlock()"},
		{"readers", true, "guard.EnterRead(&s.rw); s.n++; guard.LeaveRead(&s.rw)", ""},
		{"nothing", true, "guard.Nothing(&s.mu); s.n++; guard.Nothing(&s.mu)", ""},
		{"brief", true, "guard.Brief(&s.mu); s.n++", ""},
		{"condition", true, "guard.Perhaps(&s.mu); s.n++; guard.PerhapsLeave(&s.mu)", ""},
		{"notasked", true, "guard.EnterIf(&s.mu, false); s.n++; guard.LeaveIf(&s.mu, false)", ""},
		{"attemptunused", true, "guard.Attempt(&s.mu); s.n++", ""},
		{"farafter", true, "s.far.AddAfter()", ""},
	}
	// The program calls each function: a caller that the analysis does not see can hold a lock of package guard.
	var code, calls strings.Builder
	code.WriteString(`package main

import (
	"far"
	"guard"
	"sync"
)

type store struct {
	guard.Gate
	mu, other sync.Mutex
	rw        sync.RWMutex
	gate      guard.Gate
	ptr       *guard.Gate
	shared    *guard.Shared
	box       guard.Box[int]
	far       far.Counter
	n         int
}

func newStore() *store { return &store{ptr: new(guard.Gate), shared: guard.NewShared()} }
`)
	for _, tt := range tests {
		if tt.b == "" {
			tt.b = tt.a
		}
		fmt.Fprintf(&code, "\nfunc run%[1]s() {\n\ts := newStore()\n\tgo func() { %[2]s }()\n\t%[3]s\n}\n", tt.name, tt.a, tt.b)
		fmt.Fprintf(&calls, "\trun%s()\n", tt.name)
	}
	fmt.Fprintf(&code, "\nfunc main() {\n%s}\n", &calls)
	dir := analyzertest.WriteFiles(t, map[string]string{
		"guard/guard.go": foreignGuard,
		"far/far.go": `package far

import (
	"guard"
	"sync"
)

type Counter struct {
	mu sync.Mutex
	N  int
}

func (c *Counter) Add()      { guard.Enter(&c.mu); c.N++; guard.Leave(&c.mu) }
func (c *Counter) AddAfter() { guard.Enter(&c.mu); guard.Leave(&c.mu); c.N++ }
`,
		"app/app.go": code.String(),
	})
	got := make(map[string]string)
	analyzer := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	for _, r := range analyzertest.Run(discard{t}, dir, analyzer, "app") {
		for _, f := range r.Result.(*races.Result).Findings {
			name, _, _ := strings.Cut(f.Symbol, ":")
			got[strings.TrimPrefix(name, "run")] = f.Confidence + ": " + f.Message
		}
	}
	for _, tt := range tests {
		if (got[tt.name] != "") != tt.race {
			t.Errorf("%s: race is %v, got finding %q", tt.name, tt.race, got[tt.name])
		}
	}
}
