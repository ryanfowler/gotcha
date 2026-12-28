package races_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestLockAsOrder checks accesses that a lock puts in an order, although not both of them are under the lock. The race detector agrees with
// each case: it is silent for the programs without a finding, and it finds a race in the programs with a proven finding. A likely finding
// has an assumption about the lock or about a condition.
func TestLockAsOrder(t *testing.T) {
	t.Parallel()
	const start = `

import "sync"

type T struct {
	mu, other sync.Mutex
	rw        sync.RWMutex
	n         int
}

func use(int) {}

var flag bool

func coin() bool { return flag }

func acquire(mu *sync.Mutex, i int) {
	if i > 0 {
		acquireToo(mu, i-1)
	} else {
		mu.Lock()
	}
}

func acquireToo(mu *sync.Mutex, i int) {
	if i > 0 {
		acquire(mu, i-1)
	} else {
		mu.Lock()
	}
}

func release(mu *sync.Mutex) { mu.Unlock() }

func (t *T) section() {
	t.mu.Lock()
	defer t.mu.Unlock()
}

`
	cases := []struct{ name, confidence, code string }{
		// The caller holds the lock until after the write, and the goroutine waits for it.
		{"caller", "", `func (t *T) step() {
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(t.n)
	}()
	t.n = 1
}
func (t *T) Run() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}`},
		{"nowait", report.ConfidenceProven, `func (t *T) step() {
	go func() {
		use(t.n)
	}()
	t.n = 1
}
func (t *T) Run() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}`},
		{"otherlock", report.ConfidenceProven, `func (t *T) step() {
	go func() {
		t.other.Lock()
		t.other.Unlock()
		use(t.n)
	}()
	t.n = 1
}
func (t *T) Run() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}`},
		{"somepath", report.ConfidenceProven, `func (t *T) step() {
	go func() {
		if coin() {
			t.mu.Lock()
			t.mu.Unlock()
		}
		use(t.n)
	}()
	t.n = 1
}
func (t *T) Run() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}`},
		{"levels", "", `func (t *T) step() {
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(t.n)
	}()
	t.n = 1
}
func (t *T) mid() {
	t.step()
}
func (t *T) Run() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.mid()
}`},
		{"helper", "", `func (t *T) wait() {
	t.mu.Lock()
	defer t.mu.Unlock()
}
func (t *T) step() {
	go func() {
		t.wait()
		use(t.n)
	}()
	t.n = 1
}
func (t *T) Run() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}`},
		{"method", "", `func (t *T) loop() {
	t.mu.Lock()
	t.mu.Unlock()
	use(t.n)
}
func (t *T) step() {
	go t.loop()
	t.n = 1
}
func (t *T) Run() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}`},
		{"variable", "", `func (t *T) step() {
	n := 0
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(n)
	}()
	n = 1
	use(n)
}
func (t *T) Run() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}`},
		{"global", "", `var mu sync.Mutex

func (t *T) step() {
	go func() {
		mu.Lock()
		mu.Unlock()
		use(t.n)
	}()
	t.n = 1
}
func (t *T) Run() {
	mu.Lock()
	defer mu.Unlock()
	t.step()
}`},
		{"closure", "", `func (t *T) locked(f func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f()
}
func (t *T) Run() {
	t.locked(func() {
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(t.n)
	}()
	t.n = 1
	})
}`},

		// The write is not under the lock that the goroutine waits for.
		{"released", report.ConfidenceProven, `func (t *T) step() {
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(t.n)
	}()
	t.mu.Unlock()
	t.n = 1
	t.mu.Lock()
}
func (t *T) Run() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}`},
		{"takenagain", report.ConfidenceProven, `func (t *T) step() {
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(t.n)
	}()
	t.mu.Unlock()
	t.mu.Lock()
	t.n = 1
}
func (t *T) Run() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}`},
		{"midreleases", report.ConfidenceProven, `func (t *T) step() {
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(t.n)
	}()
	t.n = 1
}
func (t *T) mid() {
	t.mu.Unlock()
	t.step()
	t.mu.Lock()
}
func (t *T) Run() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.mid()
}`},
		{"calleereleases", report.ConfidenceProven, `func (t *T) set() {
	t.mu.Unlock()
	t.n = 1
	t.mu.Lock()
}
func (t *T) step() {
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(t.n)
	}()
	t.set()
}
func (t *T) Run() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}`},
		{"objects", report.ConfidenceLikely, `func (t *T) step(o *T) {
	go func() {
		o.mu.Lock()
		o.mu.Unlock()
		use(t.n)
	}()
	t.n = 1
}
func (t *T) Run() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step(new(T))
}`},

		// One caller does not hold the lock. The number of the other callers is not important.
		{"onecaller", report.ConfidenceProven, `func (t *T) step() {
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(t.n)
	}()
	t.n = 1
}
func (t *T) Run1() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}
func (t *T) Run2() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}
func (t *T) Run3() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}
func (t *T) Run4() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}
func (t *T) Run5() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}
func (t *T) Run6() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}
func (t *T) Run7() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}
func (t *T) Run8() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}
func (t *T) Run() { t.step() }`},
		{"async", report.ConfidenceProven, `func (t *T) step() {
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(t.n)
	}()
	t.n = 1
}
func (t *T) Run() {
	t.mu.Lock()
	go t.step()
	t.mu.Unlock()
}`},
		{"once", report.ConfidenceLikely, `func (t *T) step() {
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(t.n)
	}()
	t.n = 1
}
func (t *T) Run1() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}
func (t *T) Run2() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}
func (t *T) Run3() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}
func (t *T) Run4() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}
func (t *T) Run5() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}
func (t *T) Run6() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}
func (t *T) Run7() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}
func (t *T) Run8() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step()
}
func (t *T) Run() {
	var once sync.Once
	once.Do(t.step)
}`},
		{"sometimes", report.ConfidenceLikely, `func (t *T) step() {
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(t.n)
	}()
	t.n = 1
}
func (t *T) Run() {
	if coin() {
		t.mu.Lock()
		defer t.mu.Unlock()
	}
	t.step()
}`},

		// Not all callers are known.
		{"exported", report.ConfidenceLikely, `func (t *T) Step() {
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(t.n)
	}()
	t.n = 1
}
func (t *T) Run() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Step()
}`},
		{"value", report.ConfidenceLikely, `var step = (*T).step

func (t *T) step() {
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(t.n)
	}()
	t.n = 1
}
func (t *T) Run() {
	t.mu.Lock()
	defer t.mu.Unlock()
	step(t)
}`},
		{"nocaller", report.ConfidenceProven, `func (t *T) Step() {
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(t.n)
	}()
	t.n = 1
}`},

		// A read lock does not wait for a read lock.
		{"writeread", "", `func (t *T) step() {
	go func() {
		t.rw.RLock()
		t.rw.RUnlock()
		use(t.n)
	}()
	t.n = 1
}
func (t *T) Run() {
	t.rw.Lock()
	defer t.rw.Unlock()
	t.step()
}`},
		{"readwrite", "", `func (t *T) step() {
	go func() {
		t.rw.Lock()
		t.rw.Unlock()
		use(t.n)
	}()
	t.n = 1
}
func (t *T) Run() {
	t.rw.RLock()
	defer t.rw.RUnlock()
	t.step()
}`},
		{"readread", report.ConfidenceProven, `func (t *T) step() {
	go func() {
		t.rw.RLock()
		t.rw.RUnlock()
		use(t.n)
	}()
	t.n = 1
}
func (t *T) Run() {
	t.rw.RLock()
	defer t.rw.RUnlock()
	t.step()
}`},

		// The goroutine holds a different lock at its access.
		{"own", "", `func (t *T) Run() {
	t.mu.Lock()
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		t.other.Lock()
		defer t.other.Unlock()
		use(t.n)
	}()
	t.n = 1
	t.mu.Unlock()
}`},
		{"ownlate", report.ConfidenceProven, `func (t *T) Run() {
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		t.other.Lock()
		defer t.other.Unlock()
		use(t.n)
	}()
	t.mu.Lock()
	t.n = 1
	t.mu.Unlock()
}`},

		// The goroutine releases the lock for its starter.
		{"handover", "", `func (t *T) Run() {
	t.mu.Lock()
	go func() {
		t.n = 1
		t.mu.Unlock()
	}()
	t.mu.Lock()
	use(t.n)
	t.mu.Unlock()
}`},
		{"handoverstep", "", `func (t *T) step() {
	go func() {
		t.n = 1
		t.mu.Unlock()
	}()
}
func (t *T) Run() {
	t.mu.Lock()
	t.step()
	t.mu.Lock()
	use(t.n)
	t.mu.Unlock()
}`},

		// A caller in a different package can hold an exported lock.
		{"outside", report.ConfidenceLikely, `type S struct {
	Mu, mu sync.Mutex
	n      int
}
func (s *S) Start() {
	go func() {
		s.Mu.Lock()
		defer s.Mu.Unlock()
		use(s.n)
	}()
	s.n = 1
}`},
		{"outsidehidden", report.ConfidenceProven, `type S struct {
	Mu, mu sync.Mutex
	n      int
}
func (s *S) Start() {
	go func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		use(s.n)
	}()
	s.n = 1
}`},
		{"outsideknown", report.ConfidenceProven, `type S struct {
	Mu, mu sync.Mutex
	n      int
}
func (s *S) Start() {
	go func() {
		s.Mu.Lock()
		defer s.Mu.Unlock()
		use(s.n)
	}()
	s.n = 1
}
func Start(s *S) { s.Start() }`},
		{"nohandover", report.ConfidenceProven, `func (t *T) Run() {
	t.mu.Lock()
	go func() {
		t.n = 1
	}()
	t.mu.Unlock()
	t.mu.Lock()
	use(t.n)
	t.mu.Unlock()
}`},
	}
	const body = `func Run(c bool) {
	var mu, other sync.Mutex
	_ = &other
	n := 0
	BODY
}`
	local := func(name, confidence, code string) {
		cases = append(cases, struct{ name, confidence, code string }{name, confidence, strings.Replace(body, "BODY", code, 1)})
	}
	// One goroutine releases the lock for the other one, or for the starter. Other code can release it too, so this order is never sure.
	const after, section = "go func() { n = 1; mu.Unlock() }()", "go func() { mu.Lock(); use(n); mu.Unlock() }()"
	local("twogoroutines", report.ConfidenceLikely, "mu.Lock(); "+after+"; "+section)
	local("tworeverse", report.ConfidenceLikely, "mu.Lock(); "+section+"; "+after)
	local("twodefer", report.ConfidenceLikely, "mu.Lock(); go func() { defer mu.Unlock(); n = 1 }(); "+section)
	local("tworeleasefirst", report.ConfidenceProven, "mu.Lock(); go func() { mu.Unlock(); n = 1 }(); "+section)
	local("twostarter", report.ConfidenceProven, "mu.Lock(); go func() { n = 1; mu.Lock(); mu.Unlock() }(); "+section+"; mu.Unlock()")
	local("twolocks", report.ConfidenceProven, "mu.Lock(); "+after+"; go func() { other.Lock(); use(n); other.Unlock() }()")
	local("twosome", report.ConfidenceProven, "mu.Lock(); "+after+"; go func() { if c { mu.Lock(); defer mu.Unlock() }; use(n) }()")
	local("twofree", report.ConfidenceProven, "mu.Lock(); mu.Unlock(); go func() { n = 1 }(); "+section)
	const again = "mu.Lock(); use(n); mu.Unlock()"
	local("handoverlocal", report.ConfidenceLikely, "mu.Lock(); "+after+"; "+again)
	local("handoverdefer", report.ConfidenceLikely, "mu.Lock(); go func() { defer mu.Unlock(); n = 1 }(); "+again)
	local("handoverliteral", report.ConfidenceLikely, "mu.Lock(); go func() { defer func() { mu.Unlock() }(); n = 1 }(); "+again)
	local("handoverfirst", report.ConfidenceProven, "mu.Lock(); go func() { defer func() { n = 1 }(); defer mu.Unlock() }(); "+again)
	local("handoverlate", report.ConfidenceProven, "mu.Lock(); other.Lock(); go func() { defer mu.Unlock(); n = 1 }(); use(n); mu.Lock()")

	local("methodvalue", report.ConfidenceProven, "mu.Lock(); lock := mu.Lock; go func() { mu.Unlock(); n = 1 }(); lock(); use(n); mu.Unlock()")
	// The lock is behind a sync.Locker, a method value, or a function.
	const locker, value = "var l sync.Locker = &mu; l.Lock(); ", "lock, unlock := mu.Lock, mu.Unlock; lock(); "
	local("locker", report.ConfidenceLikely, locker+"go func() { defer l.Unlock(); n = 1 }(); l.Lock(); use(n)")
	local("lockertwo", report.ConfidenceLikely, locker+"go func() { defer l.Unlock(); n = 1 }(); go func() { l.Lock(); use(n) }()")
	local("lockerfirst", report.ConfidenceProven, locker+"go func() { l.Unlock(); n = 1 }(); l.Lock(); use(n)")
	local("value", report.ConfidenceLikely, value+"go func() { defer unlock(); n = 1 }(); lock(); use(n)")
	local("valuetwo", report.ConfidenceLikely, value+"go func() { defer unlock(); n = 1 }(); go func() { mu.Lock(); use(n) }()")
	local("named", report.ConfidenceLikely, "acquire(&mu, 2); go func() { n = 1; release(&mu) }(); acquire(&mu, 2); use(n)")
	local("namedtwo", report.ConfidenceLikely, "mu.Lock(); go func() { n = 1; release(&mu) }(); go func() { acquireToo(&mu, 1); use(n); release(&mu) }()")
	local("namedfirst", report.ConfidenceProven, "acquire(&mu, 2); go func() { release(&mu); n = 1 }(); acquire(&mu, 2); use(n)")
	local("namedstarter", report.ConfidenceProven, "acquire(&mu, 2); release(&mu); go func() { n = 1 }(); acquire(&mu, 2); use(n)")
	local("section", report.ConfidenceLikely, "_, _ = &mu, n; var t T; t.mu.Lock(); go func() { t.n = 1; t.mu.Unlock() }(); t.section(); use(t.n)")
	local("sectionfree", report.ConfidenceProven, "_, _ = &mu, n; var t T; t.section(); go func() { t.n = 1 }(); t.section(); use(t.n)")
	local("argument", report.ConfidenceLikely, "mu.Lock(); go func() { n = 1; func(m *sync.Mutex) { m.Unlock() }(&mu) }(); mu.Lock(); use(n)")
	// The starter releases the lock at its end, but only after its access.
	local("deferstarter", report.ConfidenceLikely, "mu.Lock(); defer mu.Unlock(); go func() { n = 1; mu.Unlock() }(); mu.Lock(); use(n)")
	local("defertwo", report.ConfidenceProven, "mu.Lock(); defer mu.Unlock(); go func() { n = 1 }(); "+section)
	// A third goroutine releases the lock.
	local("third", report.ConfidenceProven, "mu.Lock(); go func() { n = 1 }(); go func() { mu.Unlock() }(); mu.Lock(); use(n)")
	local("thirdwaits", report.ConfidenceLikely,
		"ch := make(chan int); mu.Lock(); go func() { n = 1; ch <- 1 }(); go func() { <-ch; mu.Unlock() }(); mu.Lock(); use(n)")
	// The literals call each other.
	const mutual = `var f, g func(int)
	f = func(i int) { if i > 0 { g(i - 1) } }
	g = func(i int) { if i > 0 { f(i - 1); return }; mu.Unlock() }
	mu.Lock()
	`
	local("mutual", report.ConfidenceLikely, mutual+"go func() { n = 1; g(2) }(); "+again)
	local("mutualdefer", report.ConfidenceLikely, strings.Replace(mutual, "{ g(i", "{ defer g(i", 1)+"go func() { defer g(2); n = 1 }(); "+again)
	local("mutualtwo", report.ConfidenceLikely, mutual+"go func() { n = 1; g(2) }(); "+section)
	local("mutualfirst", report.ConfidenceProven, mutual+"go func() { g(2); n = 1 }(); "+again)
	// Each literal calls the one before it two times, so there are 2^25 ways to the first one.
	chain := "f0 := func() {}\n"
	for i := range 25 {
		chain += strings.NewReplacer("I", strconv.Itoa(i), "J", strconv.Itoa(i+1)).Replace("fJ := func() { fI(); fI() }\n")
	}
	local("chain", report.ConfidenceLikely, chain+"mu.Lock(); go func() { n = 1; f25(); mu.Unlock() }(); "+again)

	// Each function has two callers, so there are 2^24 ways to step. The caller at the start holds the lock.
	wide := "func (t *T) step0() {\n\tgo func() { t.mu.Lock(); t.mu.Unlock(); use(t.n) }()\n\tt.n = 1\n}\n"
	for i := range 24 {
		wide += strings.NewReplacer("I", strconv.Itoa(i), "J", strconv.Itoa(i+1)).Replace(
			"func (t *T) aI() { t.stepI() }\nfunc (t *T) bI() { t.stepI() }\nfunc (t *T) stepJ() { t.aI(); t.bI() }\n")
	}
	cases = append(cases, struct{ name, confidence, code string }{"wide", report.ConfidenceLikely,
		wide + "func (t *T) Run() { t.mu.Lock(); defer t.mu.Unlock(); t.step24() }"})
	// The functions take 2^25 different locks.
	tree := "type Tree struct { a, b *Tree; mu sync.Mutex; n int }\nfunc visit0(t *Tree) { t.mu.Lock(); t.mu.Unlock() }\n"
	for i := range 25 {
		tree += strings.NewReplacer("I", strconv.Itoa(i), "J", strconv.Itoa(i+1)).Replace("func visitJ(t *Tree) { visitI(t.a); visitI(t.b) }\n")
	}
	cases = append(cases, struct{ name, confidence, code string }{"tree", report.ConfidenceLikely,
		tree + "func Run(t *Tree) { t.mu.Lock(); go func() { t.n = 1 }(); visit25(t); use(t.n) }"})

	files, want, pkgs := make(map[string]string), make(map[string]string), make([]string, 0, len(cases))
	for _, test := range cases {
		files[test.name+"/a.go"] = "package " + test.name + start + test.code + "\n"
		want[test.name] = test.confidence
		pkgs = append(pkgs, test.name)
	}
	analyzer := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	got := make(map[string]string)
	for _, r := range analyzertest.Run(discard{t}, analyzertest.WriteFiles(t, files), analyzer, pkgs...) {
		for _, f := range r.Result.(*races.Result).Findings {
			got[r.Pass.Pkg.Path()] = f.Confidence
		}
	}
	for _, name := range pkgs {
		if got[name] != want[name] {
			t.Errorf("%s: the finding is %q, want %q", name, got[name], want[name])
		}
	}
}
