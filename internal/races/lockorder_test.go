package races_test

import (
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
