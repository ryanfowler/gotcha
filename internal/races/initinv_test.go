package races_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestInitInvariants(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		// Reduced NATS regression: se.acc is always non-nil by constructor invariant,
		// so the `if se.acc == nil` branch reading se.rtmr without lock is unreachable.
		"nats_safe/nats.go": `package nats_safe

import (
	"sync"
	"time"
)

type account struct {
	mu sync.Mutex
}

type serviceExport struct {
	mu         sync.Mutex
	acc        *account
	respThresh time.Duration
	rtmr       *time.Timer
}

func AddServiceExport() *serviceExport {
	a := &account{}
	se := &serviceExport{
		acc:        a,
		respThresh: time.Second,
	}
	se.setResponseThresholdTimer()
	return se
}

func (se *serviceExport) setResponseThresholdTimer() {
	se.mu.Lock()
	defer se.mu.Unlock()
	se.rtmr = time.AfterFunc(se.respThresh, se.checkExpiredResponses)
}

func (se *serviceExport) checkExpiredResponses() {
	if se.acc == nil {
		if se.rtmr != nil {
			se.rtmr.Stop()
		}
		return
	}
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.rtmr != nil {
		se.rtmr.Stop()
	}
}
`,
		// Variant A: an alternate constructor leaves acc nil, so the race is reachable.
		"nats_nil_ctor/nats.go": `package nats_nil_ctor

import (
	"sync"
	"time"
)

type account struct{ mu sync.Mutex }

type serviceExport struct {
	mu         sync.Mutex
	acc        *account
	respThresh time.Duration
	rtmr       *time.Timer
}

func AddServiceExport() *serviceExport {
	se := &serviceExport{acc: &account{}, respThresh: time.Second}
	se.setResponseThresholdTimer()
	return se
}

func NewEmptyExport() *serviceExport {
	return &serviceExport{respThresh: time.Second}
}

func (se *serviceExport) setResponseThresholdTimer() {
	se.mu.Lock()
	defer se.mu.Unlock()
	se.rtmr = time.AfterFunc(se.respThresh, se.checkExpiredResponses) // want "se.rtmr is written here after the timer starts"
}

func (se *serviceExport) checkExpiredResponses() {
	if se.acc == nil {
		if se.rtmr != nil {
			se.rtmr.Stop()
		}
		return
	}
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.rtmr != nil {
		se.rtmr.Stop()
	}
}
`,
		// Variant B: acc is reset to nil after publication.
		"nats_reset/nats.go": `package nats_reset

import (
	"sync"
	"time"
)

type account struct{ mu sync.Mutex }

type serviceExport struct {
	mu         sync.Mutex
	acc        *account
	respThresh time.Duration
	rtmr       *time.Timer
}

func AddServiceExport() *serviceExport {
	se := &serviceExport{acc: &account{}, respThresh: time.Second}
	se.setResponseThresholdTimer()
	return se
}

func (se *serviceExport) Reset() { se.acc = nil }

func (se *serviceExport) setResponseThresholdTimer() {
	se.mu.Lock()
	defer se.mu.Unlock()
	se.rtmr = time.AfterFunc(se.respThresh, se.checkExpiredResponses) // want "se.rtmr is written here after the timer starts"
}

func (se *serviceExport) checkExpiredResponses() {
	if se.acc == nil {
		if se.rtmr != nil {
			se.rtmr.Stop()
		}
		return
	}
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.rtmr != nil {
		se.rtmr.Stop()
	}
}
`,
		// Variant C: package-level initializer creates zero-field &serviceExport{}.
		"nats_pkginit/nats.go": `package nats_pkginit

import (
	"sync"
	"time"
)

type account struct{ mu sync.Mutex }

type serviceExport struct {
	mu         sync.Mutex
	acc        *account
	respThresh time.Duration
	rtmr       *time.Timer
}

var zeroExport = &serviceExport{respThresh: time.Second}

func AddServiceExport() *serviceExport {
	se := &serviceExport{acc: &account{}, respThresh: time.Second}
	se.setResponseThresholdTimer()
	return se
}

func (se *serviceExport) setResponseThresholdTimer() {
	se.mu.Lock()
	defer se.mu.Unlock()
	se.rtmr = time.AfterFunc(se.respThresh, se.checkExpiredResponses) // want "se.rtmr is written here after the timer starts"
}

func (se *serviceExport) checkExpiredResponses() {
	if se.acc == nil {
		if se.rtmr != nil {
			se.rtmr.Stop()
		}
		return
	}
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.rtmr != nil {
		se.rtmr.Stop()
	}
}
`,
		// Variant D: twin-type conversion mutates acc via ChangeType.
		"nats_twin/nats.go": `package nats_twin

import (
	"sync"
	"time"
)

type account struct{ mu sync.Mutex }

type serviceExport struct {
	mu         sync.Mutex
	acc        *account
	respThresh time.Duration
	rtmr       *time.Timer
}

type twin serviceExport

func AddServiceExport() *serviceExport {
	se := &serviceExport{acc: &account{}, respThresh: time.Second}
	se.setResponseThresholdTimer()
	return se
}

func BreakIt(se *serviceExport) { (*twin)(se).acc = nil }

func (se *serviceExport) setResponseThresholdTimer() {
	se.mu.Lock()
	defer se.mu.Unlock()
	se.rtmr = time.AfterFunc(se.respThresh, se.checkExpiredResponses) // want "se.rtmr is written here after the timer starts"
}

func (se *serviceExport) checkExpiredResponses() {
	if se.acc == nil {
		if se.rtmr != nil {
			se.rtmr.Stop()
		}
		return
	}
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.rtmr != nil {
		se.rtmr.Stop()
	}
}
`,
		// Variant E: generic zero[serviceExport]() allocates zero-valued struct.
		"nats_generic/nats.go": `package nats_generic

import (
	"sync"
	"time"
)

type account struct{ mu sync.Mutex }

type serviceExport struct {
	mu         sync.Mutex
	acc        *account
	respThresh time.Duration
	rtmr       *time.Timer
}

func zero[T any]() *T { return new(T) }

func AddServiceExport() *serviceExport {
	_ = zero[serviceExport]()
	se := &serviceExport{acc: &account{}, respThresh: time.Second}
	se.setResponseThresholdTimer()
	return se
}

func (se *serviceExport) setResponseThresholdTimer() {
	se.mu.Lock()
	defer se.mu.Unlock()
	se.rtmr = time.AfterFunc(se.respThresh, se.checkExpiredResponses) // want "se.rtmr is written here after the timer starts"
}

func (se *serviceExport) checkExpiredResponses() {
	if se.acc == nil {
		if se.rtmr != nil {
			se.rtmr.Stop()
		}
		return
	}
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.rtmr != nil {
		se.rtmr.Stop()
	}
}
`,
		// Variant F: publication before initialization invalidates invariant.
		"nats_pub_before_init/nats.go": `package nats_pub_before_init

import (
	"sync"
	"time"
)

type account struct{ mu sync.Mutex }

type serviceExport struct {
	mu         sync.Mutex
	acc        *account
	respThresh time.Duration
	rtmr       *time.Timer
}

func publish(se *serviceExport) { se.setResponseThresholdTimer() }

func AddServiceExport() *serviceExport {
	se := &serviceExport{respThresh: time.Second}
	publish(se)
	se.acc = &account{} // want "serviceExport.acc is written here"
	return se
}

func (se *serviceExport) setResponseThresholdTimer() {
	se.mu.Lock()
	defer se.mu.Unlock()
	se.rtmr = time.AfterFunc(se.respThresh, se.checkExpiredResponses) // want "se.rtmr is written here after the timer starts"
}

func (se *serviceExport) checkExpiredResponses() {
	if se.acc == nil {
		if se.rtmr != nil {
			se.rtmr.Stop()
		}
		return
	}
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.rtmr != nil {
		se.rtmr.Stop()
	}
}
`,
		// Variant G: boolean flag invariant (always true -> safe).
		"bool_safe/flag.go": `package bool_safe

import (
	"sync"
	"time"
)

type worker struct {
	mu      sync.Mutex
	enabled bool
	tmr     *time.Timer
}

func NewWorker() *worker {
	w := &worker{enabled: true}
	w.start()
	return w
}

func (w *worker) start() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.tmr = time.AfterFunc(time.Second, w.tick)
}

func (w *worker) tick() {
	if !w.enabled {
		if w.tmr != nil {
			w.tmr.Stop()
		}
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.tmr != nil {
		w.tmr.Stop()
	}
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	analyzertest.Run(t, dir, diagOnly(a),
		"nats_safe",
		"nats_nil_ctor",
		"nats_reset",
		"nats_pkginit",
		"nats_twin",
		"nats_generic",
		"nats_pub_before_init",
		"bool_safe",
	)
}
