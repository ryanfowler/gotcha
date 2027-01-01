package prooftest

import "github.com/ryanfowler/gotcha/internal/report"

// tickerCases have a goroutine that waits for a ticker, and a call of Stop. The goroutine stays only if this call can run after its start.
var tickerCases = []pathCase{
	{name: "tickerfield", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
type Watcher struct{ t *time.Ticker }

func demo() { w := New(); time.Sleep(5 * time.Millisecond); w.Close() }

func New() *Watcher {
	w := &Watcher{t: time.NewTicker(time.Millisecond)}
	go w.loop()
	return w
}

func (w *Watcher) loop() { for range w.t.C {} }

func (w *Watcher) Close() {
	if w.t != nil {
		w.t.Stop()
	}
}
`},
	{name: "tickerliteral", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Run(func() { time.Sleep(5 * time.Millisecond) }) }

func Run(wait func()) {
	t := time.NewTicker(time.Millisecond)
	defer func() { t.Stop() }()
	go func() { for range t.C {} }()
	wait()
}
`},
	// Stop runs only before the go statement.
	{name: "tickersetup", code: `
func demo() { Start(func() error { return os.ErrInvalid }) }

func Start(setup func() error) error {
	t := time.NewTicker(time.Millisecond)
	if err := setup(); err != nil {
		t.Stop()
		return err
	}
	go func() { for range t.C {} }()
	return nil
}
`},
	// Each iteration has its own ticker.
	{name: "tickerloop", code: `
func demo() { Start(func(i int) error { return os.ErrInvalid }) }

func Start(setup func(i int) error) {
	for i := range 3 {
		t := time.NewTicker(time.Millisecond)
		if setup(i) != nil {
			t.Stop()
			continue
		}
		go func() { for range t.C {} }()
	}
}
`},
	// The goroutine ended before the function calls release.
	{name: "tickerended", code: `
type delay struct {
	t    *time.Timer
	done chan struct{}
}

func demo() { Sleep(time.Millisecond) }

func Sleep(d time.Duration) {
	s := &delay{t: time.NewTimer(d), done: make(chan struct{})}
	go s.wait()
	<-s.done
	s.release()
}

func (s *delay) wait()    { <-s.t.C; close(s.done) }
func (s *delay) release() { s.t.Stop() }
`},
	{name: "tickernamed", rule: report.RuleGoroutineLeak, code: `
func demo() { Start(func() error { return os.ErrInvalid }) }

func Start(setup func() error) (err error) {
	t := time.NewTicker(time.Millisecond)
	defer func() {
		if err != nil {
			t.Stop()
		}
	}()
	if err = setup(); err != nil {
		return err
	}
	go func() { for range t.C {} }()
	return nil
}
`},
	// Probe has a different object.
	{name: "tickerobject", rule: report.RuleGoroutineLeak, code: `
type Watcher struct{ t *time.Ticker }

func demo() { Probe() }

func (w *Watcher) Run() {
	w.t = time.NewTicker(time.Millisecond)
	go func() { for range w.t.C {} }()
}

func Probe() {
	p := &Watcher{t: time.NewTicker(time.Millisecond)}
	<-p.t.C
	p.t.Stop()
}
`},
	// The function closes the other object.
	{name: "tickerother", code: `
type watcher struct{ t *time.Ticker }

func (w *watcher) run() {
	defer w.t.Stop()
	time.Sleep(time.Millisecond)
}

func (w *watcher) start() { go func() { for range w.t.C {} }() }

func demo() { both(false) }

func both(on bool) {
	a := &watcher{t: time.NewTicker(time.Millisecond)}
	b := &watcher{t: time.NewTicker(time.Millisecond)}
	if on {
		a.start()
	}
	b.run()
}
`},
	// Close knows that the goroutine runs.
	{name: "tickerknown", rule: report.RuleGoroutineLeak, code: `
type Watcher struct {
	t  *time.Ticker
	on bool
}

func demo() { New().Close() }

func New() *Watcher { return &Watcher{t: time.NewTicker(time.Millisecond)} }

func (w *Watcher) Run() {
	w.on = true
	go func() { for range w.t.C {} }()
}

func (w *Watcher) Close() {
	if !w.on {
		w.t.Stop()
	}
}
`},
	// The goroutine ends before the receive in each run that stops the timer.
	{name: "tickerunused", code: `
func demo() { Wait(0) }

func Wait(d time.Duration) {
	t := time.NewTimer(time.Hour)
	go func() {
		if d <= 0 {
			return
		}
		<-t.C
	}()
	if d <= 0 {
		t.Stop()
	}
}
`},
	{name: "tickerunusedhelper", code: `
func demo() { Wait(0) }

func Wait(d time.Duration) {
	t := time.NewTimer(time.Hour)
	go func() {
		if d <= 0 {
			return
		}
		receive(t)
	}()
	if d <= 0 {
		t.Stop()
	}
}

func receive(t *time.Timer) { <-t.C }
`},
	{name: "tickerunuseddefer", code: `
func demo() { Wait(0) }

func Wait(d time.Duration) {
	t := time.NewTimer(time.Hour)
	go func() {
		if d <= 0 {
			return
		}
		<-t.C
	}()
	if d <= 0 {
		defer t.Stop()
	}
}
`},
	// The goroutine closes end only if it does not wait.
	{name: "tickerunusedsignal", code: `
func demo() { Wait(0) }

func Wait(d time.Duration) {
	t := time.NewTicker(time.Millisecond)
	end := make(chan struct{})
	go func() {
		if d <= 0 {
			close(end)
			return
		}
		for range t.C {
		}
	}()
	select {
	case <-end:
		t.Stop()
	case <-time.After(5 * time.Millisecond):
	}
}
`},
	// A value fulfills both conditions.
	{name: "tickerused", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Wait(3) }

func Wait(d time.Duration) {
	t := time.NewTimer(time.Hour)
	go func() {
		if d <= 0 {
			return
		}
		<-t.C
	}()
	if d < 5 {
		t.Stop()
	}
}
`},
	{name: "tickeruseddefer", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Wait(3) }

func Wait(d time.Duration) {
	t := time.NewTimer(time.Hour)
	defer t.Stop()
	go func() {
		if d <= 0 {
			return
		}
		<-t.C
	}()
	if d <= 0 {
		return
	}
	println(d)
}
`},
	{name: "tickeralways", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Wait(0) }

func Wait(d time.Duration) {
	t := time.NewTimer(time.Hour)
	go func() { <-t.C }()
	if d <= 0 {
		t.Stop()
	}
}
`},
}
