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
	// The goroutine compares a bool with a constant. Its starter examines the argument.
	{name: "tickerfalse", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Wait(true) }

func Wait(ok bool) {
	t := time.NewTimer(time.Hour)
	go func(b bool) {
		if b == false {
			return
		}
		<-t.C
	}(ok)
	if ok {
		t.Stop()
	}
}
`},
	{name: "tickernottrue", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Wait(true) }

func Wait(ok bool) {
	t := time.NewTimer(time.Hour)
	go func(b bool) {
		if b != true {
			return
		}
		<-t.C
	}(ok)
	if ok == true {
		t.Stop()
	}
}
`},
	{name: "tickerfalseunused", code: `
func demo() { Wait(false) }

func Wait(ok bool) {
	t := time.NewTimer(time.Hour)
	go func(b bool) {
		if b == false {
			return
		}
		<-t.C
	}(ok)
	if !ok {
		t.Stop()
	}
}
`},
	{name: "tickernegated", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Wait(false) }

func Wait(ok bool) {
	t := time.NewTimer(time.Hour)
	go func(b bool) {
		if false == b {
			return
		}
		<-t.C
	}(!ok)
	if !ok {
		t.Stop()
	}
}
`},
	{name: "tickernegatedunused", code: `
func demo() { Wait(true) }

func Wait(ok bool) {
	t := time.NewTimer(time.Hour)
	go func(b bool) {
		if b == false {
			return
		}
		<-t.C
	}(!ok)
	if ok {
		t.Stop()
	}
}
`},
	{name: "tickerpointer", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Wait(new(int)) }

func Wait(p *int) {
	t := time.NewTimer(time.Hour)
	go func(q *int) {
		if q == nil {
			return
		}
		<-t.C
	}(p)
	if p != nil {
		t.Stop()
	}
}
`},
	{name: "tickerpointerunused", code: `
func demo() { Wait(nil) }

func Wait(p *int) {
	t := time.NewTimer(time.Hour)
	go func(q *int) {
		if q == nil {
			return
		}
		<-t.C
	}(p)
	if p == nil {
		t.Stop()
	}
}
`},
	{name: "tickernumber", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Wait(5) }

func Wait(n int) {
	t := time.NewTimer(time.Hour)
	go func(m int) {
		if m <= 0 {
			return
		}
		<-t.C
	}(n)
	if n > 3 {
		t.Stop()
	}
}
`},
	{name: "tickernumberunused", code: `
func demo() { Wait(0) }

func Wait(n int) {
	t := time.NewTimer(time.Hour)
	go func(m int) {
		if m <= 0 {
			return
		}
		<-t.C
	}(n)
	if n <= 0 {
		t.Stop()
	}
}
`},
	{name: "tickerequalunused", code: `
func demo() { Wait(1, 1) }

func Wait(a, b int) {
	t := time.NewTimer(time.Hour)
	go func(x, y int) {
		if x == y {
			return
		}
		<-t.C
	}(a, b)
	if a == b {
		t.Stop()
	}
}
`},
	// The same for a channel.
	{name: "channelfalse", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Wait(true) }

func Wait(ok bool) {
	in := make(chan int)
	go func(b bool) {
		if b == false {
			return
		}
		<-in
	}(ok)
	if ok {
		return
	}
	close(in)
}
`},
	{name: "channelnottrue", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Wait(true) }

func Wait(ok bool) {
	in := make(chan int)
	go func(b bool) {
		if b != true {
			return
		}
		<-in
	}(ok)
	if ok == true {
		return
	}
	close(in)
}
`},
	{name: "channelfalseunused", code: `
func demo() { Wait(false) }

func Wait(ok bool) {
	in := make(chan int)
	go func(b bool) {
		if b == false {
			return
		}
		<-in
	}(ok)
	if !ok {
		return
	}
	close(in)
}
`},
	{name: "channelpointer", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Wait(new(int)) }

func Wait(p *int) {
	in := make(chan int)
	go func(q *int) {
		if q == nil {
			return
		}
		<-in
	}(p)
	if p != nil {
		return
	}
	close(in)
}
`},
	{name: "channelpointerunused", code: `
func demo() { Wait(nil) }

func Wait(p *int) {
	in := make(chan int)
	go func(q *int) {
		if q == nil {
			return
		}
		<-in
	}(p)
	if p == nil {
		return
	}
	close(in)
}
`},
	{name: "channelnumber", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Wait(5) }

func Wait(n int) {
	in := make(chan int)
	go func(m int) {
		if m <= 0 {
			return
		}
		<-in
	}(n)
	if n > 3 {
		return
	}
	close(in)
}
`},
	{name: "channelnumberunused", code: `
func demo() { Wait(0) }

func Wait(n int) {
	in := make(chan int)
	go func(m int) {
		if m <= 0 {
			return
		}
		<-in
	}(n)
	if n <= 0 {
		return
	}
	close(in)
}
`},
	{name: "tickerfalsehelper", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Wait(true) }

func Wait(ok bool) {
	t := time.NewTimer(time.Hour)
	go func() { receive(t, ok) }()
	if ok {
		t.Stop()
	}
}

func receive(t *time.Timer, b bool) {
	if b == false {
		return
	}
	<-t.C
}
`},
	// The deferred receive also runs after the return.
	{name: "tickerdeferredreceive", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Wait(false) }

func Wait(ok bool) {
	t := time.NewTimer(time.Hour)
	go func() {
		defer func() { <-t.C }()
		if !ok {
			return
		}
		println(ok)
	}()
	t.Stop()
}
`},
	{name: "tickerdeferredexit", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { Wait() }

func Wait() {
	t := time.NewTimer(time.Hour)
	go func() {
		defer func() { <-t.C }()
		runtime.Goexit()
	}()
	t.Stop()
}
`},
	{name: "tickerdeferredunused", code: `
func demo() { Wait(false) }

func Wait(ok bool) {
	t := time.NewTimer(time.Hour)
	go func() {
		if !ok {
			return
		}
		defer func() { <-t.C }()
	}()
	if !ok {
		t.Stop()
	}
}
`},
}
