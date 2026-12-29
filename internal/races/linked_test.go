package races_test

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestLinkedWait has programs in which a function of a different package possibly waits for the goroutine through an object that links
// them. The finding must have an assumption about this object. In the other programs, no object links them.
func TestLinkedWait(t *testing.T) {
	t.Parallel()
	dir := analyzertest.WriteFiles(t, map[string]string{
		"ext/ext.go": `package ext

import "sync"

type Group struct{ wg sync.WaitGroup }

func (g *Group) Add()            { g.wg.Add(1) }
func (g *Group) Done()           { g.wg.Done() }
func (g *Group) Wait()           { g.wg.Wait() }
func (g *Group) Limit(n int) int { return n }
func (g *Group) Err() error      { g.wg.Wait(); return nil }
func (g *Group) Count() int      { g.wg.Wait(); return 0 }

type Watcher struct{ ch chan int }

func NewWatcher() *Watcher             { return &Watcher{make(chan int)} }
func (w *Watcher) Run() error          { close(w.ch); return nil }
func (w *Watcher) Signals() <-chan int { return w.ch }
func First(ch <-chan int) error        { <-ch; return nil }
func Log(err error, c chan int)        { println(err, c) }

type End struct{ ch chan int }

func (e *End) Close()    { close(e.ch) }
func (e *End) Read()     { <-e.ch }
func Pipe() (r, w *End)  { ch := make(chan int); return &End{ch}, &End{ch} }
func Buffer(e *End) *End { return e }

type Conn interface{ Copy(to Conn) error }

type Stream interface {
	Close()
	Read()
}

func Streams() (r, w Stream) { return Pipe() }
func Call(f func())          { f() }

func Run(f func()) (wait func(), err error) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		f()
	}()
	return func() { wg.Wait() }, nil
}

func Do(f func()) <-chan int {
	ch := make(chan int)
	go func() { f(); ch <- 1 }()
	return ch
}
`,
		"link/link.go": `package link

import "ext"

func Pipe() {
	n := 0
	r, w := ext.Pipe()
	go func() {
		defer w.Close()
		n = 1
	}()
	r.Read()
	println(n) // want "n is read here and written"
}

func PipeInside() {
	n := 0
	r, w := ext.Pipe()
	go func() {
		defer w.Close()
		n = 1
	}()
	ext.Buffer(r).Read()
	println(n) // want "n is read here and written"
}

func PipeAgain(more bool) {
	n := 0
	r, w := ext.Pipe()
	if more {
		r, w = ext.Pipe()
	}
	go func() {
		n = 1
		w.Close()
	}()
	r.Read()
	println(n) // want "n is read here and written"
}

func Returned() {
	n := 0
	set := func() { n = 1 }
	wait, err := ext.Run(func() { set() })
	if err != nil {
		return
	}
	wait()
	println(n) // want "n is read here and written"
}

func Channel() {
	n := 0
	set := func() { n = 1 }
	done := ext.Do(func() { set() })
	<-done
	println(n) // want "n is read here and written"
}

func Group() {
	var g ext.Group
	n := 0
	g.Add()
	go func() {
		n = 1
		g.Done()
	}()
	g.Wait()
	println(n) // want "n is read here and written"
}

func GroupError() error {
	var g ext.Group
	n := 0
	g.Add()
	go func() {
		n = 1
		g.Done()
	}()
	if err := g.Err(); err != nil {
		return err
	}
	println(n) // want "n is read here and written"
	return nil
}

type runner struct {
	g ext.Group
	n int
}

func (r *runner) work() {
	r.n = 1
	r.g.Done()
}

func Field(r *runner) {
	r.g.Add()
	go r.work()
	r.g.Wait()
	println(r.n) // want "n is read here and written"
}

func (r *runner) end()  { r.g.Done() }
func (r *runner) wait() { r.g.Wait() }
func (r *runner) stop() { r.wait() }

// Functions of the package are around the calls of the group.
func Around(r *runner) {
	r.g.Add()
	go func() {
		defer r.end()
		r.n = 1
	}()
	r.stop()
	println(r.n) // want "n is read here and written"
}

type copier struct {
	r, w *ext.End
	n    int
}

func Fields() {
	r, w := ext.Pipe()
	c := &copier{r: r, w: w}
	go func() {
		defer c.w.Close()
		c.n = 1
	}()
	c.r.Read()
	println(c.n) // want "c.n is read here and written"
}

func MethodValues() {
	n := 0
	r, w := ext.Pipe()
	end, read := w.Close, r.Read
	go func() {
		defer end()
		n = 1
	}()
	read()
	println(n) // want "n is read here and written"
}

func InterfaceValues() {
	n := 0
	var r, w ext.Stream = ext.Streams()
	end, read := w.Close, r.Read
	go func() {
		n = 1
		ext.Call(end)
	}()
	ext.Call(read)
	println(n) // want "n is read here and written"
}

func Captured() {
	n := 0
	r, w := ext.Pipe()
	go func() {
		n = 1
		ext.Call(func() { w.Close() })
	}()
	ext.Call(func() { r.Read() })
	println(n) // want "n is read here and written"
}

func Receive() {
	n := 0
	w := ext.NewWatcher()
	go func() {
		n = 1
		w.Run()
	}()
	<-w.Signals()
	println(n) // want "n is read here and written"
}

func Select(other chan int) {
	n := 0
	w := ext.NewWatcher()
	go func() {
		n = 1
		w.Run()
	}()
	select {
	case <-w.Signals():
	case <-other:
		return
	}
	println(n) // want "n is read here and written"
}

func Range() {
	n := 0
	w := ext.NewWatcher()
	go func() {
		n = 1
		w.Run()
	}()
	for range w.Signals() {
	}
	println(n) // want "n is read here and written"
}

func signal(w *ext.Watcher) { <-w.Signals() }

func ReceiveInside() {
	n := 0
	w := ext.NewWatcher()
	go func() {
		n = 1
		w.Run()
	}()
	signal(w)
	println(n) // want "n is read here and written"
}
`,
		"free/free.go": `package free

import "ext"

// The goroutine closes a different pipe.
func OtherPipe() {
	n := 0
	r, _ := ext.Pipe()
	_, w := ext.Pipe()
	go func() {
		defer w.Close()
		n = 1
	}()
	r.Read()
	println(n) // want "n is read here and written"
}

// The goroutine uses the pipe only before its access.
func Before() {
	n := 0
	r, w := ext.Pipe()
	go func() {
		w.Close()
		n = 1
	}()
	r.Read()
	println(n) // want "n is read here and written"
}

// Two goroutines copy between two connections.
func Copies(a, b ext.Conn) {
	var err error
	go func() { err = a.Copy(b) }()
	err = b.Copy(a) // want "err is written here"
	println(err)
}

type view struct {
	g ext.Group
	n int
}

func title(g *ext.Group) { println(g.Limit(1)) }

func (v *view) work() {
	v.n = 1
	v.show()
	println(v.g.Limit(2))
}

func (v *view) show() { ext.Log(nil, nil) }

// The object with the memory is not a link, and neither is an object that a function only gets.
func Owner(v *view) {
	go v.work()
	v.show()
	title(&v.g)
	println(v.n) // want "n is read here and written"
}

type progress struct {
	n    int
	a, b ext.Group
}

func newProgress() *progress {
	p := &progress{}
	go p.show()
	return p
}

func (p *progress) show() {
	println(p.n)
	p.a.Done()
}

func (p *progress) log() { p.b.Wait() }

// The call that starts the goroutine returns an object, and not a function or a channel.
func Timer() {
	p := newProgress()
	p.log()
	p.n++ // want "progress.n is written here"
}

// A method that returns a value seldom has only the purpose to wait.
func Value() {
	var g ext.Group
	n := 0
	go func() {
		n = 1
		g.Done()
	}()
	println(g.Count())
	println(n) // want "n is read here and written"
}

// The channel comes from an other object.
func OtherWatcher() {
	n := 0
	w, other := ext.NewWatcher(), ext.NewWatcher()
	go func() {
		n = 1
		w.Run()
	}()
	<-other.Signals()
	println(n) // want "n is read here and written"
}

// The fields have the ends of different pipes.
func OtherFields() {
	n := 0
	r, _ := ext.Pipe()
	_, w := ext.Pipe()
	c := &pipes{r: r, w: w}
	go func() {
		defer c.w.Close()
		n = 1
	}()
	c.r.Read()
	println(n) // want "n is read here and written"
}

type pipes struct{ r, w *ext.End }

func OtherGroup() {
	var g, h ext.Group
	n := 0
	go func() {
		n = 1
		g.Done()
	}()
	h.Wait()
	println(n) // want "n is read here and written"
}
`,
	})
	a := diagOnly(races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true, report.RuleUnrelatedWait: true}}))
	for pkg, count := range map[string]int{"link": 17, "free": 9} {
		findings := analyzertest.Run(t, dir, a, pkg)[0].Result.(*races.Result).Findings
		if len(findings) != count {
			t.Errorf("package %s has %d findings, want %d", pkg, len(findings), count)
		}
		for _, f := range findings {
			text := strings.Join(f.Impact.Assumptions, "\n")
			linked := strings.Contains(text, " through an object that both use.") || strings.Contains(text, " returns gives no signal of ")
			if linked != (pkg == "link") {
				t.Errorf("%s: %s has the assumptions\n%s", pkg, f.Symbol, text)
			}
		}
	}
}

// TestLinkedWaitNames has a goroutine with two reads of err. Only the first one has an order, because the function that gives the signal
// comes after it. The finding must name the other one.
func TestLinkedWaitNames(t *testing.T) {
	t.Parallel()
	runConfig(t, map[string]string{
		"ext/ext.go": `package ext

type Watcher struct{ ch chan int }

func NewWatcher() *Watcher             { return &Watcher{make(chan int)} }
func (w *Watcher) Run(err error) error { close(w.ch); return err }
func (w *Watcher) Signals() <-chan int { return w.ch }
func First(ch <-chan int) error        { <-ch; return nil }
func Log(err error)                    { println(err) }
`,
		"names/names.go": `package names

import "ext"

func Watch() error {
	w := ext.NewWatcher()
	var err error
	go func() {
		if w.Run(err) != nil {
			ext.Log(err)
		}
	}()
	err = ext.First(w.Signals()) // want "err is written here and read at names.go:10 "
	return err
}
`,
	}, races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true, report.RuleUnrelatedWait: true}}, "names")
}
