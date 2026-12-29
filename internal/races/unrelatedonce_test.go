package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestUnrelatedWaitAndOnce has two accesses in a different package that a sync.Once orders, and near forms without such an order.
func TestUnrelatedWaitAndOnce(t *testing.T) {
	t.Parallel()
	runConfig(t, map[string]string{
		"fence/fence.go": `package fence

import "sync"

type Fence struct {
	setup, release sync.Once
	done           chan struct{}
	name           string
}

func (f *Fence) init() { f.setup.Do(func() { f.done = make(chan struct{}) }) }

func (f *Fence) Release() {
	f.init()
	f.release.Do(func() { close(f.done) })
}

func (f *Fence) Released() bool {
	f.init()
	select {
	case <-f.done:
		return true
	default:
		return false
	}
}

// Peek reads the field before the call of Do.
func (f *Fence) Peek() bool {
	open := f.done != nil
	f.init()
	return open
}

// Maybe calls Do only in some runs.
func (f *Fence) Maybe(ready bool) bool {
	if !ready {
		f.init()
	}
	return f.done != nil
}

// Other calls Do of a different sync.Once.
func (f *Fence) Other() bool {
	f.release.Do(func() {})
	return f.done != nil
}

// Name is only in the function of Do. It runs one time.
func (f *Fence) Name() { f.setup.Do(func() { f.name = "fence" }) }

// Rename writes after Do.
func (f *Fence) Rename() { f.init(); f.name = "other" }

// Later starts a goroutine in the function of Do. The write can come after the end of Do.
func (f *Fence) Later() { f.setup.Do(func() { go func() { f.name = "later" }() }) }

// Two has two sync.Once values with one name.
type Two struct {
	setup sync.Once
	inner part
	name  string
}

type part struct {
	setup sync.Once
	name  string
}

func (t *Two) Set()        { t.inner.setup.Do(func() { t.name = "two" }) }
func (t *Two) Get() string { t.setup.Do(func() {}); return t.name }

// Shared gets the sync.Once from its caller.
type Shared struct {
	setup *sync.Once
	name  string
}

func NewShared(once *sync.Once) *Shared { return &Shared{setup: once} }

func (s *Shared) Set()        { s.setup.Do(func() { s.name = "shared" }) }
func (s *Shared) Get() string { s.setup.Do(func() {}); return s.name }

// Again can run its function more than one time.
type Again struct {
	setup sync.Once
	name  string
}

func (a *Again) Reset()      { a.setup = sync.Once{} }
func (a *Again) Set()        { a.setup.Do(func() { a.name = "again" }) }
func (a *Again) Get() string { a.setup.Do(func() {}); return a.name }

// Inner replaces a struct that also has a sync.Once with this name.
func (t *Two) Inner() { t.setup.Do(func() { t.inner = part{name: "inner"} }) }
func (t *Two) InnerName() string {
	t.inner.setup.Do(func() {})
	return t.inner.name
}

// List has a sync.Once in each element.
type List struct{ all []Fence }

func (l *List) Set() {
	for i := range l.all {
		f := &l.all[i]
		f.setup.Do(func() { f.name = "list" })
	}
}

func (l *List) Show() {
	for i := range l.all {
		l.all[i].setup.Do(func() {})
		for k := range l.all {
			println(l.all[k].name)
		}
	}
}

// Open has a sync.Once that each package can replace.
type Open struct {
	Setup sync.Once
	name  string
}

func (o *Open) Set()        { o.Setup.Do(func() { o.name = "open" }) }
func (o *Open) Get() string { o.Setup.Do(func() {}); return o.name }

// Early possibly reads the field before Do, and always after it.
func (f *Fence) Early(ready bool) {
	if ready {
		println(f.done)
	}
	f.init()
	println(f.done)
}

// AtEnd reads the field in a deferred call. If step panics, no call of Do comes first.
func (f *Fence) AtEnd(step func()) {
	defer func() { println(f.done) }()
	step()
	f.init()
}

// AfterInit reads the field in a deferred call that needs the end of Do.
func (f *Fence) AfterInit(step func()) {
	f.init()
	defer func() { println(f.done) }()
	step()
}

// Dir makes the directory at the first call.
type Dir struct {
	once sync.Once
	path string
}

func (d *Dir) Path() string {
	d.once.Do(func() { d.path = "dir" })
	return d.path
}
`,
		"wait/wait.go": `package wait

import "fence"

func ReleaseTwice(step func()) bool {
	f := &fence.Fence{}
	go func() { step(); f.Release() }()
	step()
	return f.Released()
}

func Dirs(n int, step func()) {
	d := &fence.Dir{}
	for range n {
		go func() {
			step()
			println(d.Path())
		}()
		step()
	}
}

func AfterInit(step func()) {
	f := &fence.Fence{}
	go func() { step(); f.Release() }()
	step()
	f.AfterInit(step)
}

func AtEnd(step func()) {
	f := &fence.Fence{}
	go func() { step(); f.Release() }()
	step()
	f.AtEnd(step) // want "f.done is read here and written"
}

func Peek(step func()) bool {
	f := &fence.Fence{}
	go func() { step(); f.Release() }()
	step()
	return f.Peek() // want "f.done is read here and written"
}

func Maybe(step func(), ready bool) bool {
	f := &fence.Fence{}
	go func() { step(); f.Release() }()
	step()
	return f.Maybe(ready) // want "f.done is read here and written"
}

func Other(step func()) bool {
	f := &fence.Fence{}
	go func() { step(); f.Release() }()
	step()
	return f.Other() // want "f.done is read here and written"
}

func Rename(step func()) {
	f := &fence.Fence{}
	go func() { step(); f.Rename() }()
	step()
	f.Rename() // want "f.name is written here and written"
}

func Later(step func()) {
	f := &fence.Fence{}
	go func() { step(); f.Later() }()
	step()
	f.Rename()
}

func Two(step func()) string {
	x := &fence.Two{}
	go func() { step(); x.Set() }()
	step()
	return x.Get() // want "x.name is read here and written"
}

func Shared(step func()) string {
	x := fence.NewShared(nil)
	go func() { step(); x.Set() }()
	step()
	return x.Get() // want "x.name is read here and written"
}

func Again(step func()) string {
	x := &fence.Again{}
	go func() { step(); x.Set() }()
	step()
	return x.Get() // want "x.name is read here and written"
}

func Inner(step func()) {
	x := &fence.Two{}
	go func() { step(); x.Inner() }()
	step()
	x.InnerName() // want "x.* is read here and written"
}

func Open(step func()) {
	x := &fence.Open{}
	go func() { step(); x.Set() }()
	step()
	x.Get() // want "x.* is read here and written"
}

func Early(step func()) {
	x := &fence.Fence{}
	go func() { step(); x.Release() }()
	step()
	x.Early(true) // want "x.* is read here and written"
}

func List(step func()) {
	x := &fence.List{}
	go func() { step(); x.Set() }()
	step()
	x.Show() // want "x.* is read here and written"
}

// Two objects have two sync.Once values.
func TwoObjects(step func(), other *fence.Fence) bool {
	f := &fence.Fence{}
	go func() { step(); f.Release() }()
	step()
	other.Released()
	return f.Peek() // want "f.done is read here and written"
}
`,
	}, races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true, report.RuleUnrelatedWait: true}}, "fence", "wait")
}
