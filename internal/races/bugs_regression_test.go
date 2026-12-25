package races_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestLocalLockLikeNamesDoNotSuppressRaces is a regression test for Bug 1:
// local functions whose names contain "lock" or "acquire" (e.g. readBlock,
// clock, acquireToken) must not taint callers with unknownLock when lockset
// proves they acquire no lock.
func TestLocalLockLikeNamesDoNotSuppressRaces(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"lockname/lockname.go": `package lockname

import (
	"sync"
	"time"
)

func readBlock() int    { return 42 }
func clock() int        { return 1 }
func acquireToken() int { return 7 }

type reader struct {
	mu sync.Mutex
	v  int
}

func (r *reader) readBlock() int { return 99 }

func (r *reader) lockedRead() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.v
}

func (r *reader) withLock(fn func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fn()
}

type blocker interface {
	readBlock() int
}

func takeLock(mu *sync.Mutex) {
	mu.Lock()
}

type customLocker interface {
	lock()
	unlock()
}

type chanMutex struct {
	ch chan struct{}
}

func (m *chanMutex) lock() {
	select {
	case <-m.ch:
	}
}

func (m *chanMutex) unlock() {
	m.ch <- struct{}{}
}

func RaceAfterReadBlock() int {
	_ = readBlock()
	x := 0
	go func() {
		x = 1
	}()
	x = 2 // want "x is written here and written"
	return x
}

func RaceAfterClock() int {
	_ = clock()
	x := 0
	go func() {
		x = 1
	}()
	x = 2 // want "x is written here and written"
	return x
}

func RaceAfterAcquireToken() int {
	_ = acquireToken()
	x := 0
	go func() {
		x = 1
	}()
	x = 2 // want "x is written here and written"
	return x
}

func RaceAfterLockedRead(r *reader) int {
	_ = r.lockedRead()
	x := 0
	go func() {
		x = 1
	}()
	x = 2 // want "x is written here and written"
	return x
}

func RaceAfterWithLock(r *reader) int {
	r.withLock(func() {})
	x := 0
	go func() {
		x = 1
	}()
	x = 2 // want "x is written here and written"
	return x
}

func RaceAfterBoundReadBlock() int {
	r := &reader{}
	fn := r.readBlock
	_ = fn()
	x := 0
	go func() {
		x = 1
	}()
	x = 2 // want "x is written here and written"
	return x
}

func RaceAfterInterfaceReadBlock() int {
	var b blocker = &reader{}
	_ = b.readBlock()
	x := 0
	go func() {
		x = 1
	}()
	x = 2 // want "x is written here and written"
	return x
}

func SafeWhenLocalActuallyLocks() int {
	var mu sync.Mutex
	x := 0
	go func() {
		takeLock(&mu)
		x = 1
		mu.Unlock()
	}()
	mu.Lock()
	x = 2
	v := x
	mu.Unlock()
	return v
}

// Safe: custom channel-based lock (like internal/nettest/conn.go) serializes
// timer assignment with the AfterFunc callback.
func SafeCustomChannelMutexAfterFunc(d time.Duration) *time.Timer {
	var mu customLocker = &chanMutex{ch: make(chan struct{}, 1)}
	mu.unlock()
	mu.lock()
	defer mu.unlock()
	var timer *time.Timer
	timer = time.AfterFunc(d, func() {
		mu.lock()
		defer mu.unlock()
		_ = timer
	})
	return timer
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, diagOnly(races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleGoroutineRace: true},
	})), "lockname")
}

// TestFieldChanClosedWorldSoundness is a regression test for Bug 2:
// buildFieldChans must not mark struct-field channels as closedWorld when the
// underlying MakeChan is aliased by a local variable or accessed through a
// value-receiver method (*ssa.Field).
func TestFieldChanClosedWorldSoundness(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"fieldchan/fieldchan.go": `package fieldchan

type aliasedChan struct {
	done chan struct{}
	x    int
}

// Safe: done is aliased by local variable ch which is closed by the goroutine.
func SafeAliasedMakeChan() {
	ch := make(chan struct{})
	s := &aliasedChan{done: ch}
	go func() {
		s.x = 1
		close(ch)
	}()
	<-s.done
	_ = s.x
}

type valChan struct {
	done chan struct{}
	x    int
}

func (s valChan) signal() {
	s.done <- struct{}{}
}

// Safe: value-receiver method sends on s.done via *ssa.Field.
func SafeValueReceiverChanSignal() {
	s := &valChan{done: make(chan struct{})}
	go func() {
		s.x = 1
		s.signal()
	}()
	<-s.done
	_ = s.x
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, diagOnly(races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleGoroutineRace: true},
	})), "fieldchan")
}

// TestSliceViewNonNegAndNonzeroStart is a regression test for Bug 3:
// parseLinear on len(make([]T, sym+off)) must not assume sym >= 0 when off > 0,
// and reslicing a symbolic sliceView with nonzero base.start must preserve start
// and offset High/Max by base.start.
func TestSliceViewNonNegAndNonzeroStart(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"slicebug/slicebug.go": `package slicebug

// Safe: n can be -2, so len(a) == n+4 == 2 and b has 0 spare capacity.
func SafeMakeCapFromLenWithPosOffset(n int) {
	a := make([]int, n+4)
	b := make([]int, 2, len(a))
	go func() {
		_ = append(b, 1)
	}()
	_ = append(b, 2)
}

// Safe: s1 starts at index 2, so s2 := s1[:len(s)-2] ends at backing index
// 2 + (len(s)-2) == len(s) and has 0 spare capacity.
func SafeSymbolicResliceNonzeroStart(s []int) {
	s1 := s[2 : len(s)-1]
	s2 := s1[:len(s)-2]
	go func() {
		_ = append(s2, 1)
	}()
	_ = append(s2, 2)
}

// Positive: s1[:] preserves start=2, end=-1, limit=0 (1 spare element).
func SymbolicResliceFullPreservesSpare(s []int) {
	s1 := s[2 : len(s)-1]
	s2 := s1[:]
	go func() {
		_ = append(s2, 1)
	}()
	_ = append(s2, 2) // want "is written here and written"
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, diagOnly(races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleGoroutineRace: true},
	})), "slicebug")
}

// TestPoolMultiFieldStructHolder is a regression test for Bug 4:
// a local struct holding two aliases of a pooled buffer in two fields must
// deterministically report pool-use-after-put when only one field is cleared,
// and must deduplicate/emit via c.emit.
func TestPoolMultiFieldStructHolder(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"poolmulti/poolmulti.go": `package poolmulti

import (
	"bytes"
	"sync"
)

var pool = sync.Pool{
	New: func() any { return new(bytes.Buffer) },
}

type pair struct {
	a []byte
	b []byte
}

func MultiFieldPtrAliasClearedOne(ch chan<- *pair) {
	buf := pool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("hello")
	defer pool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
	m := &pair{a: buf.Bytes(), b: buf.Bytes()}
	m.a = nil
	ch <- m
}

func MultiFieldValueAliasClearedOne(ch chan<- pair) {
	buf := pool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("hello")
	defer pool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
	var m pair
	m.a = buf.Bytes()
	m.b = buf.Bytes()
	m.a = nil
	ch <- m
}

func SafeMultiFieldBothCleared(ch chan<- *pair) {
	buf := pool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("hello")
	defer pool.Put(buf)
	m := &pair{a: buf.Bytes(), b: buf.Bytes()}
	m.a = nil
	m.b = nil
	ch <- m
}

// Two sends before one defer Put must emit a single deduplicated finding at Put.
func DeduplicatedAsyncHandoffs(ch1, ch2 chan<- []byte) {
	buf := pool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("hello")
	defer pool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
	ch1 <- buf.Bytes()
	ch2 <- buf.Bytes()
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	// Run multiple times to catch any map-iteration non-determinism.
	for range 5 {
		analyzertest.Run(t, dir, diagOnly(races.NewAnalyzer(races.Config{
			Rules: map[string]bool{report.RulePoolUseAfterPut: true},
		})), "poolmulti")
	}
}

// TestCallbackGuardsAndOnceTranslation is a regression test for Bug 5:
// importing foreign callbacks (facts.go) and resolved slice callbacks
// (summary.go) must translate guards, sync.Once, and splitOn.
func TestCallbackGuardsAndOnceTranslation(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"runner/runner.go": `package runner

func Go(fn func()) {
	go fn()
}

func Run(fn func()) {
	fn()
}
`,
		"caller/caller.go": `package caller

import (
	"runner"
	"sync"
)

type guarded struct {
	enabled bool
	val     int
}

// Safe: enabled is false so the guarded read inside the foreign async callback
// cannot execute.
func SafeGuardedForeignAsyncCallback() {
	g := &guarded{enabled: false}
	runner.Go(func() {
		if g.enabled {
			_ = g.val
		}
	})
	g.val = 42
}

type onceBox struct {
	once sync.Once
	val  int
}

func (b *onceBox) init() {
	b.once.Do(func() {
		b.val = 1
	})
}

// Safe: b.init() already ran b.once before the goroutine started, so the
// subsequent call through runner.Run(b.init) will not write b.val again.
func SafeForeignSyncCallbackOnce() {
	b := &onceBox{}
	b.init()
	go func() {
		_ = b.val
	}()
	runner.Run(b.init)
}

// Safe: b.init() already ran b.once before the goroutine started, so invoking
// b.init via a multi-element slice literal will not write b.val again.
func SafeSliceCallbackOnce() {
	b := &onceBox{}
	b.init()
	go func() {
		_ = b.val
	}()
	fns := []func(){b.init, func() {}}
	for _, fn := range fns {
		fn()
	}
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, diagOnly(races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleGoroutineRace: true},
	})), "runner", "caller")
}

// TestBoundAtomicMethodTarget is a regression test for Bug 6:
// bound sync/atomic method calls (e.g. store := s.ptr.Store; store(val) or
// load := s.flag.Load; load()) must locate the bound receiver, not Args[0].
func TestBoundAtomicMethodTarget(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"boundatomic/boundatomic.go": `package boundatomic

import "sync/atomic"

type state struct {
	flag atomic.Bool
	ptr  atomic.Pointer[int]
	data int
}

// Safe: store(val) writes to s.ptr, NOT to *val, so writing *val concurrently
// does not race with store(val).
func SafeBoundAtomicPointerStore() {
	s := &state{}
	val := new(int)
	store := s.ptr.Store
	go func() {
		store(val)
	}()
	*val = 42
}

// Safe: bound load/store on s.flag orders s.data.
func SafeBoundAtomicLoadStoreOrder() {
	s := &state{}
	go func() {
		s.data = 1
		store := s.flag.Store
		store(true)
	}()
	load := s.flag.Load
	for !load() {
	}
	_ = s.data
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, diagOnly(races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleGoroutineRace: true},
	})), "boundatomic")
}

// TestChannelCloseFalsePositives is a regression test for Bug 7:
// mutually exclusive deferred send vs close must not report send-after-close,
// and defer close(ch) stopped by a later defer os.Exit(1) must not report
// double-close.
func TestChannelCloseFalsePositives(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"closefp/closefp.go": `package closefp

import "os"

func SafeMutuallyExclusiveDeferSendAndClose(cond bool) {
	ch := make(chan int, 1)
	if cond {
		defer func() { ch <- 1 }()
	}
	if !cond {
		close(ch)
	}
}

func SafeDuplicateDeferCloseStoppedByExit() {
	ch := make(chan int)
	defer close(ch)
	defer close(ch)
	defer os.Exit(1)
}

func SafeInterleavedDeferCloseStoppedByExit() {
	ch := make(chan int)
	defer close(ch)
	defer os.Exit(1)
	defer close(ch)
}

func SafeDirectAndDeferCloseStoppedByExit() {
	ch := make(chan int)
	defer close(ch)
	defer os.Exit(1)
	close(ch)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, diagOnly(races.NewAnalyzer(races.Config{
		Rules: map[string]bool{
			report.RuleDoubleClose:    true,
			report.RuleSendAfterClose: true,
		},
	})), "closefp")
}

// TestPinnedFieldMutationRespected is a regression test for Bug 8:
// bindPinnedFields must not pin arg.field across an intervening call that
// mutates arg.field, and calleeWritesField must detect helpers inside the
// callee that mutate p.field.
func TestPinnedFieldMutationRespected(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"pinnedmut/pinnedmut.go": `package pinnedmut

import "sync"

type buf struct {
	data int
}

type worker struct {
	buf *buf
}

func (w *worker) switchTo(b *buf) {
	w.buf = b
}

func (w *worker) startWorker() {
	b := w.buf
	go func() {
		_ = b.data
	}()
}

func (w *worker) switchAndStart(other *buf) {
	w.switchTo(other)
	b := w.buf
	go func() {
		_ = b.data
	}()
}

// Safe: x.switchTo(buf2) overwrites x.buf before startWorker reads it.
func SafeInterveningCallMutatesField(x *worker) {
	buf1 := &buf{}
	buf2 := &buf{}
	x.buf = buf1
	x.switchTo(buf2)
	x.startWorker()
	buf1.data = 42
}

// Safe: switchAndStart calls helper switchTo(buf2) before starting the goroutine.
func SafeCalleeHelperMutatesField(x *worker) {
	buf1 := &buf{}
	buf2 := &buf{}
	x.buf = buf1
	x.switchAndStart(buf2)
	buf1.data = 42
}

// Safe: intervening sync.Once.Do callback overwrites x.buf before startWorker.
func SafeInterveningOnceDoMutatesField(x *worker, once *sync.Once) {
	buf1 := &buf{}
	buf2 := &buf{}
	x.buf = buf1
	once.Do(func() {
		x.buf = buf2
	})
	x.startWorker()
	buf1.data = 42
}

// Positive: when x.buf is not mutated before startWorker, the pinned field
// still catches the race on buf1.data.
func RaceWhenPinnedFieldUnchanged(x *worker) {
	buf1 := &buf{}
	x.buf = buf1
	x.startWorker()
	buf1.data = 42 // want "buf.data is written here and read"
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, diagOnly(races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleGoroutineRace: true},
	})), "pinnedmut")
}

// TestRelayHearingDeterministic checks that a relay goroutine between two
// channels does not produce nondeterministic false goroutine-race reports.
func TestRelayHearingDeterministic(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"relay/relay.go": `package relay

func Relay2(cond bool) int {
	n := 0
	a := make(chan int, 2)
	b := make(chan int, 1)
	go func() {
		n = 1
		a <- 1
		a <- 1
	}()
	go func() {
		<-a
		b <- 1
	}()
	if cond {
		<-b
	} else {
		<-a
	}
	return n
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := diagOnly(races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleGoroutineRace: true},
	}))
	for range 50 {
		analyzertest.Run(t, dir, a, "relay")
		if t.Failed() {
			return
		}
	}
}

// TestClosureAliasSignaling checks that copying a channel or wait group to an
// outer variable inside a closure does not hide signaling through that variable.
func TestClosureAliasSignaling(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"closurealias/closurealias.go": `package closurealias

import "sync"

func ChannelAlias() int {
	n := 0
	var ch chan struct{}
	tmp := make(chan struct{})
	set := func() { ch = tmp }
	set()
	go func() {
		n = 1
		close(ch)
	}()
	<-tmp
	return n
}

func WaitGroupPtrAlias() int {
	n := 0
	var p *sync.WaitGroup
	wg := new(sync.WaitGroup)
	wg.Add(1)
	set := func() { p = wg }
	set()
	go func() {
		n = 1
		p.Done()
	}()
	wg.Wait()
	return n
}

func WaitGroupValAlias() int {
	n := 0
	var p *sync.WaitGroup
	var wg sync.WaitGroup
	wg.Add(1)
	set := func() { p = &wg }
	set()
	go func() {
		n = 1
		p.Done()
	}()
	wg.Wait()
	return n
}

func OnceChannelAlias(once *sync.Once) int {
	n := 0
	var done chan struct{}
	res := make(chan struct{})
	once.Do(func() { done = res })
	go func() {
		n = 1
		close(done)
	}()
	<-res
	return n
}

func RaceWriteAfterClose() int {
	n := 0
	var ch chan struct{}
	tmp := make(chan struct{})
	set := func() { ch = tmp }
	set()
	go func() {
		close(ch)
		n = 1
	}()
	<-tmp
	return n // want "n is read here and written"
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, diagOnly(races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleGoroutineRace: true},
	})), "closurealias")
}

// TestSliceLiteralCallbackMutation checks that overwriting an element of a
// slice literal or passing the slice to a helper prevents resolving stale
// initial callbacks.
func TestSliceLiteralCallbackMutation(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"slicemut/slicemut.go": `package slicemut

type W struct{ x int }

func fill(fns []func()) {
	fns[0] = func() {}
}

func OverwrittenElement() {
	w := &W{}
	fns := []func(){func() { w.x = 1 }}
	fns[0] = func() {}
	go fns[0]()
	w.x = 2
}

func HelperOverwritesElement() {
	w := &W{}
	fns := []func(){func() { w.x = 1 }}
	fill(fns)
	go fns[0]()
	w.x = 2
}

func UnmodifiedElementRace() {
	w := &W{}
	fns := []func(){func() { w.x = 1 }}
	go fns[0]()
	w.x = 2 // want "w.x is written here and written"
}

func ReturnedSliceRace(w *W) []func() {
	fns := []func(){func() { w.x = 1 }}
	go fns[0]()
	w.x = 2 // want "w.x is written here and written"
	return fns
}

func ClosureReturnsSliceMutated(w *W) {
	fns := []func(){func() { w.x = 1 }}
	get := func() []func() { return fns }
	s := get()
	s[0] = func() {}
	go fns[0]()
	w.x = 2
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, diagOnly(races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleGoroutineRace: true},
	})), "slicemut")
}

// TestSliceLiteralConstantIndex checks that calling one constant element of a
// slice literal does not import accesses or goroutines from other elements.
func TestSliceLiteralConstantIndex(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"sliceconst/sliceconst.go": `package sliceconst

type op struct {
	f func()
}

func SafeConstIndexAccess() {
	n := 0
	fns := []func(){func() {}, func() { n++ }}
	go func() { _ = n }()
	fns[0]()
}

func SafeConstIndexSpawn() {
	n := 0
	fns := []func(){func() {}, func() { go func() { n++ }() }}
	fns[0]()
	_ = n
}

func SafeConstIndexStructField() {
	n := 0
	ops := []op{{func() {}}, {func() { n++ }}}
	go func() { _ = n }()
	ops[0].f()
}

func SafeZeroLowBoundReslice() {
	n := 0
	fns := []func(){func() {}, func() { n++ }}
	s := fns[0:2]
	go func() { _ = n }()
	s[0]()
}

func RaceConstIndexSecond() {
	n := 0
	fns := []func(){func() {}, func() { n++ }} // want "n is written here and read"
	go func() { _ = n }()
	fns[1]()
}

func RaceReslicedConstIndex() {
	n := 0
	fns := []func(){func() {}, func() { n++ }} // want "n is written here and read"
	go func() { _ = n }()
	fns[1:][0]()
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, diagOnly(races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleGoroutineRace: true},
	})), "sliceconst")
}

// TestParallelSubtestWithDefer checks that a defer statement in a parallel
// subtest does not hide races caused by t.Parallel().
func TestParallelSubtestWithDefer(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"subtestdefer/subtestdefer.go": `package subtestdefer

import "testing"

func TestLoopDefer(t *testing.T) {
	m := 0
	for _, name := range []string{"a", "b"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer t.Log("done")
			m++ // want "m is written by several goroutines that the loop starts"
		})
	}
}

func TestSiblingDefer(t *testing.T) {
	m := 0
	t.Run("a", func(t *testing.T) {
		t.Parallel()
		defer t.Log("done")
		m++
	})
	t.Run("b", func(t *testing.T) {
		t.Parallel()
		defer t.Log("done")
		m++ // want "m is written in the goroutine"
	})
}

func TestConditionalParallelDefer(t *testing.T, cond bool) {
	m := 0
	for _, name := range []string{"a", "b"} {
		t.Run(name, func(t *testing.T) {
			if cond {
				t.Parallel()
			}
			defer t.Log("done")
			m++
		})
	}
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, diagOnly(races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleGoroutineRace: true},
	})), "subtestdefer")
}
