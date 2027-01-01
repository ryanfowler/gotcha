package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// runTestEnd checks the test file body with the rules for the use of a test in a goroutine.
func runTestEnd(t *testing.T, body string) {
	t.Helper()
	runConfig(t, map[string]string{
		"helper/helper.go": `package helper

import "testing"

// Wait waits for done at the end of the test.
func Wait(t testing.TB, done chan int) { t.Cleanup(func() { <-done }) }

func Check(t testing.TB) { t.Helper() }
`,
		"p/p_test.go": "package p\n\nimport (\n\t\"helper\"\n\t\"sync\"\n\t\"testing\"\n\t\"testing/synctest\"\n)\n\n" +
			"var (\n\t_ sync.WaitGroup\n\t_ = helper.Wait\n\t_ = synctest.Test\n)\n" + body,
	}, races.Config{IncludeTests: true, Rules: map[string]bool{report.RuleTestEnd: true, report.RuleTestFatal: true}}, "p")
}

// TestEndInHelper checks tests that give their work to a different function. The goroutine of this function can use the test after its end.
func TestEndInHelper(t *testing.T) {
	t.Parallel()
	runTestEnd(t, `
func TestHelper(t *testing.T) { start(t) }

func start(t *testing.T) {
	end := make(chan int)
	go func() {
		t.Error("late") // want "t is used in the goroutine"
		close(end)
	}()
}

func TestTwoHelpers(t *testing.T) { outer(t) }

func outer(t *testing.T) { t.Helper(); inner(t) }

func inner(t *testing.T) {
	end := make(chan int)
	go func() {
		t.Error("late") // want "t is used in the goroutine"
		close(end)
	}()
}

func TestInterface(t *testing.T) { startTB(t) }

func startTB(t testing.TB) {
	end := make(chan int)
	go func() {
		t.Log("late") // want "t is used in the goroutine"
		close(end)
	}()
}

func TestSubtest(t *testing.T) {
	t.Run("sub", func(t *testing.T) { startSub(t) })
}

func startSub(t *testing.T) {
	end := make(chan int)
	go func() {
		t.Error("late") // want "t is used in the goroutine"
		close(end)
	}()
}

// An assertion of a different package in the goroutine adds no cleanup that the test waits for.
func TestAssertion(t *testing.T) { startChecked(t) }

func startChecked(t *testing.T) {
	end := make(chan int)
	go func() {
		t.Error("late") // want "t is used in the goroutine"
		helper.Check(t)
		close(end)
	}()
}

func TestGoroutineAddsOtherCleanup(t *testing.T) {
	end := make(chan int)
	go func() {
		t.Error("late") // want "t is used in the goroutine"
		t.Cleanup(func() {})
		close(end)
	}()
}

// The test does not wait until the goroutine adds the cleanup.
func TestGoroutineAddsWaitingCleanup(t *testing.T) {
	end := make(chan int)
	go func() {
		t.Error("late") // want "t is used in the goroutine"
		t.Cleanup(func() { <-end })
		close(end)
	}()
}

func TestOtherGoroutineAddsCleanup(t *testing.T) {
	end := make(chan int)
	go func() { t.Cleanup(func() { <-end }) }()
	go func() {
		t.Error("late") // want "t is used in the goroutine"
		close(end)
	}()
}

func TestStartedVariable(t *testing.T) {
	end := make(chan int)
	work := func() {
		t.Error("late") // want "t is used in the goroutine"
		helper.Check(t)
		close(end)
	}
	go work()
}

func TestOtherCleanupByValue(t *testing.T) {
	end := make(chan int)
	add := t.Cleanup
	add(func() {})
	go func() {
		t.Error("late") // want "t is used in the goroutine"
		close(end)
	}()
}

// The subtest ends before the goroutine starts.
func TestSequentialSubtest(t *testing.T) {
	other, end := make(chan int, 1), make(chan int)
	other <- 1
	t.Run("sub", func(sub *testing.T) {
		<-other
		sub.Cleanup(func() {})
	})
	go func() {
		t.Error("late") // want "t is used in the goroutine"
		close(end)
	}()
}

// The parallel subtest does not wait.
func TestParallelSubtestWithoutWait(t *testing.T) {
	end := make(chan int)
	t.Run("sub", func(sub *testing.T) {
		sub.Parallel()
		sub.Log("no wait")
	})
	go func() {
		t.Error("late") // want "t is used in the goroutine"
		close(end)
	}()
}

// The search for a cleanup ends in functions that call each other.
func TestRecursive(t *testing.T) {
	countDown(t, 3)
	end := make(chan int)
	go func() {
		t.Error("late") // want "t is used in the goroutine"
		close(end)
	}()
}

func countDown(t *testing.T, n int) {
	if n > 0 {
		countLater(t, n-1)
	}
}

func countLater(t *testing.T, n int) { t.Helper(); countDown(t, n) }

func TestOtherCleanup(t *testing.T) { cleansOther(t) }

// The cleanup does not wait.
func cleansOther(t *testing.T) {
	n := 0
	t.Cleanup(func() { n = 0 })
	end := make(chan int)
	go func() {
		t.Error("late") // want "t is used in the goroutine"
		close(end)
	}()
	_ = n
}
`)
}

// TestEndInHelperSafe has the same programs, but each test waits for the goroutine, or the test of the goroutine is a different one.
func TestEndInHelperSafe(t *testing.T) {
	t.Parallel()
	runTestEnd(t, `
func start(t *testing.T) chan int {
	end := make(chan int)
	go func() {
		t.Error("in time")
		close(end)
	}()
	return end
}

func TestHelperWaits(t *testing.T) { startAndWait(t) }

func startAndWait(t *testing.T) {
	end := make(chan int)
	go func() {
		t.Error("in time")
		close(end)
	}()
	<-end
}

func TestCallerWaits(t *testing.T) { <-start(t) }

func TestCallerWaitsForGroup(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(1)
	startInGroup(t, &wg)
	wg.Wait()
}

func startInGroup(t *testing.T, wg *sync.WaitGroup) {
	go func() {
		defer wg.Done()
		t.Error("in time")
	}()
}

type worker struct{ end chan int }

func (w *worker) Close() { <-w.end }

func TestCallerCloses(t *testing.T) {
	w := newWorker(t)
	defer w.Close()
}

func newWorker(t *testing.T) *worker {
	w := &worker{end: make(chan int)}
	go func() {
		t.Error("in time")
		close(w.end)
	}()
	return w
}

func TestCleanup(t *testing.T) { cleans(t) }

func cleans(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(1)
	t.Cleanup(wg.Wait)
	go func() {
		defer wg.Done()
		t.Error("in time")
	}()
}

func TestDeferredHelper(t *testing.T) { defer cleans(t) }

func TestCleanupFromHelper(t *testing.T) {
	end := start(t)
	waitAtEnd(t, end)
}

func waitAtEnd(t testing.TB, end chan int) { t.Helper(); t.Cleanup(func() { <-end }) }

func TestCleanupInClosure(t *testing.T) { cleansInClosure(t) }

func cleansInClosure(t *testing.T) {
	end := start(t)
	add := func() { t.Cleanup(func() { <-end }) }
	add()
}

func TestCleanupValue(t *testing.T) { cleansByValue(t) }

func cleansByValue(t *testing.T) {
	end := start(t)
	add := t.Cleanup
	add(func() { <-end })
}

func TestCleanupValueHere(t *testing.T) {
	end := start(t)
	add := t.Cleanup
	add(func() { <-end })
}

type suite struct {
	t   *testing.T
	end chan int
}

func (s *suite) setUp() { s.t.Cleanup(func() { <-s.end }) }

func TestCleanupOfSuite(t *testing.T) { runSuite(t) }

func runSuite(t *testing.T) {
	s := &suite{t: t, end: start(t)}
	s.setUp()
}

type ownT interface {
	Error(...any)
	Cleanup(func())
}

func TestOwnInterface(t *testing.T) { cleansOwn(t) }

func cleansOwn(t ownT) {
	end := make(chan int)
	t.Cleanup(func() { <-end })
	go func() {
		t.Error("in time")
		close(end)
	}()
}

func TestOtherPackage(t *testing.T) { cleansElsewhere(t) }

func cleansElsewhere(t *testing.T) { helper.Wait(t, start(t)) }

// The test itself keeps t in a struct or a closure and adds the cleanup, and then a helper starts the goroutine.
func TestSuiteHere(t *testing.T) {
	s := &suite{t: t, end: make(chan int)}
	s.setUp()
	startOn(t, s.end)
}

func startOn(t *testing.T, end chan int) {
	go func() {
		t.Error("in time")
		close(end)
	}()
}

func TestClosureHere(t *testing.T) {
	end := make(chan int)
	add := func() { t.Cleanup(func() { <-end }) }
	add()
	startOn(t, end)
}

func TestSuiteFromFunction(t *testing.T) {
	end := make(chan int)
	newSuite(t, end).setUp()
	startOn(t, end)
}

func newSuite(t *testing.T, end chan int) *suite { return &suite{t: t, end: end} }

func TestSuiteAndOwnGoroutine(t *testing.T) {
	s := &suite{t: t, end: make(chan int)}
	s.setUp()
	go func() {
		t.Error("in time")
		close(s.end)
	}()
}

// The goroutine adds the cleanup before the test can end.
func TestHandshake(t *testing.T) {
	ready, end := make(chan int), make(chan int)
	go func() {
		t.Cleanup(func() { <-end })
		close(ready)
		t.Error("in time")
		close(end)
	}()
	<-ready
}

func TestHandshakeInHelper(t *testing.T) { <-startReady(t) }

func startReady(t *testing.T) chan int {
	ready, end := make(chan int), make(chan int)
	go work(t, ready, end)
	return ready
}

func work(t *testing.T, ready, end chan int) {
	waitAtEnd(t, end)
	close(ready)
	t.Error("in time")
	close(end)
}

// A second goroutine adds the cleanup before the test can end.
func TestHandshakeWithOther(t *testing.T) {
	ready, end := make(chan int), make(chan int)
	go func() {
		t.Cleanup(func() { <-end })
		close(ready)
	}()
	go func() {
		t.Error("in time")
		close(end)
	}()
	<-ready
}

func TestHandshakeWithOtherElsewhere(t *testing.T) {
	ready, end := make(chan int), make(chan int)
	go func() {
		helper.Wait(t, end)
		close(ready)
	}()
	go func() {
		t.Error("in time")
		close(end)
	}()
	<-ready
}

// The goroutine uses t before it tells the test to continue.
func TestHandshakeAfterUse(t *testing.T) {
	ready, end := make(chan int), make(chan int)
	go func() {
		t.Error("in time")
		t.Cleanup(func() { <-end })
		close(ready)
		close(end)
	}()
	<-ready
}

func TestCleanupValueFirst(t *testing.T) {
	end := make(chan int)
	add := t.Cleanup
	add(func() { <-end })
	startOn(t, end)
}

func TestCleanupValueToHelper(t *testing.T) {
	end := make(chan int)
	addWait(t.Cleanup, end)
	startOn(t, end)
}

func addWait(add func(func()), end chan int) { add(func() { <-end }) }

func TestCleanupValueInClosure(t *testing.T) {
	end := make(chan int)
	add := t.Cleanup
	func() { add(func() { <-end }) }()
	startOn(t, end)
}

// The test ends only after its parallel subtests and their cleanups.
func TestParallelCleanup(t *testing.T) {
	done := make(chan int)
	t.Run("sub", func(sub *testing.T) {
		sub.Parallel()
		sub.Cleanup(func() { <-done })
	})
	startOn(t, done)
}

func TestParallelBody(t *testing.T) {
	done := make(chan int)
	t.Run("sub", func(sub *testing.T) {
		sub.Parallel()
		<-done
	})
	startOn(t, done)
}

func TestParallelHelper(t *testing.T) {
	done := make(chan int)
	runParallel(t, done)
	startOn(t, done)
}

func TestParallelByHelper(t *testing.T) {
	done := make(chan int)
	t.Run("sub", func(sub *testing.T) {
		beParallel(sub)
		<-done
	})
	startOn(t, done)
}

func TestParallelNested(t *testing.T) {
	done := make(chan int)
	t.Run("sub", func(sub *testing.T) {
		sub.Parallel()
		sub.Run("inner", func(inner *testing.T) {
			inner.Parallel()
			<-done
		})
	})
	startOn(t, done)
}

func TestParallelLoop(t *testing.T) {
	done := make(chan int)
	for _, name := range []string{"a", "b"} {
		t.Run(name, func(sub *testing.T) {
			sub.Parallel()
			<-done
		})
	}
	startOn(t, done)
}

func TestParallelUnknown(t *testing.T) {
	done := make(chan int)
	for _, run := range []func(*testing.T){subtestOf(done), func(*testing.T) {}} {
		t.Run("sub", run)
	}
	startOn(t, done)
}

func TestParallelNamed(t *testing.T) {
	t.Run("sub", waitForGlobal)
	startOn(t, global)
}

func runParallel(t *testing.T, done chan int) {
	t.Run("sub", func(sub *testing.T) {
		sub.Parallel()
		<-done
	})
}

func beParallel(t testing.TB) { t.(*testing.T).Parallel() }

func subtestOf(done chan int) func(*testing.T) {
	return func(sub *testing.T) {
		sub.Parallel()
		<-done
	}
}

var global = make(chan int)

func waitForGlobal(sub *testing.T) {
	sub.Parallel()
	<-global
}

// The same closure also runs in the test, and adds the cleanup there.
func TestClosureInBoth(t *testing.T) {
	done := make(chan int)
	work := func(register bool) {
		if register {
			t.Cleanup(func() { <-done })
			return
		}
		t.Error("in time")
		close(done)
	}
	work(true)
	go work(false)
}

func TestClosureInBothElsewhere(t *testing.T) {
	done := make(chan int)
	work := func(register bool) {
		if register {
			helper.Wait(t, done)
			return
		}
		t.Error("in time")
		close(done)
	}
	work(true)
	go work(false)
}

// The test of the parent runs its cleanups after its parallel subtests end.
func TestParallelSubtest(t *testing.T) {
	done := make(chan int)
	parent := t
	t.Run("sub", func(t *testing.T) {
		t.Parallel()
		parent.Cleanup(func() { <-done })
	})
	go func() {
		parent.Error("in time")
		close(done)
	}()
}

func TestParallelSubtestElsewhere(t *testing.T) {
	done := make(chan int)
	parent := t
	t.Run("sub", func(t *testing.T) {
		t.Parallel()
		helper.Wait(parent, done)
	})
	go func() {
		parent.Error("in time")
		close(done)
	}()
}

// Each of the two values adds the cleanup.
func TestMergedCleanup(t *testing.T) {
	end := make(chan int)
	var add func(func())
	if len(t.Name()) > 3 {
		add = t.Cleanup
	} else {
		add = t.Cleanup
	}
	add(func() { <-end })
	startOn(t, end)
}

func TestCleanupOnEachPath(t *testing.T) {
	end := make(chan int)
	if len(t.Name()) > 3 {
		t.Cleanup(func() { <-end })
	} else {
		waitAtEnd(t, end)
	}
	startOn(t, end)
}

func TestRecursiveHelper(t *testing.T) {
	end := make(chan int)
	waitAfter(t, end, 3)
	startOn(t, end)
}

func waitAfter(t *testing.T, end chan int, n int) {
	if n > 0 {
		waitLater(t, end, n-1)
		return
	}
	t.Cleanup(func() { <-end })
}

func waitLater(t *testing.T, end chan int, n int) { waitAfter(t, end, n) }

// synctest.Test waits for the goroutine.
func TestBubble(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { inBubble(t) })
}

func inBubble(t *testing.T) {
	go func() { t.Error("in time") }()
}

// The goroutine ends before the test of the parent, but after the subtest.
func TestParentTest(t *testing.T) {
	var ends []chan int
	t.Run("sub", func(*testing.T) { ends = append(ends, start(t)) })
	for _, end := range ends {
		<-end
	}
}

// The helper only keeps the function. No goroutine runs it.
func TestStoredCallback(t *testing.T) { keep(t) }

func keep(t *testing.T) func() {
	return func() { t.Error("in time") }
}
`)
}

// TestEndByMethodValue checks a method of the test that the code calls through a variable.
func TestEndByMethodValue(t *testing.T) {
	t.Parallel()
	runTestEnd(t, `
func TestInGoroutine(t *testing.T) {
	end := make(chan int)
	go func() {
		report := t.Error
		report("late") // want "t is used in the goroutine"
		close(end)
	}()
}

func TestCaptured(t *testing.T) {
	report := t.Errorf
	end := make(chan int)
	go func() {
		report("late") // want "t is used in the goroutine"
		close(end)
	}()
}

func TestHelperValue(t *testing.T) { start(t) }

func start(t *testing.T) {
	report := t.Error
	end := make(chan int)
	go func() {
		report("late") // want "t is used in the goroutine"
		close(end)
	}()
}

func TestFatalValue(t *testing.T) {
	end := make(chan int)
	go func() {
		defer close(end)
		stop := t.Fatal
		stop("wrong goroutine") // want "t calls Fatal, FailNow, or Skip in the goroutine"
	}()
	<-end
}

func TestWaits(t *testing.T) {
	report := t.Error
	end := make(chan int)
	go func() {
		report("in time")
		close(end)
	}()
	<-end
}

// The goroutine possibly runs before the assignment, and the variable then has no function.
func TestAssignedLater(t *testing.T) {
	var report func(...any)
	end := make(chan int)
	go func() {
		if report != nil {
			report("possibly late")
		}
		close(end)
	}()
	report = t.Error
}

// The value belongs to the test of the parent, which waits.
func TestParentValue(t *testing.T) {
	report := t.Error
	end := make(chan int)
	t.Run("sub", func(t *testing.T) {
		go func() {
			report("in time")
			close(end)
		}()
	})
	<-end
}

// The two values are possible, and only one of them uses the test.
func TestOtherFunction(t *testing.T) {
	report := t.Error
	if len(t.Name()) > 3 {
		report = func(...any) {}
	}
	end := make(chan int)
	go func() {
		report("possibly late")
		close(end)
	}()
}
`)
}
