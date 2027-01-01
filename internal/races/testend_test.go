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
