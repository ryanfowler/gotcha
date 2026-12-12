package tests

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestLogLate(t *testing.T) {
	go func() {
		t.Log("x") // want `t is used in the goroutine that starts at end_test.go:\d+, and the test can end before that`
	}()
	time.Sleep(time.Millisecond)
}

func report(t testing.TB) { t.Logf("x") } // want `is used in the goroutine`

func TestInHelper(t *testing.T) {
	go report(t)
}

func TestSubtest(t *testing.T) {
	var wg sync.WaitGroup
	t.Run("a", func(t *testing.T) {
		wg.Go(func() {
			t.Log("x") // want `t is used in the goroutine`
		})
	})
	wg.Wait()
}

func TestWaits(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		t.Log("x")
	}()
	<-done
}

func TestWaitsInDefer(t *testing.T) {
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { t.Log("x") })
}

func TestWaitsInCleanup(t *testing.T) {
	var wg sync.WaitGroup
	t.Cleanup(wg.Wait)
	wg.Go(func() { t.Log("x") })
}

// The outer test waits.
func TestOuter(t *testing.T) {
	var wg sync.WaitGroup
	t.Run("a", func(*testing.T) {
		wg.Go(func() { t.Log("x") })
	})
	wg.Wait()
}

// An error report is an exception and not the rule.
func TestErrorOnly(t *testing.T) {
	go func() {
		if err := errors.New("x"); err != nil {
			t.Error(err)
		}
	}()
}

type customLoggerT interface {
	Logf(string, ...any)
}

func logViaCustom(t customLoggerT) {
	t.Logf("%s", "late") // want `t is used in the goroutine that starts at end_test.go:\d+, and the test can end before that`
}

func TestCustomTestingT(t *testing.T) {
	go func() {
		logViaCustom(t)
	}()
}

type fakeCustomT struct{}

func (*fakeCustomT) Logf(string, ...any) {}

type fakeLoggerT interface {
	Logf(string, ...any)
}

func logViaFake(t fakeLoggerT) {
	t.Logf("%s", "ok")
}

func TestFakeTestingT(t *testing.T) {
	f := &fakeCustomT{}
	go func() {
		logViaFake(f)
	}()
}
