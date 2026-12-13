package tests

import (
	"context"
	"sync"
	"testing"
)

func TestRace(t *testing.T) {
	x := 0
	go func() { x = 1 }()
	t.Log(x) // want `x is read here and written`
}

func TestParallelSubtestsRace(t *testing.T) {
	x := 0
	t.Run("a", func(t *testing.T) {
		t.Parallel()
		x++
	})
	t.Run("b", func(t *testing.T) {
		t.Parallel()
		x++ // want `x is written in the goroutine`
	})
}

func TestParallelSubtestsLoopRace(t *testing.T) {
	x := 0
	for _, name := range []string{"a", "b"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x++ // want `x is written by several goroutines`
		})
	}
}

func TestParallelSubtestParentBodySafe(t *testing.T) {
	x := 0
	t.Run("a", func(t *testing.T) {
		t.Parallel()
		x = 1
	})
	x = 2
	_ = x
}

func TestParallelSubtestSetupBeforeParallelSafe(t *testing.T) {
	x := 0
	t.Run("a", func(t *testing.T) {
		x = 1
		t.Parallel()
	})
	t.Run("b", func(t *testing.T) {
		x = 2
		t.Parallel()
	})
	_ = x
}

func TestSequentialSubtestsSafe(t *testing.T) {
	x := 0
	t.Run("a", func(t *testing.T) { x = 1 })
	t.Run("b", func(t *testing.T) { x = 2 })
	_ = x
}

func TestConditionalParallelSubtestSafe(t *testing.T) {
	cond := false
	x := 0
	t.Run("a", func(t *testing.T) {
		if cond {
			t.Parallel()
		}
		x = 1
	})
	t.Run("b", func(t *testing.T) {
		if cond {
			t.Parallel()
		}
		x = 2
	})
	_ = x
}

func TestDeferredSpawnUseAfterEnd(t *testing.T) {
	defer func() {
		go func() {
			t.Log("late") // want `t is used in the goroutine`
		}()
	}()
}

func runParallelSubHelper(t *testing.T, p *int) {
	t.Run("a", func(t *testing.T) {
		t.Parallel()
		_ = *p
	})
}

func TestParallelSubtestHelperParentWriteSafe(t *testing.T) {
	x := 0
	runParallelSubHelper(t, &x)
	x = 1
	_ = x
}

func TestParallelInLoopSafe(t *testing.T) {
	n := 0
	x := 0
	for _, name := range []string{"a", "b"} {
		t.Run(name, func(t *testing.T) {
			for i := 0; i < n; i++ {
				t.Parallel()
			}
			x++
		})
	}
	_ = x
}

func TestParallelAfterEarlyReturnSafe(t *testing.T) {
	cond := true
	x := 0
	t.Run("a", func(t *testing.T) {
		if cond {
			return
		}
		t.Parallel()
		x++
	})
	t.Run("b", func(t *testing.T) {
		if cond {
			return
		}
		t.Parallel()
		x++
	})
	_ = x
}

func TestParallelAfterSkipSafe(t *testing.T) {
	cond := true
	x := 0
	t.Run("a", func(t *testing.T) {
		if cond {
			t.Skip("skip")
		}
		t.Parallel()
		x++
	})
	t.Run("b", func(t *testing.T) {
		if cond {
			t.Skip("skip")
		}
		t.Parallel()
		x++
	})
	_ = x
}

func TestSequentialGroupsWithParallelSubtestsSafe(t *testing.T) {
	x := 0
	t.Run("group1", func(t *testing.T) {
		t.Run("a", func(t *testing.T) {
			t.Parallel()
			x++
		})
	})
	t.Run("group2", func(t *testing.T) {
		t.Run("b", func(t *testing.T) {
			t.Parallel()
			x++
		})
	})
	_ = x
}

func TestParallelSubtestWithCleanupRace(t *testing.T) {
	x := 0
	t.Run("a", func(t *testing.T) {
		t.Parallel()
		x++
		t.Cleanup(func() { t.Log("done") })
	})
	t.Run("b", func(t *testing.T) {
		t.Parallel()
		x++ // want `x is written in the goroutine`
		t.Cleanup(func() { t.Log("done") })
	})
}

func TestUseAfterEndWithSimpleCleanup(t *testing.T) {
	cleaned := false
	t.Cleanup(func() { cleaned = true; _ = cleaned })
	ch := make(chan struct{})
	go func() {
		t.Log("late") // want `t is used in the goroutine`
		close(ch)
	}()
}

func TestCleanupWaitsForGoroutineSafe(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(1)
	t.Cleanup(func() { wg.Wait() })
	go func() {
		defer wg.Done()
		t.Log("in time")
	}()
}

func TestCleanupCancelContextSafe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel() })
	go func() {
		if ctx.Err() == nil {
			t.Log("active")
		}
	}()
}
