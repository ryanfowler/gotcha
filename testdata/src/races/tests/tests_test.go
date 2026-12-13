package tests

import (
	"context"
	"math/rand"
	"sync"
	"sync/atomic"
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

func BenchmarkRunParallelCounterRace(b *testing.B) {
	count := 0
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			count++ // want `count is written by several goroutines that b\.RunParallel starts`
		}
	})
}

func BenchmarkRunParallelMapRace(b *testing.B) {
	m := make(map[int]int)
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			m[1] = 2 // want `m\[\.\.\.\] is written by several goroutines that b\.RunParallel starts`
		}
	})
}

func BenchmarkRunParallelRandRace(b *testing.B) {
	rng := rand.New(rand.NewSource(1))
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = rng.Intn(10) // want `rng is written by several goroutines that b\.RunParallel starts`
		}
	})
}

func incPtr(p *int) { *p++ } // want `count is written by several goroutines that b\.RunParallel starts`

func BenchmarkRunParallelHelperRace(b *testing.B) {
	count := 0
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			incPtr(&count)
		}
	})
}

func BenchmarkRunParallelMutexSafe(b *testing.B) {
	var mu sync.Mutex
	count := 0
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			mu.Lock()
			count++
			mu.Unlock()
		}
	})
}

func BenchmarkRunParallelAtomicSafe(b *testing.B) {
	var count atomic.Int64
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			count.Add(1)
		}
	})
}

func BenchmarkRunParallelLocalVarSafe(b *testing.B) {
	b.RunParallel(func(pb *testing.PB) {
		local := 0
		for pb.Next() {
			local++
		}
		_ = local
	})
}

func BenchmarkRunParallelParentAfterSafe(b *testing.B) {
	x := 1
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = x
		}
	})
	x = 2
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = x
		}
	})
}

func BenchmarkRunParallelChannelLockSafe(b *testing.B) {
	sem := make(chan struct{}, 1)
	sem <- struct{}{}
	count := 0
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			<-sem
			count++
			sem <- struct{}{}
		}
	})
}

func BenchmarkRunParallelCloseRace(b *testing.B) {
	ch := make(chan struct{})
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			close(ch) // want `ch is closed by several goroutines that b\.RunParallel starts`
		}
	})
}

func BenchmarkRunParallelOnceCloseSafe(b *testing.B) {
	ch := make(chan struct{})
	var once sync.Once
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			once.Do(func() { close(ch) })
		}
	})
}

func BenchmarkRunParallelClaimGateSafe(b *testing.B) {
	var claimed atomic.Bool
	count := 0
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if claimed.CompareAndSwap(false, true) {
				count++
			}
		}
	})
}

func runBenchHelper(b *testing.B, fn func()) {
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			fn()
		}
	})
}

func BenchmarkRunParallelViaHelperRace(b *testing.B) {
	count := 0
	runBenchHelper(b, func() {
		count++ // want `count is written by several goroutines that b\.RunParallel starts`
	})
}

func BenchmarkRunParallelInnerGoMutexJoinedSafe(b *testing.B) {
	var mu sync.Mutex
	x := 0
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				mu.Lock()
				x++
				mu.Unlock()
			}()
			wg.Wait()
		}
	})
	_ = x
}

func BenchmarkRunParallelInnerGoSendJoinedSafe(b *testing.B) {
	ch := make(chan int, 1)
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				ch <- 1
			}()
			<-ch
			wg.Wait()
		}
	})
	close(ch)
}

func BenchmarkRunParallelInnerGoLogJoinedSafe(b *testing.B) {
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				b.Log("ok")
			}()
			wg.Wait()
		}
	})
}

func runInnerWGGo(p *int, mu *sync.Mutex) {
	var wg sync.WaitGroup
	wg.Go(func() {
		mu.Lock()
		*p++
		mu.Unlock()
	})
	wg.Wait()
}

func BenchmarkRunParallelHelperWGGoJoinedSafe(b *testing.B) {
	var mu sync.Mutex
	x := 0
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			runInnerWGGo(&x, &mu)
		}
	})
	x = 1
	_ = x
}

func TestFatalInGoroutineJoined(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if true {
			t.Fatal("boom") // want `t calls Fatal, FailNow, or Skip in the goroutine`
		}
	}()
	wg.Wait()
}

func TestFatalfInWGGo(t *testing.T) {
	var wg sync.WaitGroup
	wg.Go(func() {
		t.Fatalf("bad: %d", 1) // want `t calls Fatal, FailNow, or Skip in the goroutine`
	})
	wg.Wait()
}

func TestSkipInGoroutine(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t.Skip("nope") // want `t calls Fatal, FailNow, or Skip in the goroutine`
	}()
	wg.Wait()
}

func TestDeferFailNowInGoroutine(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer t.FailNow() // want `t calls Fatal, FailNow, or Skip in the goroutine`
	}()
	wg.Wait()
}

func fatalHelper(t *testing.T) {
	t.FailNow() // want `t calls Fatal, FailNow, or Skip in the goroutine`
}

func TestFatalInGoroutineHelper(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		fatalHelper(t)
	}()
	wg.Wait()
}

func sharedFatalHelper(t *testing.T) {
	t.Fatal("shared") // want `t calls Fatal, FailNow, or Skip in the goroutine`
}

func TestSharedFatalHelper(t *testing.T) {
	if t.Failed() {
		sharedFatalHelper(t)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		sharedFatalHelper(t)
	})
	wg.Wait()
}

func BenchmarkFatalInRunParallel(b *testing.B) {
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			b.Fatal("bad") // want `b calls Fatal, FailNow, or Skip in the goroutine`
		}
	})
}

func TestParentFatalInParallelSubtest(t *testing.T) {
	parentT := t
	cond := true
	t.Run("sub", func(t *testing.T) {
		t.Parallel()
		if cond {
			parentT.Fatal("bad") // want `parentT calls Fatal, FailNow, or Skip in the goroutine`
		}
	})
}

func TestFatalInMainTestSafe(t *testing.T) {
	var wg sync.WaitGroup
	wg.Go(func() {
		t.Log("ok")
	})
	wg.Wait()
	if t.Failed() {
		t.Fatal("ok in main test goroutine")
	}
}

func TestErrorInJoinedGoroutineSafe(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t.Error("ok")
		t.Log("ok")
	}()
	wg.Wait()
}

func TestOwnFatalInParallelSubtestSafe(t *testing.T) {
	t.Run("sub", func(t *testing.T) {
		t.Parallel()
		t.Fatal("ok")
	})
}

func TestFatalInCleanupSafe(t *testing.T) {
	t.Cleanup(func() {
		t.Fatal("ok")
	})
}
