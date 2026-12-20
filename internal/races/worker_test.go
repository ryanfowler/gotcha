package races_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestWorkerLifecycle tests worker startup and shutdown pairs:
// early launch before initialization vs init before launch, and cancellation
// request alone vs cancellation with a completed join.
func TestWorkerLifecycle(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"worker/worker.go": `package worker

import (
	"context"
	"sync"
)

type Worker struct {
	inst int
	data int
}

// 1. Early launch before initialization (positive) vs init before launch (negative).
func EarlyLaunchBeforeInit() *Worker {
	w := &Worker{}
	go w.readInst()
	w.inst = 42 // want "Worker.inst is written here and read"
	return w
}

func (w *Worker) readInst() int {
	return w.inst
}

func SafeInitBeforeLaunch() *Worker {
	w := &Worker{inst: 42}
	go w.readInst()
	return w
}

// 2. Cancellation request alone (positive) vs cancellation + join (negative).
func CancelWithoutJoin() {
	ctx, cancel := context.WithCancel(context.Background())
	w := &Worker{data: 1}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			default:
				_ = w.data
			}
		}
	}()
	cancel()
	w.data = 2 // want "w.data is written here and read"
}

func SafeCancelWithJoin() {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	w := &Worker{data: 1}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			default:
				_ = w.data
			}
		}
	}()
	cancel()
	wg.Wait()
	w.data = 2
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	analysistest.Run(t, dir, diagOnly(a), "worker")
}
