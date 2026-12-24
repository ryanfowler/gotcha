package races_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestSyncObjectIdentity tests all five synchronization-object test pairs:
// same vs unrelated channels, matching vs unrelated wait groups, direct vs
// relayed signals, matching vs unrelated atomic flags, and independent vs
// shared cancellation trees.
func TestSyncObjectIdentity(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"syncobj/syncobj.go": `package syncobj

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// 1. Channels: unrelated vs same.
func UnrelatedChannels() int {
	ch1 := make(chan struct{})
	ch2 := make(chan struct{})
	var x int
	go func() {
		x = 1
		close(ch1)
	}()
	go func() {
		close(ch2)
	}()
	<-ch2
	return x // want "x is read here and written"
}

func SafeSameChannel() int {
	ch := make(chan struct{})
	var x int
	go func() {
		x = 1
		close(ch)
	}()
	<-ch
	return x
}

// 2. WaitGroups: unrelated vs matching.
func UnrelatedWaitGroups() int {
	var wg1, wg2 sync.WaitGroup
	wg1.Add(1)
	wg2.Add(1)
	var x int
	go func() {
		defer wg1.Done()
		x = 1
	}()
	go func() {
		defer wg2.Done()
	}()
	wg2.Wait()
	return x // want "x is read here and written"
}

func SafeMatchingWaitGroup() int {
	var wg sync.WaitGroup
	wg.Add(1)
	var x int
	go func() {
		defer wg.Done()
		x = 1
	}()
	wg.Wait()
	return x
}

// 3. Relayed signals through a third goroutine (channel->channel and cancel->cancel).
func SafeRelayedChannels() int {
	ch1 := make(chan struct{})
	ch2 := make(chan struct{})
	var x int
	go func() {
		x = 1
		close(ch1)
	}()
	go func() {
		<-ch1
		close(ch2)
	}()
	<-ch2
	return x
}

func SafeRelayedCancel() int {
	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	var x int
	go func() {
		x = 1
		cancel1()
	}()
	go func() {
		<-ctx1.Done()
		cancel2()
	}()
	<-ctx2.Done()
	return x
}

// 4. Atomic flags: unrelated vs matching.
func UnrelatedAtomicFlags() int {
	var flag1, flag2 atomic.Bool
	var x int
	go func() {
		x = 1
		flag1.Store(true)
	}()
	go func() {
		flag2.Store(true)
	}()
	for !flag2.Load() {
	}
	return x // want "x is read here and written"
}

func SafeMatchingAtomicFlag() int {
	var flag atomic.Bool
	var x int
	go func() {
		x = 1
		flag.Store(true)
	}()
	for !flag.Load() {
	}
	return x
}

// 5. Cancellation trees: independent vs shared parent/child vs unknown parent.
func IndependentCancelTrees() int {
	_, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	var x int
	go func() {
		x = 1
		cancel1()
	}()
	go func() {
		cancel2()
	}()
	<-ctx2.Done()
	return x // want "x is read here and written"
}

func SafeSharedCancelTree() int {
	parent, cancelParent := context.WithCancel(context.Background())
	child, cancelChild := context.WithCancel(parent)
	defer cancelChild()
	var x int
	go func() {
		x = 1
		cancelParent()
	}()
	<-child.Done()
	return x
}

// Intentional conservative suppression: external parent context may have
// custom cancellation/AfterFunc ordering that the local package cannot see.
func ConservativeExternalParentCancel(parent context.Context) int {
	_, cancel1 := context.WithCancel(parent)
	ctx2, cancel2 := context.WithCancel(parent)
	defer cancel2()
	var x int
	go func() {
		x = 1
		cancel1()
	}()
	<-ctx2.Done()
	return x
}

func IndependentCancelCauseSelect() int {
	_, cancel1 := context.WithCancelCause(context.Background())
	ctx2, cancel2 := context.WithCancelCause(context.Background())
	var x int
	go func() {
		x = 1
		cancel1(errors.New("done1"))
	}()
	go func() {
		cancel2(errors.New("done2"))
	}()
	select {
	case <-ctx2.Done():
	}
	return x // want "x is read here and written"
}

func IndependentCancelErrPoll() int {
	_, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	var x int
	go func() {
		x = 1
		cancel1()
	}()
	go func() {
		cancel2()
	}()
	for ctx2.Err() == nil {
	}
	return x // want "x is read here and written"
}

// Conservative suppression: WithTimeout can cancel via timer, not only cancel().
func ConservativeTimedContext() int {
	_, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	var x int
	go func() {
		x = 1
		cancel1()
	}()
	<-ctx2.Done()
	return x
}

// Conservative suppression: context.AfterFunc on ctx1 may relay cancellation.
func ConservativeAfterFuncRelay() int {
	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	context.AfterFunc(ctx1, cancel2)
	var x int
	go func() {
		x = 1
		cancel1()
	}()
	<-ctx2.Done()
	return x
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	analyzertest.Run(t, dir, diagOnly(a), "syncobj")
}
