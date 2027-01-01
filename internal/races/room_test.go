package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestSendWithRoom has goroutines that receive after an access. The send of the starter waits for the receive only if the buffer can be
// full. Each function with a race has a correct one next to it.
func TestSendWithRoom(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleGoroutineRace, map[string]string{
		"room/room.go": `package room

import "sync"

func Reverse() int {
	var x int
	done := make(chan struct{}, 1)
	go func() {
		x = 1
		<-done
	}()
	done <- struct{}{}
	return x // want "x is read here and written"
}

func Unbuffered() int {
	var x int
	done := make(chan struct{})
	go func() {
		x = 1
		<-done
	}()
	done <- struct{}{}
	return x
}

func ZeroCapacity() int {
	var x int
	done := make(chan struct{}, 0)
	go func() {
		x = 1
		<-done
	}()
	done <- struct{}{}
	return x
}

func UnknownCapacity(n int) int {
	var x int
	done := make(chan struct{}, n)
	go func() {
		x = 1
		<-done
	}()
	done <- struct{}{}
	return x
}

func TwoSendsHaveRoom() int {
	var x int
	done := make(chan struct{}, 2)
	go func() {
		x = 1
		<-done
	}()
	done <- struct{}{}
	done <- struct{}{}
	return x // want "x is read here and written"
}

// The second send waits for the receive.
func TwoSendsFillBuffer() int {
	var x int
	done := make(chan struct{}, 1)
	go func() {
		x = 1
		<-done
	}()
	done <- struct{}{}
	done <- struct{}{}
	return x
}

func FullBeforeStart() int {
	var x int
	sem := make(chan struct{}, 1)
	sem <- struct{}{}
	go func() {
		x = 1
		<-sem
	}()
	sem <- struct{}{}
	return x
}

func LoopFillsBuffer() int {
	var x int
	done := make(chan struct{}, 1)
	go func() {
		x = 1
		<-done
	}()
	for range 2 {
		done <- struct{}{}
	}
	return x
}

func ChannelOfEachIteration() {
	for range 2 {
		var x int
		done := make(chan struct{}, 1)
		go func() {
			x = 1
			<-done
		}()
		done <- struct{}{}
		println(x) // want "x is read here and written"
	}
}

// The goroutine fills the buffer, and then receives after its access.
func GoroutineFillsBuffer() int {
	var x int
	done := make(chan struct{}, 1)
	full := make(chan struct{})
	go func() {
		done <- struct{}{}
		close(full)
		x = 1
		<-done
	}()
	<-full
	done <- struct{}{}
	return x
}

func HelperFillsBuffer() int {
	var x int
	done := make(chan struct{}, 1)
	fill(done)
	go func() {
		x = 1
		<-done
	}()
	done <- struct{}{}
	return x
}

func fill(ch chan struct{}) { ch <- struct{}{} }

func UnknownCodeFillsBuffer(f func(chan struct{})) int {
	var x int
	done := make(chan struct{}, 1)
	f(done)
	go func() {
		x = 1
		<-done
	}()
	done <- struct{}{}
	return x
}

func SelectSend(stop chan int) int {
	var x int
	done := make(chan struct{}, 1)
	go func() {
		x = 1
		<-done
	}()
	select {
	case done <- struct{}{}:
	case <-stop:
		return 0
	}
	return x // want "x is read here and written"
}

func SelectSendUnbuffered(stop chan int) int {
	var x int
	done := make(chan struct{})
	go func() {
		x = 1
		<-done
	}()
	select {
	case done <- struct{}{}:
	case <-stop:
		return 0
	}
	return x
}

func AlsoWaitGroup() int {
	var x int
	var wg sync.WaitGroup
	done := make(chan struct{}, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		x = 1
		<-done
	}()
	done <- struct{}{}
	wg.Wait()
	return x
}

func AlsoClose() int {
	var x int
	done, ended := make(chan struct{}, 1), make(chan struct{})
	go func() {
		x = 1
		<-done
		close(ended)
	}()
	done <- struct{}{}
	<-ended
	return x
}

func AlsoMutex() int {
	var x int
	var mu sync.Mutex
	done := make(chan struct{}, 1)
	go func() {
		mu.Lock()
		x = 1
		mu.Unlock()
		<-done
	}()
	done <- struct{}{}
	mu.Lock()
	defer mu.Unlock()
	return x
}

// The goroutine makes its access only after the send, and the send comes after the read.
func AccessAfterReceive() int {
	var x int
	done := make(chan struct{}, 1)
	go func() {
		<-done
		x = 1
	}()
	y := x
	done <- struct{}{}
	return y
}
`,
	}, "room")
}
