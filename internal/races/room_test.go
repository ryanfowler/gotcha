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

// A close does not use room in the buffer.
func SendAndClose() int {
	var x int
	done := make(chan struct{}, 1)
	go func() {
		x = 1
		<-done
	}()
	done <- struct{}{}
	close(done)
	return x // want "x is read here and written"
}

func SendAndCloseUnbuffered() int {
	var x int
	done := make(chan struct{})
	go func() {
		x = 1
		<-done
	}()
	done <- struct{}{}
	close(done)
	return x
}

// Each call with a depth sends on the channel of its caller. These sends fill the buffer, so the last one waits.
func Recursion(fill chan struct{}, depth int) int {
	if depth == 0 {
		var x int
		done := make(chan struct{}, 2)
		Recursion(done, 1)
		Recursion(done, 2)
		go func() {
			x = 1
			<-done
		}()
		done <- struct{}{}
		return x
	}
	fill <- struct{}{}
	return 0
}

func RecursionInCalls(fill chan struct{}, depth int) int {
	if depth == 0 {
		var x int
		done := make(chan struct{}, 1)
		go func() {
			x = 1
			<-done
		}()
		RecursionInCalls(done, 1)
		RecursionInCalls(done, 2)
		return x
	}
	fill <- struct{}{}
	return 0
}

func IndirectRecursion(fill chan struct{}, depth int) int {
	if depth == 0 {
		var x int
		done := make(chan struct{}, 2)
		again(done)
		again(done)
		go func() {
			x = 1
			<-done
		}()
		done <- struct{}{}
		return x
	}
	fill <- struct{}{}
	return 0
}

func again(ch chan struct{}) { IndirectRecursion(ch, 1) }

func RecursionWithSelect(fill, stop chan struct{}, depth int) int {
	if depth == 0 {
		var x int
		done := make(chan struct{}, 2)
		RecursionWithSelect(done, stop, 1)
		RecursionWithSelect(done, stop, 2)
		go func() {
			x = 1
			<-done
		}()
		done <- struct{}{}
		return x
	}
	select {
	case fill <- struct{}{}:
	case <-stop:
	}
	return 0
}

// The inner call replaces the channel in the variable, and both calls send on it.
func SharedVariable() {
	var done chan struct{}
	var f func(depth int) int
	f = func(depth int) int {
		var x int
		done = make(chan struct{}, 1)
		if depth == 0 {
			f(1)
			go func() {
				x = 1
				<-done
			}()
		}
		done <- struct{}{}
		return x
	}
	f(0)
}

// The goroutine sends before its access, and the starter receives after its own.
func Mirror() {
	var x int
	done := make(chan struct{}, 1)
	go func() {
		done <- struct{}{}
		println(x)
	}()
	x = 1 // want "x is written here and read"
	<-done
}

func MirrorUnbuffered() {
	var x int
	done := make(chan struct{})
	go func() {
		done <- struct{}{}
		println(x)
	}()
	x = 1
	<-done
}

func MirrorFullBuffer() {
	var x int
	done := make(chan struct{}, 1)
	done <- struct{}{}
	go func() {
		done <- struct{}{}
		println(x)
	}()
	x = 1
	<-done
}

func MirrorLoopFillsBuffer() {
	var x int
	done := make(chan struct{}, 1)
	go func() {
		for range 2 {
			done <- struct{}{}
		}
		println(x)
	}()
	x = 1
	<-done
}

func MirrorWorker() {
	var x int
	done := make(chan struct{}, 1)
	go sendThenRead(done, &x)
	x = 1 // want "x is written here and read"
	<-done
}

func sendThenRead(ch chan struct{}, x *int) {
	ch <- struct{}{}
	println(*x)
}

// Each of the two inner calls starts a goroutine that sends on the channel of its caller.
func MirrorRecursion(fill chan struct{}, depth int) {
	var x int
	done := make(chan struct{}, 2)
	if depth == 0 {
		MirrorRecursion(done, 1)
		MirrorRecursion(done, 2)
		return
	}
	go sendThenPrint(fill, &x)
	x = 1
	<-done
}

func sendThenPrint(ch chan struct{}, x *int) {
	ch <- struct{}{}
	println(*x)
}

func TwoGoroutines() {
	var x int
	done, ended := make(chan struct{}, 1), make(chan struct{})
	go func() {
		x = 1 // want "x is written in the goroutine"
		<-done
	}()
	go func() {
		defer close(ended)
		done <- struct{}{}
		println(x)
	}()
	<-ended
}

func TwoGoroutinesUnbuffered() {
	var x int
	done, ended := make(chan struct{}), make(chan struct{})
	go func() {
		x = 1
		<-done
	}()
	go func() {
		defer close(ended)
		done <- struct{}{}
		println(x)
	}()
	<-ended
}
`,
	}, "room")
}
