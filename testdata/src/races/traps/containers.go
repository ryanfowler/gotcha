package traps

import (
	"bytes"
	"container/heap"
	clist "container/list"
	"container/ring"
	"encoding/binary"
	"encoding/json"
	"hash/maphash"
	"io"
	"math/big"
	"strings"
	"sync"
)

func disjointConstSliceIndices(s []int) {
	var wg sync.WaitGroup
	wg.Go(func() { s[0] = 1 })
	wg.Go(func() { s[1] = 2 })
	wg.Wait()
}

func reassignedSliceNoRace() int {
	s := make([]int, 2)
	go func(x []int) { x[0] = 1 }(s)
	s = make([]int, 2)
	return s[0]
}

func copyPrefixVsTailIndex(buf, header []byte) {
	go func() { copy(buf, header) }()
	buf[8] = 1
}

func bytesReaderReadAtConcurrent() {
	r := bytes.NewReader([]byte("hello world"))
	buf1 := make([]byte, 2)
	buf2 := make([]byte, 2)
	var wg sync.WaitGroup
	wg.Go(func() { _, _ = r.ReadAt(buf1, 0) })
	wg.Go(func() { _, _ = r.ReadAt(buf2, 2) })
	wg.Wait()
}

func stringsReaderReadAtAndLen() {
	r := strings.NewReader("hello world")
	buf := make([]byte, 2)
	var wg sync.WaitGroup
	wg.Go(func() { _, _ = r.ReadAt(buf, 0) })
	wg.Go(func() { _ = r.Len() })
	wg.Wait()
}

type trapMapItem struct {
	n int
}

func disjointConstMapKeys() {
	m := map[string]*trapMapItem{
		"a": {n: 0},
		"b": {n: 0},
	}
	var wg sync.WaitGroup
	wg.Go(func() { m["a"].n = 1 })
	wg.Go(func() { m["b"].n = 2 })
	wg.Wait()
}

func mutatedMapUnderLockNoRace() {
	m := map[string]*trapMapItem{"a": {n: 0}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Go(func() {
		mu.Lock()
		it := m["a"]
		mu.Unlock()
		it.n = 1
	})
	mu.Lock()
	m["a"] = &trapMapItem{}
	it := m["a"]
	mu.Unlock()
	it.n = 2
	wg.Wait()
}

func bigIntConcurrentReads() {
	x := big.NewInt(42)
	y := big.NewInt(10)
	var wg sync.WaitGroup
	wg.Go(func() { _ = x.Cmp(y) })
	wg.Go(func() { _ = x.Sign() })
	wg.Go(func() { _ = x.String() })
	wg.Wait()
}

// Size and ReadAt read only the field s. Read does not write it.
func bytesReaderReadVsReadAtAndSize() {
	r := bytes.NewReader([]byte("hello world"))
	buf1 := make([]byte, 2)
	buf2 := make([]byte, 2)
	var wg sync.WaitGroup
	wg.Go(func() { _, _ = r.Read(buf1) })
	wg.Go(func() { _, _ = r.ReadAt(buf2, 0) })
	wg.Go(func() { _ = r.Size() })
	wg.Wait()
}

func stringsReaderReadVsReadAtAndSize() {
	r := strings.NewReader("hello world")
	buf1 := make([]byte, 2)
	buf2 := make([]byte, 2)
	var wg sync.WaitGroup
	wg.Go(func() { _, _ = r.Read(buf1) })
	wg.Go(func() { _, _ = r.ReadAt(buf2, 0) })
	wg.Go(func() { _ = r.Size() })
	wg.Wait()
}

func listLenVsMoveToFront() {
	l := clist.New()
	e := l.PushBack(1)
	l.PushBack(2)
	var wg sync.WaitGroup
	wg.Go(func() { l.MoveToFront(e) })
	wg.Go(func() { _ = l.Len() })
	wg.Wait()
}

func ringNextVsValueWrite() {
	r := ring.New(2)
	var wg sync.WaitGroup
	wg.Go(func() { _ = r.Next() })
	wg.Go(func() { r.Value = 1 })
	wg.Wait()
}

func capturedSliceRangeEarlyBreakNoRace() {
	s := make([]int, 5)
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range s {
			if i == 2 {
				break
			}
			s[i] = i
		}
	})
	wg.Go(func() { s[3] = 1 })
	wg.Wait()
}

func capturedSliceForEarlyBreakNoRace() {
	s := make([]int, 5)
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 0; i < len(s); i++ {
			if i == 2 {
				break
			}
			s[i] = i
		}
	})
	wg.Go(func() { s[3] = 1 })
	wg.Wait()
}

func boundLockMethodValueNoPanic() int {
	var mu sync.Mutex
	x := 0
	lock := mu.Lock
	unlock := mu.Unlock
	var wg sync.WaitGroup
	wg.Go(func() {
		lock()
		x = 1
		unlock()
	})
	lock()
	v := x
	unlock()
	wg.Wait()
	return v
}

type safeStructHeap struct {
	mu sync.Mutex
	xs []int
}

func (h *safeStructHeap) Len() int           { return len(h.xs) }
func (h *safeStructHeap) Less(i, j int) bool { return h.xs[i] < h.xs[j] }
func (h *safeStructHeap) Swap(i, j int)      { h.xs[i], h.xs[j] = h.xs[j], h.xs[i] }
func (h *safeStructHeap) Push(x any)         { h.mu.Lock(); h.xs = append(h.xs, x.(int)); h.mu.Unlock() }
func (h *safeStructHeap) Pop() any           { h.mu.Lock(); defer h.mu.Unlock(); return 0 }

func structBackedHeapNoFalsePositive() {
	h := &safeStructHeap{}
	var wg sync.WaitGroup
	wg.Go(func() { heap.Push(h, 1) })
	_ = heap.Pop(h)
	wg.Wait()
}

func binaryPutPrefixVsTailIndex(buf []byte) {
	var wg sync.WaitGroup
	wg.Go(func() { binary.BigEndian.PutUint64(buf, 1) })
	buf[8] = 2
	wg.Wait()
}

func boundLockInSameFuncNoPanic() int {
	var mu sync.Mutex
	x := 0
	f := mu.Lock
	u := mu.Unlock
	f()
	x = 1
	u()
	return x
}

func boundStdlibWriteNoFalsePositive(p []byte) byte {
	var buf bytes.Buffer
	w := buf.Write
	go func() { _, _ = w(p) }()
	return p[0]
}

func jsonEncoderConcurrentEncodeSafe() {
	enc := json.NewEncoder(io.Discard)
	go func() { _ = enc.Encode(1) }()
	_ = enc.Encode(2)
}

type trapIntHeap []int

func (h trapIntHeap) Len() int           { return len(h) }
func (h trapIntHeap) Less(i, j int) bool { return h[i] < h[j] }
func (h trapIntHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *trapIntHeap) Push(x any)        { *h = append(*h, x.(int)) }
func (h *trapIntHeap) Pop() any          { return 0 }

func heapFixVsLenSafe() int {
	h := &trapIntHeap{3, 1, 2}
	go func() { heap.Fix(h, 0) }()
	return len(*h)
}

func maphashSizeVsWriteSafe() int {
	var h maphash.Hash
	go func() { _, _ = h.WriteString("a") }()
	return h.Size()
}

// The loop makes a channel for each worker. A worker uses only its own channel,
// and the later iterations write the other elements.
func oneChannelForEachWorker(n int) {
	chs := make([]chan int, n)
	var wg sync.WaitGroup
	for i := range chs {
		chs[i] = make(chan int)
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for v := range chs[i] {
				println(v)
			}
		}(i)
	}
	for _, ch := range chs {
		close(ch)
	}
	wg.Wait()
}
