package positives

import (
	"bytes"
	"container/heap"
	"container/list"
	"container/ring"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"hash/maphash"
	"math/big"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
)

func constSliceIndexRace(s []int) int {
	go func() { s[0] = 1 }()
	return s[0] // want `s\[0\] is read here and written`
}

func constSliceVsRangeRace(s []int) {
	go func() {
		for i := range s {
			s[i] = i
		}
	}()
	_ = s[0] // want `s\[0\] is read here and written`
}

func fullResliceRace(s []int) int {
	sub := s[:]
	go func() { sub[0] = 1 }()
	return s[0] // want `s\[0\] is read here and written`
}

func arrayFullResliceRace() int {
	var a [4]int
	s := a[:]
	go func() { s[0] = 1 }()
	return a[0] // want `a\[0\] is read here and written`
}

func copyVsStringRace(dst, src []byte) string {
	go func() { copy(dst, src) }()
	return string(dst) // want `dst\[\.\.\.\] is read here and written`
}

func copyReadVsClearRace(dst, src []byte) {
	go func() { copy(dst, src) }()
	clear(src) // want `src\[\.\.\.\] is written here and read`
}

func clearSliceVsReadRace(s []int) int {
	go func() { clear(s) }()
	return s[0] // want `s\[0\] is read here and written`
}

func appendSpreadVsWriteRace(dst, src []int) []int {
	go func() { src[0] = 1 }()
	return append(dst, src...) // want `src\[\.\.\.\] is read here and written`
}

func byteSliceToStringRace(b []byte) string {
	go func() { b[0] = 'x' }()
	return string(b) // want `b\[\.\.\.\] is read here and written`
}

type mapItem struct {
	n int
}

func constMapKeyRace() int {
	m := map[string]*mapItem{"a": {n: 0}}
	go func() { m["a"].n = 1 }()
	return m["a"].n // want `m\["a"\]\.n is read here and written`
}

func sortIntsRace(s []int) int {
	go func() { sort.Ints(s) }()
	return s[0] // want `s\[0\] is read here and written`
}

func sortSliceRace(s []int) int {
	go func() { sort.Slice(s, func(i, j int) bool { return s[i] < s[j] }) }()
	return s[0] // want `s\[0\] is read here and written`
}

func bytesEqualRace(a, b []byte) bool {
	go func() { a[0] = 1 }()
	return bytes.Equal(a, b) // want `a\[\.\.\.\] is read here and written`
}

func bytesReaderRace() {
	r := bytes.NewReader([]byte("hello"))
	buf1 := make([]byte, 2)
	buf2 := make([]byte, 2)
	go func() { _, _ = r.Read(buf1) }()
	_, _ = r.Read(buf2) // want `r is written here and written`
}

func stringsReaderRace() {
	r := strings.NewReader("hello")
	buf1 := make([]byte, 2)
	buf2 := make([]byte, 2)
	go func() { _, _ = r.Read(buf1) }()
	_, _ = r.Read(buf2) // want `r is written here and written`
}

func bigIntRace() string {
	x := big.NewInt(1)
	y := big.NewInt(2)
	go func() { x.Add(x, y) }()
	return x.String() // want `x is read here and written`
}

func containerListRace() int {
	l := list.New()
	go func() { l.PushBack(1) }()
	return l.Len() // want `l is read here and written`
}

type intHeap []int

func (h intHeap) Len() int           { return len(h) }
func (h intHeap) Less(i, j int) bool { return h[i] < h[j] }
func (h intHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *intHeap) Push(x any)        { *h = append(*h, x.(int)) }
func (h *intHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[:n-1]
	return x
}

func containerHeapRace() {
	h := &intHeap{3, 1, 2}
	heap.Init(h)
	go func() { heap.Push(h, 4) }()
	_ = heap.Pop(h) // want `h is written here and written`
}

type heapHolder struct {
	pq intHeap
}

func (c *heapHolder) containerHeapInitVsElemReadRace() int {
	go func() { heap.Init(&c.pq) }()
	return c.pq[0] // want `c\.pq\[0\] is read here and written`
}

func containerHeapFixVsPushRace() {
	h := &intHeap{3, 1, 2}
	go func() { heap.Push(h, 4) }()
	heap.Fix(h, 0) // want `h\[\.\.\.\] is written here and written`
}

func containerRingRace() int {
	r := ring.New(3)
	s := ring.New(2)
	go func() { r.Link(s) }()
	return r.Len() // want `r\.next is read here and written`
}

func httpHeaderRace() string {
	h := make(http.Header)
	go func() { h.Set("X-Test", "1") }()
	return h.Get("X-Test") // want `h\[\.\.\.\] is read here and written`
}

func urlValuesRace() string {
	v := make(url.Values)
	go func() { v.Set("k", "1") }()
	return v.Get("k") // want `v\[\.\.\.\] is read here and written`
}

func binaryBigEndianRace(buf []byte) uint64 {
	go func() { binary.BigEndian.PutUint64(buf, 42) }()
	return binary.BigEndian.Uint64(buf) // want `buf\[\.\.\.\] is read here and written`
}

func binaryByteOrderIfaceRace(order binary.ByteOrder, buf []byte) uint64 {
	go func() { order.PutUint64(buf, 42) }()
	return order.Uint64(buf) // want `buf\[\.\.\.\] is read here and written`
}

func hexEncodeRace(dst, src []byte) string {
	go func() { hex.Encode(dst, src) }()
	return hex.EncodeToString(dst) // want `dst\[\.\.\.\] is read here and written`
}

func base64EncodeRace(dst, src []byte) string {
	go func() { base64.StdEncoding.Encode(dst, src) }()
	return base64.StdEncoding.EncodeToString(dst) // want `dst\[\.\.\.\] is read here and written`
}

func maphashRace() uint64 {
	var h maphash.Hash
	go func() { _, _ = h.WriteString("hello") }()
	return h.Sum64() // want `h is read here and written`
}

// The second loop writes each element, and the goroutines of the first loop
// still use them.
func channelsForWorkersTooLate(n int) {
	chs := make([]chan int, n)
	var wg sync.WaitGroup
	for i := range chs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			println(chs[i])
		}(i)
	}
	for i := range chs {
		chs[i] = make(chan int) // want `chs\[...\] is written here and read at containers.go:\d+ in the goroutine`
	}
	wg.Wait()
}
