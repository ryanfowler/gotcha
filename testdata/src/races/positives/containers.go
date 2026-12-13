package positives

import (
	"bytes"
	"container/list"
	"math/big"
	"sort"
	"strings"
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
