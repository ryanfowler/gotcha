// Package derived holds the effects of the standard library that the
// analysis must find in the source of the library, without a model.
package derived

import (
	"bytes"
	"container/list"
	"encoding/binary"
	"math/big"
	"strings"
	"sync"
)

func builderWriteVsString() string {
	var b strings.Builder
	go func() { b.WriteString("hi") }()
	return b.String() // want `b\.buf is read here and written`
}

func listPushVsLen() int {
	l := list.New()
	go func() { l.PushBack(1) }()
	return l.Len() // want `l\.len is read here and written`
}

func bigAddVsSign() int {
	x := big.NewInt(1)
	y := big.NewInt(2)
	go func() { x.Add(x, y) }()
	return x.Sign() // want `x\.(abs|neg) is read here and written`
}

func putVsRead(buf []byte) uint64 {
	go func() { binary.BigEndian.PutUint64(buf, 42) }()
	return binary.BigEndian.Uint64(buf) // want `buf\[0\] is read here and written`
}

// Size and ReadAt read only the field s. Read does not write it.
func readerReadVsSize() {
	r := bytes.NewReader([]byte("hello world"))
	buf1 := make([]byte, 2)
	buf2 := make([]byte, 2)
	var wg sync.WaitGroup
	wg.Go(func() { _, _ = r.Read(buf1) })
	wg.Go(func() { _, _ = r.ReadAt(buf2, 0) })
	wg.Go(func() { _ = r.Size() })
	wg.Wait()
}

// The source does not show that WriteString always writes the buffer:
// the slow path can panic before the write. A model states that effect.
// Readers of a buffer do not write.
func bufferReaders() {
	var buf bytes.Buffer
	buf.WriteString("hi")
	var wg sync.WaitGroup
	wg.Go(func() { _ = buf.Len() })
	wg.Go(func() { _ = buf.String() })
	wg.Go(func() { _ = buf.Bytes() })
	wg.Wait()
}

func bigReaders() {
	x := big.NewInt(1)
	y := big.NewInt(2)
	var wg sync.WaitGroup
	wg.Go(func() { _ = x.Cmp(y) })
	wg.Go(func() { _ = x.Sign() })
	wg.Go(func() { _ = x.String() })
	wg.Wait()
}
