package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestPoolReplacedObject checks that the code owns the memory that it read from an object, if each path replaces the
// object before it goes back to the pool.
func TestPoolReplacedObject(t *testing.T) {
	runFiles(t, report.RulePoolUseAfterPut, map[string]string{
		"replaced/replaced.go": `package replaced

import (
	"bytes"
	"io"
	"sync"
)

var pool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

type item struct {
	n   int
	buf bytes.Buffer
}

var items = sync.Pool{New: func() any { return new(item) }}

func SafeDirect() []byte {
	buf := pool.Get().(*bytes.Buffer)
	buf.WriteString("a")
	out := buf.Bytes()
	*buf = bytes.Buffer{}
	pool.Put(buf)
	return out
}

func SafeDeferred() []byte {
	buf := pool.Get().(*bytes.Buffer)
	defer pool.Put(buf)
	buf.WriteString("a")
	out := buf.Bytes()
	*buf = bytes.Buffer{}
	return out
}

func SafeDerived() (byte, io.Reader) {
	buf := pool.Get().(*bytes.Buffer)
	out := buf.Bytes()[1:]
	r := bytes.NewReader(out)
	*buf = bytes.Buffer{}
	pool.Put(buf)
	return out[0], r
}

func SafeEachPath(large bool) []byte {
	buf := pool.Get().(*bytes.Buffer)
	out := buf.Bytes()
	if large {
		*buf = bytes.Buffer{}
	} else {
		*buf = *bytes.NewBuffer(make([]byte, 0, 64))
	}
	pool.Put(buf)
	return out
}

func SafeOneReturn(large bool) []byte {
	buf := pool.Get().(*bytes.Buffer)
	defer pool.Put(buf)
	out := buf.Bytes()
	if large {
		*buf = bytes.Buffer{}
		return out
	}
	return nil
}

func SafeCaptured() []byte {
	buf := pool.Get().(*bytes.Buffer)
	defer func() { pool.Put(buf) }()
	out := buf.Bytes()
	*buf = bytes.Buffer{}
	return out
}

func SafeField() []byte {
	x := items.Get().(*item)
	out := x.buf.Bytes()
	x.buf = bytes.Buffer{}
	items.Put(x)
	return out
}

func SafeOwner() []byte {
	x := items.Get().(*item)
	defer items.Put(x)
	out := x.buf.Bytes()
	*x = item{}
	return out
}

func SafeLoop(names []string, use func([]byte)) {
	for _, name := range names {
		buf := pool.Get().(*bytes.Buffer)
		buf.WriteString(name)
		out := buf.Bytes()
		if len(out) == 0 {
			continue
		}
		*buf = bytes.Buffer{}
		pool.Put(buf)
		use(out)
	}
}

func SafeGoroutine(use func([]byte)) {
	buf := pool.Get().(*bytes.Buffer)
	defer pool.Put(buf)
	out := buf.Bytes()
	*buf = bytes.Buffer{}
	go func() { use(out) }()
}

func SafeSend(ch chan<- []byte) {
	buf := pool.Get().(*bytes.Buffer)
	defer pool.Put(buf)
	ch <- buf.Bytes()
	*buf = bytes.Buffer{}
}

func BadBefore() []byte {
	buf := pool.Get().(*bytes.Buffer)
	*buf = bytes.Buffer{}
	buf.WriteString("a")
	out := buf.Bytes()
	pool.Put(buf)
	return out // want "is returned here after being put into sync.Pool"
}

func BadBeforeDeferred() []byte {
	buf := pool.Get().(*bytes.Buffer)
	defer pool.Put(buf)
	*buf = bytes.Buffer{}
	buf.WriteString("a")
	return buf.Bytes() // want "is returned here, but deferred sync.Pool.Put"
}

func BadBeforeSend(ch chan<- []byte) {
	buf := pool.Get().(*bytes.Buffer)
	*buf = bytes.Buffer{}
	buf.WriteString("a")
	ch <- buf.Bytes()
	pool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
}

func BadOnePath(large bool) []byte {
	buf := pool.Get().(*bytes.Buffer)
	out := buf.Bytes()
	if large {
		*buf = bytes.Buffer{}
	}
	pool.Put(buf)
	return out // want "is returned here after being put into sync.Pool"
}

func BadOnePathDeferred(large bool) []byte {
	buf := pool.Get().(*bytes.Buffer)
	defer pool.Put(buf)
	out := buf.Bytes()
	if large {
		*buf = bytes.Buffer{}
	}
	return out // want "is returned here, but deferred sync.Pool.Put"
}

func BadAfter() []byte {
	buf := pool.Get().(*bytes.Buffer)
	out := buf.Bytes()
	pool.Put(buf)
	*buf = bytes.Buffer{} // want "is written here after being put into sync.Pool"
	return out
}

func BadSameMemory() []byte {
	buf := pool.Get().(*bytes.Buffer)
	out := buf.Bytes()
	*buf = *bytes.NewBuffer(out[:0])
	pool.Put(buf)
	return out // want "is returned here after being put into sync.Pool"
}

func makeBuf(b []byte) *bytes.Buffer { return bytes.NewBuffer(b) }

func BadHelper() []byte {
	buf := pool.Get().(*bytes.Buffer)
	out := buf.Bytes()
	*buf = *makeBuf(out[:0])
	pool.Put(buf)
	return out // want "is returned here after being put into sync.Pool"
}

func BadLocal() []byte {
	buf := pool.Get().(*bytes.Buffer)
	out := buf.Bytes()
	var next bytes.Buffer
	next = *bytes.NewBuffer(out[:0])
	next.WriteByte('a')
	*buf = next
	pool.Put(buf)
	return out // want "is returned here after being put into sync.Pool"
}

func BadFilled(fill func(*bytes.Buffer, []byte)) []byte {
	buf := pool.Get().(*bytes.Buffer)
	out := buf.Bytes()
	next := new(bytes.Buffer)
	fill(next, out)
	*buf = *next
	pool.Put(buf)
	return out // want "is returned here after being put into sync.Pool"
}

func SafeFresh(n int) []byte {
	buf := pool.Get().(*bytes.Buffer)
	defer pool.Put(buf)
	out := buf.Bytes()
	switch n {
	case 0:
		*buf = *new(bytes.Buffer)
	case 1:
		*buf = *bytes.NewBuffer(bytes.Clone(out))
	case 2:
		*buf = *bytes.NewBufferString(string(out))
	case 3:
		*buf = *bytes.NewBuffer(append([]byte(nil), out...))
	case 4:
		next := bytes.NewBuffer(make([]byte, 0, n))
		next.Write(out)
		*buf = *next
	default:
		var next bytes.Buffer
		next.Grow(n)
		*buf = next
	}
	return out
}

func BadRestored() []byte {
	buf := pool.Get().(*bytes.Buffer)
	old := *buf
	out := buf.Bytes()
	*buf = bytes.Buffer{}
	*buf = old
	pool.Put(buf)
	return out // want "is returned here after being put into sync.Pool"
}

func BadCopiedField() []byte {
	x := items.Get().(*item)
	out := x.buf.Bytes()
	*x = item{buf: x.buf}
	items.Put(x)
	return out // want "is returned here after being put into sync.Pool"
}

func BadOtherField() []byte {
	x := items.Get().(*item)
	out := x.buf.Bytes()
	x.n = 0
	items.Put(x)
	return out // want "is returned here after being put into sync.Pool"
}

func BadObject(ch chan<- *bytes.Buffer) {
	buf := pool.Get().(*bytes.Buffer)
	ch <- buf
	*buf = bytes.Buffer{}
	pool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
}
`}, "replaced")
}
