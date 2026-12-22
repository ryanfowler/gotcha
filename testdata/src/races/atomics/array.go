package atomics

import "sync/atomic"

type slot struct{ last atomic.Int64 }

type path struct{ send [4]slot }

type link struct{ path path }

// The loop uses only the length of the array, which is constant.
func (l *link) latest() int64 {
	var n int64
	for i := range l.path.send {
		n = max(n, l.path.send[i].last.Load())
	}
	return n
}

func (l *link) mark(i int) { l.path.send[i].last.Store(1) }

func (l *link) run() int64 {
	go l.mark(1)
	return l.latest()
}
