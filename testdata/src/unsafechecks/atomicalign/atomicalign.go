// Package atomicalign holds fixtures for the atomic-align-32 rule.
package atomicalign

import "sync/atomic"

type Bad struct {
	flag  bool
	count int64
}

type Good struct {
	count int64
	flag  bool
}

type Padded struct {
	a, b  int32
	count int64
}

type Typed struct {
	flag  bool
	count atomic.Int64
}

type Inner struct {
	n uint64
}

type Outer struct {
	flag  int32
	inner Inner
}

type OuterOK struct {
	inner Inner
	flag  int32
}

var global int64

// ---- True positives.

func (b *Bad) Inc() {
	atomic.AddInt64(&b.count, 1) // want `atomic.AddInt64 on field Bad.count, which is at offset 4 on 32-bit platforms`
}

func (b *Bad) Load() int64 {
	return atomic.LoadInt64(&b.count) // want `atomic.LoadInt64 on field Bad.count, which is at offset 4`
}

func (b *Bad) CAS(old, new int64) bool {
	return atomic.CompareAndSwapInt64(&b.count, old, new) // want `atomic.CompareAndSwapInt64 on field Bad.count`
}

func (o *Outer) Inc() {
	atomic.AddUint64(&o.inner.n, 1) // want `atomic.AddUint64 on field Outer.inner.n, which is at offset 4`
}

func Local() int64 {
	var b Bad
	atomic.StoreInt64(&b.count, 1) // want `atomic.StoreInt64 on field Bad.count`
	return b.count
}

// ---- False-positive traps.

func (g *Good) Inc() {
	atomic.AddInt64(&g.count, 1)
}

func (p *Padded) Inc() {
	atomic.AddInt64(&p.count, 1)
}

func (t *Typed) Inc() {
	t.count.Add(1)
}

func (o *OuterOK) Inc() {
	atomic.AddUint64(&o.inner.n, 1)
}

func Global() {
	atomic.AddInt64(&global, 1)
}

func Variable() int64 {
	var n int64
	atomic.AddInt64(&n, 1)
	return n
}

func Element(xs []int64) {
	atomic.AddInt64(&xs[1], 1)
}

// A 32-bit operation has no alignment problem.
type Small struct {
	flag bool
	n    int32
}

func (s *Small) Inc() {
	atomic.AddInt32(&s.n, 1)
}

// ---- Arrays, slices, and named number types.

type Elem struct {
	flag int32
	n    int64
	pad  int32
}

type WithArrays struct {
	x   int32
	arr [2]Elem
	cnt [3]int64
}

// The array starts at offset 4, and the field n is at offset 4 of each
// 16-byte element: offset 8.
func (w *WithArrays) IncElem(i int) {
	atomic.AddInt64(&w.arr[i].n, 1)
}

// The array cnt starts at offset 36.
func (w *WithArrays) IncCount() {
	atomic.AddInt64(&w.cnt[0], 1) // want `atomic.AddInt64 on field WithArrays.cnt\[0\], which is at offset 36`
}

func (w *WithArrays) IncCountAt(i int) {
	atomic.AddInt64(&w.cnt[i], 1) // want `atomic.AddInt64 on field WithArrays.cnt\[i\], which is at offset 36`
}

// An element of a slice of 12-byte structs can start at any multiple
// of 12.
type Odd struct {
	n   int64
	pad int32
}

func SliceOfOdd(xs []Odd, i int) {
	atomic.AddInt64(&xs[i].n, 1)
}

// An element of a slice of 16-byte structs starts at a multiple of 8.
func SliceOfElem(xs []Elem, i int) {
	atomic.AddInt64(&xs[i].n, 1) // want `atomic.AddInt64 on field Elem.n, which is at offset 4`
}

type counter int64

type Named struct {
	flag int32
	c    counter
}

func (h *Named) Inc() {
	atomic.AddInt64((*int64)(&h.c), 1) // want `atomic.AddInt64 on field Named.c, which is at offset 4`
}

// A generic struct has no layout until it has type arguments.
type Box[T any] struct {
	v T
	n int64
}

func (b *Box[T]) Inc() {
	atomic.AddInt64(&b.n, 1)
}

// The outer struct moves the counter to a multiple of 8.
type tail struct {
	state uint32
	n     uint64
}

type outer struct {
	flags uint32
	tail  tail
}

func (t *tail) Inc() { atomic.AddUint64(&t.n, 1) }

func (o *outer) Inc() { o.tail.Inc() }
