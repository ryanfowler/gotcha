package protected

import (
	"sync"
	"sync/atomic"
)

type pubSub struct{ X int }

type pubJob struct {
	mu     sync.Mutex
	Name   string
	Status int
	Result int
	Other  int
	Atomic int64
	sub    pubSub
	done   chan struct{}
}

func (j *pubJob) waitHelper() { <-j.done }

type pubOther struct {
	Name string
}

type waiterIface interface{ Wait() }

type PubQueue struct {
	mu        sync.Mutex
	jobs      chan *pubJob
	ranged    chan *pubJob
	selCh     chan *pubJob
	maps      chan map[string]int
	reqCh     chan *pubJob
	roCh      chan *pubJob
	disjCh    chan *pubJob
	cloneCh   chan *pubJob
	lockCh    chan *pubJob
	nestedCh  chan *pubJob
	oneLockCh chan *pubJob
	anySameCh chan any
	anyDiffCh chan any
	helperCh  chan *pubJob
	ifaceCh   chan *pubJob
	futureCh  chan *pubJob
	futureRng chan *pubJob
	objMuCh   chan *pubJob
	atomicCh  chan *pubJob
	stop      chan struct{}
}

// Positive: write after send, consumer reads via <-ch.
func (q *PubQueue) EnqueueWriteAfterSend() {
	j := &pubJob{Name: "a"}
	q.jobs <- j
	j.Status = 1 // want `an object sent on protected.PubQueue.jobs is written after the send, while ConsumeJobs receives from protected.PubQueue.jobs and reads the same part`
}

func (q *PubQueue) ConsumeJobs() int {
	j := <-q.jobs
	return j.Status
}

// Positive: write after send, consumer reads via range.
func (q *PubQueue) EnqueueRanged() {
	j := &pubJob{}
	q.ranged <- j
	j.Status = 2 // want `an object sent on protected.PubQueue.ranged is written after the send, while ConsumeRanged receives from protected.PubQueue.ranged and reads the same part`
}

func (q *PubQueue) ConsumeRanged() int {
	sum := 0
	for j := range q.ranged {
		sum += j.Status
	}
	return sum
}

// Positive: read after send, consumer writes via select.
func (q *PubQueue) EnqueueReadAfterSend() int {
	j := &pubJob{}
	q.selCh <- j
	return j.Result // want `an object sent on protected.PubQueue.selCh is read after the send, while ConsumeSelect receives from protected.PubQueue.selCh and writes the same part`
}

func (q *PubQueue) ConsumeSelect() {
	select {
	case j := <-q.selCh:
		j.Result = 42
	case <-q.stop:
	}
}

// Positive: map mutated after send, consumer reads map.
func (q *PubQueue) EnqueueMap() {
	m := map[string]int{"a": 1}
	q.maps <- m
	m["b"] = 2 // want `an object sent on protected.PubQueue.maps is written after the send, while ConsumeMap receives from protected.PubQueue.maps and reads the same part`
}

func (q *PubQueue) ConsumeMap() int {
	m := <-q.maps
	return m["b"]
}

// Positive: package-level global channel.
var globalPubCh = make(chan *pubJob, 4)

func GlobalEnqueue() {
	j := &pubJob{}
	globalPubCh <- j
	j.Name = "late" // want `an object sent on protected.globalPubCh is written after the send, while GlobalConsume receives from protected.globalPubCh and reads the same part`
}

func GlobalConsume() string {
	j := <-globalPubCh
	return j.Name
}

// Negative: request/response wait between send and access.
func (q *PubQueue) SafeRequestResponse() int {
	j := &pubJob{done: make(chan struct{})}
	q.reqCh <- j
	<-j.done
	return j.Result
}

func (q *PubQueue) HandleRequest() {
	j := <-q.reqCh
	j.Result = 7
	close(j.done)
}

// Negative: read-read only.
func (q *PubQueue) SafeReadOnly() string {
	j := &pubJob{Name: "ok"}
	q.roCh <- j
	return j.Name
}

func (q *PubQueue) ConsumeReadOnly() string {
	j := <-q.roCh
	return j.Name
}

// Negative: disjoint fields.
func (q *PubQueue) SafeDisjointFields() {
	j := &pubJob{}
	q.disjCh <- j
	j.Other = 9
}

func (q *PubQueue) ConsumeDisjointFields() int {
	j := <-q.disjCh
	return j.Status
}

// Negative: clone before send.
func (q *PubQueue) SafeCloneBeforeSend() {
	j := &pubJob{Status: 1}
	cp := *j
	q.cloneCh <- &cp
	j.Status = 2
}

func (q *PubQueue) ConsumeClone() int {
	j := <-q.cloneCh
	return j.Status
}

// Negative: both sides hold a lock.
func (q *PubQueue) SafeLockedSend() {
	j := &pubJob{}
	q.mu.Lock()
	q.lockCh <- j
	j.Status = 1
	q.mu.Unlock()
}

func (q *PubQueue) SafeLockedConsume() int {
	j := <-q.lockCh
	q.mu.Lock()
	defer q.mu.Unlock()
	return j.Status
}

// Negative: write before send (normal initialization).
func (q *PubQueue) SafeInitBeforeSend(jobs []*pubJob) {
	for _, j := range jobs {
		j.Status = 1
		q.jobs <- j
	}
}

// Positive: inline nested field mutated after send.
func (q *PubQueue) EnqueueNested() {
	j := &pubJob{}
	q.nestedCh <- j
	j.sub.X = 5 // want `an object sent on protected.PubQueue.nestedCh is written after the send, while ConsumeNested receives from protected.PubQueue.nestedCh and reads the same part`
}

func (q *PubQueue) ConsumeNested() int {
	j := <-q.nestedCh
	return j.sub.X
}

// Positive: lock held on producer only, consumer unlocked.
func (q *PubQueue) EnqueueOneSideLock() {
	j := &pubJob{}
	q.mu.Lock()
	q.oneLockCh <- j
	j.Status = 3 // want `an object sent on protected.PubQueue.oneLockCh is written after the send, while ConsumeOneSideLock receives from protected.PubQueue.oneLockCh and reads the same part`
	q.mu.Unlock()
}

func (q *PubQueue) ConsumeOneSideLock() int {
	j := <-q.oneLockCh
	return j.Status
}

// Positive: chan any sending and receiving the same concrete type.
func (q *PubQueue) EnqueueAnySame() {
	j := &pubJob{}
	q.anySameCh <- j
	j.Name = "race" // want `an object sent on protected.PubQueue.anySameCh is written after the send, while ConsumeAnySame receives from protected.PubQueue.anySameCh and reads the same part`
}

func (q *PubQueue) ConsumeAnySame() string {
	v := <-q.anySameCh
	return v.(*pubJob).Name
}

// Negative: chan any sending *pubOther while consumer asserts *pubJob (different types, same field name).
func (q *PubQueue) SafeAnyDifferentTypes() {
	o := &pubOther{}
	q.anyDiffCh <- o
	o.Name = "ok"
}

func (q *PubQueue) ConsumeAnyDifferentTypes() string {
	v := <-q.anyDiffCh
	if j, ok := v.(*pubJob); ok {
		return j.Name
	}
	return ""
}

// Negative: producer waits in a helper not named Wait.
func (q *PubQueue) SafeHelperWait() int {
	j := &pubJob{done: make(chan struct{})}
	q.helperCh <- j
	j.waitHelper()
	return j.Result
}

func (q *PubQueue) ConsumeHelperWait() {
	j := <-q.helperCh
	j.Result = 9
	close(j.done)
}

// Negative: producer waits via interface or func value.
func (q *PubQueue) SafeIfaceWait(w waiterIface) int {
	j := &pubJob{}
	q.ifaceCh <- j
	w.Wait()
	return j.Result
}

func (q *PubQueue) ConsumeIfaceWait() {
	j := <-q.ifaceCh
	j.Result = 9
}

// Negative: consumer waits on future channel (direct and range).
func (q *PubQueue) SafeFutureDirect() {
	j := &pubJob{done: make(chan struct{})}
	q.futureCh <- j
	j.Result = 11
	close(j.done)
}

func (q *PubQueue) ConsumeFutureDirect() int {
	j := <-q.futureCh
	<-j.done
	return j.Result
}

func (q *PubQueue) SafeFutureRange() {
	j := &pubJob{done: make(chan struct{})}
	q.futureRng <- j
	j.Result = 12
	close(j.done)
}

func (q *PubQueue) ConsumeFutureRange() int {
	sum := 0
	for j := range q.futureRng {
		<-j.done
		sum += j.Result
	}
	return sum
}

// Negative: per-object mutex held on both sides.
func (q *PubQueue) SafePerObjectMutex() {
	j := &pubJob{}
	q.objMuCh <- j
	j.mu.Lock()
	j.Status = 4
	j.mu.Unlock()
}

func (q *PubQueue) ConsumePerObjectMutex() int {
	j := <-q.objMuCh
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.Status
}

// Negative: atomic access on both sides.
func (q *PubQueue) SafeAtomicField() {
	j := &pubJob{}
	q.atomicCh <- j
	atomic.StoreInt64(&j.Atomic, 1)
}

func (q *PubQueue) ConsumeAtomicField() int64 {
	j := <-q.atomicCh
	return atomic.LoadInt64(&j.Atomic)
}
