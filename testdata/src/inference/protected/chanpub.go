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
	Meta   map[string]int
	sub    pubSub
	done   chan struct{}
}

func (j *pubJob) waitHelper() { <-j.done }

type pubOther struct {
	Name string
}

type waiterIface interface{ Wait() }

type PubQueue struct {
	mu             sync.Mutex
	jobs           chan *pubJob
	ranged         chan *pubJob
	selCh          chan *pubJob
	maps           chan map[string]int
	reqCh          chan *pubJob
	roCh           chan *pubJob
	disjCh         chan *pubJob
	cloneCh        chan *pubJob
	lockCh         chan *pubJob
	nestedCh       chan *pubJob
	oneLockCh      chan *pubJob
	anySameCh      chan any
	anyDiffCh      chan any
	helperCh       chan *pubJob
	ifaceCh        chan *pubJob
	futureCh       chan *pubJob
	futureRng      chan *pubJob
	objMuCh        chan *pubJob
	atomicCh       chan *pubJob
	selSendCh      chan *pubJob
	selAfterCh     chan *pubJob
	selNonBlockCh  chan *pubJob
	selSafeDefCh   chan *pubJob
	selSafeFlagCh  chan *pubJob
	selSafeWaitCh  chan *pubJob
	loopSendCh     chan *pubJob
	mapFieldCh     chan *pubJob
	mapFieldLenCh  chan *pubJob
	mapFieldSafeCh chan *pubJob
	mapFieldLockCh chan *pubJob
	sentMapFieldCh chan map[string]int
	sentMapAnyCh   chan any
	cowMapCh       chan *pubJob
	consRepMapCh   chan *pubJob
	unlkRepMapCh   chan *pubJob
	swapConsMapCh  chan *pubJob
	swapProdMapCh  chan *pubJob
	meta           map[string]int
	stop           chan struct{}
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

// Positive: write inside select send case.
func (q *PubQueue) EnqueueSelectSend() {
	j := &pubJob{}
	select {
	case q.selSendCh <- j:
		j.Status = 1 // want `an object sent on protected.PubQueue.selSendCh is written after the send, while ConsumeSelectSend receives from protected.PubQueue.selSendCh and reads the same part`
	case <-q.stop:
	}
}

func (q *PubQueue) ConsumeSelectSend() int {
	j := <-q.selSendCh
	return j.Status
}

// Positive: write after select when the other case returns.
func (q *PubQueue) EnqueueSelectAfterReturn() {
	j := &pubJob{}
	select {
	case q.selAfterCh <- j:
	case <-q.stop:
		return
	}
	j.Status = 2 // want `an object sent on protected.PubQueue.selAfterCh is written after the send, while ConsumeSelectAfterReturn receives from protected.PubQueue.selAfterCh and reads the same part`
}

func (q *PubQueue) ConsumeSelectAfterReturn() int {
	j := <-q.selAfterCh
	return j.Status
}

// Positive: write inside non-blocking 1-case select send.
func (q *PubQueue) EnqueueSelectNonBlocking() {
	j := &pubJob{}
	select {
	case q.selNonBlockCh <- j:
		j.Status = 3 // want `an object sent on protected.PubQueue.selNonBlockCh is written after the send, while ConsumeSelectNonBlocking receives from protected.PubQueue.selNonBlockCh and reads the same part`
	default:
	}
}

func (q *PubQueue) ConsumeSelectNonBlocking() int {
	j := <-q.selNonBlockCh
	return j.Status
}

// Negative: write inside default/other branch of select (send did not happen).
func (q *PubQueue) SafeSelectDefaultWrite() {
	j := &pubJob{}
	select {
	case q.selSafeDefCh <- j:
	default:
		j.Status = 4
	}
}

func (q *PubQueue) ConsumeSafeSelectDefault() int {
	j := <-q.selSafeDefCh
	return j.Status
}

// Negative: write after select guarded by !sent flag.
func (q *PubQueue) SafeSelectFlagWrite() {
	j := &pubJob{}
	sent := false
	select {
	case q.selSafeFlagCh <- j:
		sent = true
	case <-q.stop:
	}
	if !sent {
		j.Status = 5
	}
}

func (q *PubQueue) ConsumeSafeSelectFlag() int {
	j := <-q.selSafeFlagCh
	return j.Status
}

// Negative: wait after select send before reading result.
func (q *PubQueue) SafeSelectWaitAfterSend() int {
	j := &pubJob{done: make(chan struct{})}
	select {
	case q.selSafeWaitCh <- j:
		<-j.done
		return j.Result
	case <-q.stop:
		return 0
	}
}

func (q *PubQueue) ConsumeSafeSelectWait() {
	j := <-q.selSafeWaitCh
	j.Result = 7
	close(j.done)
}

// Positive: send inside a loop followed by write to the sent object.
func (q *PubQueue) EnqueueLoopSend(jobs []*pubJob) {
	for _, j := range jobs {
		q.loopSendCh <- j
		j.Status = 6 // want `an object sent on protected.PubQueue.loopSendCh is written after the send, while ConsumeLoopSend receives from protected.PubQueue.loopSendCh and reads the same part`
	}
}

func (q *PubQueue) ConsumeLoopSend() int {
	j := <-q.loopSendCh
	return j.Status
}

// Positive: write to map field of sent struct after send.
func (q *PubQueue) EnqueueMapField() {
	j := &pubJob{Meta: map[string]int{"a": 1}}
	q.mapFieldCh <- j
	j.Meta["b"] = 2 // want `an object sent on protected.PubQueue.mapFieldCh is written after the send, while ConsumeMapField receives from protected.PubQueue.mapFieldCh and reads the same part`
}

func (q *PubQueue) ConsumeMapField() int {
	j := <-q.mapFieldCh
	return j.Meta["a"]
}

// Positive: write to map field vs consumer len(j.Meta).
func (q *PubQueue) EnqueueMapFieldLen() {
	j := &pubJob{Meta: map[string]int{"a": 1}}
	q.mapFieldLenCh <- j
	j.Meta["b"] = 2 // want `an object sent on protected.PubQueue.mapFieldLenCh is written after the send, while ConsumeMapFieldLen receives from protected.PubQueue.mapFieldLenCh and reads the same part`
}

func (q *PubQueue) ConsumeMapFieldLen() int {
	j := <-q.mapFieldLenCh
	return len(j.Meta)
}

// Negative: map field replaced before send; old map mutated after send.
func (q *PubQueue) SafeMapFieldReplaced() {
	j := &pubJob{Meta: map[string]int{"a": 1}}
	old := j.Meta
	j.Meta = map[string]int{"c": 3}
	q.mapFieldSafeCh <- j
	old["b"] = 2
}

func (q *PubQueue) ConsumeSafeMapFieldReplaced() int {
	j := <-q.mapFieldSafeCh
	return j.Meta["c"]
}

// Negative: map field synchronized with per-object mutex.
func (q *PubQueue) SafeMapFieldLocked() {
	j := &pubJob{Meta: map[string]int{"a": 1}}
	q.mapFieldLockCh <- j
	j.mu.Lock()
	j.Meta["b"] = 2
	j.mu.Unlock()
}

func (q *PubQueue) ConsumeSafeMapFieldLocked() int {
	j := <-q.mapFieldLockCh
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.Meta["a"]
}

// Positive: map loaded from a struct field and sent directly on a channel.
func (q *PubQueue) EnqueueLoadedMapDirect() {
	m := q.meta
	q.sentMapFieldCh <- m
	m["k"] = 1 // want `an object sent on protected.PubQueue.sentMapFieldCh is written after the send, while ConsumeLoadedMapDirect receives from protected.PubQueue.sentMapFieldCh and reads the same part`
}

func (q *PubQueue) ConsumeLoadedMapDirect() int {
	m := <-q.sentMapFieldCh
	return m["a"]
}

// Positive: map loaded from a struct field and sent via chan any.
func (q *PubQueue) EnqueueLoadedMapAny(j *pubJob) {
	m := j.Meta
	q.sentMapAnyCh <- m
	m["k"] = 1 // want `an object sent on protected.PubQueue.sentMapAnyCh is written after the send, while ConsumeLoadedMapAny receives from protected.PubQueue.sentMapAnyCh and reads the same part`
}

func (q *PubQueue) ConsumeLoadedMapAny() int {
	m := (<-q.sentMapAnyCh).(map[string]int)
	return m["a"]
}

// Negative: producer replaces map field under lock (copy-on-write); consumer takes snapshot.
func (q *PubQueue) SafeMapCopyOnWrite(j *pubJob) {
	q.cowMapCh <- j
	j.mu.Lock()
	j.Meta = map[string]int{"x": 1}
	j.Meta["A"] = 1
	j.mu.Unlock()
}

func (q *PubQueue) ConsumeSafeMapCopyOnWrite() int {
	j := <-q.cowMapCh
	j.mu.Lock()
	m := j.Meta
	j.mu.Unlock()
	return m["a"]
}

// Negative: consumer replaces map field under lock; producer takes snapshot.
func (q *PubQueue) SafeMapConsumerReplaces(j *pubJob) int {
	q.consRepMapCh <- j
	j.mu.Lock()
	m := j.Meta
	j.mu.Unlock()
	return len(m)
}

func (q *PubQueue) ConsumeSafeMapConsumerReplaces() {
	j := <-q.consRepMapCh
	j.mu.Lock()
	j.Meta = map[string]int{}
	j.Meta["B"] = 1
	j.mu.Unlock()
}

// Positive: unlocked replacement + map write produces only one report (on the field store).
func (q *PubQueue) EnqueueUnlockedReplaceMap(j *pubJob) {
	q.unlkRepMapCh <- j
	j.Meta = map[string]int{} // want `an object sent on protected.PubQueue.unlkRepMapCh is written after the send, while ConsumeUnlockedReplaceMap receives from protected.PubQueue.unlkRepMapCh and reads the same part`
	j.Meta["C"] = 1
}

func (q *PubQueue) ConsumeUnlockedReplaceMap() int {
	j := <-q.unlkRepMapCh
	return j.Meta["a"]
}

// Negative: consumer swaps and drains map under lock after loading it.
func (q *PubQueue) SafeSwapDrainConsumer(j *pubJob) {
	q.swapConsMapCh <- j
	j.mu.Lock()
	j.Meta["x"] = 1
	j.mu.Unlock()
}

func (q *PubQueue) ConsumeSafeSwapDrainConsumer() int {
	j := <-q.swapConsMapCh
	j.mu.Lock()
	m := j.Meta
	j.Meta = make(map[string]int)
	j.mu.Unlock()
	return len(m)
}

// Negative: producer swaps and drains map under lock after loading it.
func (q *PubQueue) SafeSwapDrainProducer(j *pubJob) int {
	q.swapProdMapCh <- j
	j.mu.Lock()
	m := j.Meta
	j.Meta = make(map[string]int)
	j.mu.Unlock()
	sum := 0
	for _, v := range m {
		sum += v
	}
	return sum
}

func (q *PubQueue) ConsumeSafeSwapDrainProducer() {
	j := <-q.swapProdMapCh
	j.mu.Lock()
	j.Meta["y"] = 2
	j.mu.Unlock()
}
