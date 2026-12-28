package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestPoolAsyncConfidence checks that a finding is proven only if the function itself uses the object
// again: it does not show when another goroutine is done with the object.
func TestPoolAsyncConfidence(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": `package p

import "sync"

var pool = sync.Pool{New: func() any { return make([]byte, 0, 16) }}

func Send(ch chan []byte) {
	b := pool.Get().([]byte)
	ch <- b
	pool.Put(b)
}

func Twice() {
	b := pool.Get().([]byte)
	defer pool.Put(b)
	pool.Put(b)
}
`})
	want := map[string]string{"p.Send": report.ConfidenceLikely, "p.Twice": report.ConfidenceProven}
	for _, r := range analyzertest.Run(discard{t}, dir, races.Analyzer, "p") {
		findings := r.Result.(*races.Result).Findings
		if len(findings) != len(want) {
			t.Errorf("%d findings, want %d", len(findings), len(want))
		}
		for _, f := range findings {
			if f.Confidence != want[f.Func] {
				t.Errorf("%s is %s, want %s", f.Func, f.Confidence, want[f.Func])
			}
		}
	}
}

// TestPoolAsyncConsumers tests buffers retained by asynchronous consumers:
// early pool return, deferred return, retry, cloned payload, explicit
// completion, and exclusive handoff.
func TestPoolAsyncConsumers(t *testing.T) {
	runFiles(t, report.RulePoolUseAfterPut, map[string]string{
		"poolasync/poolasync.go": `package poolasync

import (
	"bytes"
	"io"
	"net/http"
	"slices"
	"sync"
)

var bufPool = sync.Pool{
	New: func() any { return new(bytes.Buffer) },
}

type job struct {
	payload []byte
}

// --- Positives ---

// 1. Early pool return before http.Client.Do reads req.Body wrapping buf.Bytes().
func EarlyPutBeforeHTTPDo(client *http.Client, url string) error {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("hello")
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(buf.Bytes()))
	if err != nil {
		bufPool.Put(buf)
		return err
	}
	bufPool.Put(buf)
	resp, err := client.Do(req) // want "used here after being put into sync.Pool"
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// 2. Deferred pool return while returning an io.ReadCloser wrapping buf.Bytes().
func DeferPutReturningReader() io.ReadCloser {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("data")
	defer bufPool.Put(buf)
	return io.NopCloser(bytes.NewReader(buf.Bytes())) // want "is returned here, but deferred sync.Pool.Put"
}

// 3. Deferred pool return after sending pooled slice to async channel consumer.
func DeferPutChannelConsumer(ch chan<- []byte) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	defer bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
	ch <- buf.Bytes()
}

// 4. Deferred pool return after sending struct holding pooled slice on channel.
func DeferPutStructChannelConsumer(ch chan<- *job) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	defer bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
	ch <- &job{payload: buf.Bytes()}
}

// 5. Direct pool return after launching goroutine using pooled buffer without wait.
func DirectPutGoroutineConsumer(consume func([]byte)) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	go consume(buf.Bytes())
	bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
}

// 6. Struct sent by value on channel with deferred Put.
func DeferPutStructValueChannelConsumer(ch chan<- job) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	defer bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
	ch <- job{payload: buf.Bytes()}
}

// 7. Defer Put registered AFTER send still runs before consumer finishes.
func DeferPutAfterSend(ch chan<- []byte) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	ch <- buf.Bytes()
	defer bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
}

// 8. Unrelated mutex lock does NOT wait for async consumer completion.
func PutAfterUnrelatedMutex(ch chan<- []byte, mu *sync.Mutex) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	ch <- buf.Bytes()
	mu.Lock()
	mu.Unlock()
	bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
}

// 9. LIFO defer ordering: defer wg.Wait() registered BEFORE defer Put runs AFTER Put!
func DeferPutBeforeDeferWaitLIFO(consume func([]byte)) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	var wg sync.WaitGroup
	wg.Add(1)
	defer wg.Wait()
	defer bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
	go func(b []byte) {
		defer wg.Done()
		consume(b)
	}(buf.Bytes())
}

// 10. Retry loop: putting buffer back before retrying client.Do(req).
func RetryWithEarlyPut(client *http.Client, url string) error {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("retry-body")
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(buf.Bytes()))
	if err != nil {
		bufPool.Put(buf)
		return err
	}
	bufPool.Put(buf)
	for i := 0; i < 2; i++ {
		resp, err := client.Do(req) // want "used here after being put into sync.Pool"
		if err == nil {
			resp.Body.Close()
			return nil
		}
	}
	return nil
}

// 0. The other case of the select gives the buffer to the consumer.
func PutAfterSelectSend(ch chan<- []byte, done <-chan struct{}) {
	buf := bufPool.Get().(*bytes.Buffer)
	select {
	case ch <- buf.Bytes():
		bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
	case <-done:
	}
}

func PutAfterSecondSelectSend(ch, other chan<- []byte) {
	buf := bufPool.Get().(*bytes.Buffer)
	select {
	case ch <- buf.Bytes():
	case other <- buf.Bytes():
		bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
	}
}

// --- Negatives ---

// The send does not occur if the case of done runs.
func SafePutInOtherCase(ch chan<- []byte, done <-chan struct{}) {
	for {
		buf := bufPool.Get().(*bytes.Buffer)
		select {
		case ch <- buf.Bytes():
		case <-done:
			bufPool.Put(buf)
			return
		}
	}
}

// Safe: non-blocking select puts buffer only on default (send did not happen).
func SafeNonBlockingSelectDefaultPut(ch chan<- []byte) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	select {
	case ch <- buf.Bytes():
		return
	default:
		bufPool.Put(buf)
	}
}

// Safe: loop reacquires fresh buffer each iteration; transfers or puts independently.
func SafeLoopFreshBuffer(ch chan<- []byte, items []string) {
	for _, s := range items {
		buf := bufPool.Get().(*bytes.Buffer)
		buf.Reset()
		buf.WriteString(s)
		if len(s) > 0 {
			ch <- buf.Bytes()
			continue
		}
		bufPool.Put(buf)
	}
}

// Safe: struct field overwritten with clone before send.
func SafeStructFieldOverwrittenWithClone(ch chan<- *job) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	defer bufPool.Put(buf)
	j := &job{payload: buf.Bytes()}
	j.payload = bytes.Clone(buf.Bytes())
	ch <- j
}

// Safe: reading req.Method (non-Body metadata) after Put.
func SafeReadReqMethodAfterPut(url string) (string, error) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("hello")
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(buf.Bytes()))
	if err != nil {
		bufPool.Put(buf)
		return "", err
	}
	bufPool.Put(buf)
	return req.Method, nil
}

// Safe: whole-struct overwrite detaches backing storage before Put.
func SafeWholeStructDetachBeforePut(ch chan<- []byte) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	ch <- buf.Bytes()
	*buf = bytes.Buffer{}
	bufPool.Put(buf)
}

// Safe: goroutine only evaluates len(slice), never reads backing storage.
func SafeGoroutineLenOnly(out chan<- int) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	defer bufPool.Put(buf)
	go func(b []byte) {
		out <- len(b)
	}(buf.Bytes())
}

// Safe: LIFO defer ordering where defer wg.Wait() is registered AFTER defer Put.
func SafeLIFODeferWaitRunsBeforePut(consume func([]byte)) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	var wg sync.WaitGroup
	wg.Add(1)
	defer bufPool.Put(buf)
	defer wg.Wait()
	go func(b []byte) {
		defer wg.Done()
		consume(b)
	}(buf.Bytes())
}

// Safe: cloned payload sent to channel consumer.
func SafeClonedPayload(ch chan<- []byte) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	defer bufPool.Put(buf)
	ch <- bytes.Clone(buf.Bytes())
}

// Safe: cloned slice via slices.Clone sent to channel consumer.
func SafeSlicesClonedPayload(ch chan<- []byte) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	defer bufPool.Put(buf)
	ch <- slices.Clone(buf.Bytes())
}

// Safe: explicit completion wait before returning buffer to pool.
func SafeExplicitCompletionChannel(ch chan<- []byte, ack <-chan struct{}) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	ch <- buf.Bytes()
	<-ack
	bufPool.Put(buf)
}

// Safe: explicit WaitGroup join before deferred Put runs.
func SafeExplicitCompletionWG(consume func([]byte)) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	defer bufPool.Put(buf)
	var wg sync.WaitGroup
	wg.Add(1)
	go func(b []byte) {
		defer wg.Done()
		consume(b)
	}(buf.Bytes())
	wg.Wait()
}

// Safe: exclusive handoff (buffer is not returned to pool).
func SafeExclusiveHandoff(ch chan<- []byte) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	ch <- buf.Bytes()
}

// Safe: ownership flag prevents Put when buffer was handed off.
func SafeOwnershipFlagPut(ch chan<- []byte, ready bool) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	sent := false
	if ready {
		ch <- buf.Bytes()
		sent = true
	}
	if !sent {
		bufPool.Put(buf)
	}
}

// Safe: opposite condition guards defer Put and async handoff.
func SafeOppositeConditionDeferBefore(ch chan<- []byte, async bool) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	if !async {
		defer bufPool.Put(buf)
	}
	if async {
		ch <- buf.Bytes()
	}
}

// Safe: opposite condition guards async handoff and later defer Put.
func SafeOppositeConditionDeferAfter(ch chan<- []byte, async bool) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	if async {
		ch <- buf.Bytes()
	}
	if !async {
		defer bufPool.Put(buf)
	}
}

// Bug: unrelated condition does not exclude Put after handoff.
func BadConditionalPutAfterSend(ch chan<- []byte, shouldPut bool) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	ch <- buf.Bytes()
	if shouldPut {
		bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
	}
}

// Safe: direct Put guarded by opposite condition from handoff.
func SafeOppositeConditionDirectPut(ch chan<- []byte, async bool) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	if async {
		ch <- buf.Bytes()
	}
	if !async {
		bufPool.Put(buf)
	}
}

// Bug: unconditional defer Put with a flag-guarded handoff must still report.
func BadDeferBeforeFlaggedSend(ch chan<- []byte, cond bool) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	defer bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
	send := false
	if cond {
		send = true
	}
	if send {
		ch <- buf.Bytes()
	}
}

// Bug: unconditional handoff followed by Put guarded by an unrelated flag must still report.
func BadPutOnUnrelatedFlag(ch chan<- []byte, failed bool) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString("msg")
	ch <- buf.Bytes()
	cleanup := false
	if failed {
		cleanup = true
	}
	if cleanup {
		bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
	}
}
`,
	}, "poolasync")
}

// TestPoolSelectEmptyCases checks that a non-blocking send with an empty send
// case and an empty default still reports pool-use-after-put, while a Put
// confined to another select case stays silent.
func TestPoolSelectEmptyCases(t *testing.T) {
	runFiles(t, report.RulePoolUseAfterPut, map[string]string{
		"poolselect/poolselect.go": `package poolselect

import (
	"bytes"
	"sync"
)

var bufPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func BadSelectEmptyDefaultPut(ch chan<- []byte) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.WriteString("m")
	select {
	case ch <- buf.Bytes():
	default:
	}
	bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
}

func BadSelectEmptyDefaultDeferPut(ch chan<- []byte) {
	buf := bufPool.Get().(*bytes.Buffer)
	defer bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
	buf.WriteString("m")
	select {
	case ch <- buf.Bytes():
	default:
	}
}

func BadSelectThreeCasesEmptySendAndDefault(ch chan<- []byte, done <-chan struct{}, n *int) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.WriteString("m")
	select {
	case <-done:
		*n++
	case ch <- buf.Bytes():
	default:
	}
	bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
}

func SafeSelectPutOnlyInRecvCase(ch chan<- []byte, done <-chan struct{}) {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.WriteString("m")
	select {
	case <-done:
		bufPool.Put(buf)
	case ch <- buf.Bytes():
	default:
	}
}
`,
	}, "poolselect")
}

// TestPoolSelectWait checks a select whose case waits for the consumer immediately after the send.
func TestPoolSelectWait(t *testing.T) {
	runFiles(t, report.RulePoolUseAfterPut, map[string]string{
		"poolwait/poolwait.go": `package poolwait

import (
	"bytes"
	"sync"
)

var bufPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func SafeWaitInSendCase(ch chan<- []byte, ack <-chan int) {
	buf := bufPool.Get().(*bytes.Buffer)
	select {
	case ch <- buf.Bytes():
		<-ack
	default:
	}
	bufPool.Put(buf)
}

func SafeDeferPutWaitInSendCase(ch chan<- []byte, wg *sync.WaitGroup) {
	buf := bufPool.Get().(*bytes.Buffer)
	defer bufPool.Put(buf)
	select {
	case ch <- buf.Bytes():
		wg.Wait()
	default:
	}
}

func SafeWaitAfterSelect(ch chan<- []byte, ack <-chan int) {
	buf := bufPool.Get().(*bytes.Buffer)
	select {
	case ch <- buf.Bytes():
	default:
	}
	<-ack
	bufPool.Put(buf)
}

func BadWaitInOtherCase(ch chan<- []byte, ack <-chan int) {
	buf := bufPool.Get().(*bytes.Buffer)
	select {
	case ch <- buf.Bytes():
	default:
		<-ack
	}
	bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
}

func BadWaitOnlySometimes(ch chan<- []byte, ack <-chan int, slow bool) {
	buf := bufPool.Get().(*bytes.Buffer)
	select {
	case ch <- buf.Bytes():
		if slow {
			<-ack
		}
	default:
	}
	bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
}

// Only the first send has a wait.
func BadWaitInOneOfTwoSends(ch, other chan<- []byte, ack <-chan int) {
	buf := bufPool.Get().(*bytes.Buffer)
	select {
	case ch <- buf.Bytes():
		<-ack
	case other <- buf.Bytes():
	}
	bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
}
`,
	}, "poolwait")
}

// TestPoolAsyncForms checks closures, a Put in a branch, loops, and two Puts.
func TestPoolAsyncForms(t *testing.T) {
	runFiles(t, report.RulePoolUseAfterPut, map[string]string{
		"poolforms/poolforms.go": `package poolforms

import (
	"bytes"
	"sync"
)

var bufPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func BadClosure(consume func([]byte)) {
	buf := bufPool.Get().(*bytes.Buffer)
	go func() { consume(buf.Bytes()) }()
	bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
}

func SafeClosureLenOnly(out chan<- int) {
	buf := bufPool.Get().(*bytes.Buffer)
	b := buf.Bytes()
	go func() { out <- len(b) }()
	bufPool.Put(buf)
}

func BadDeferPutInBranch(ch chan<- []byte, back bool) {
	buf := bufPool.Get().(*bytes.Buffer)
	if back {
		defer bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
	}
	ch <- buf.Bytes()
}

// The Put in the next iteration gives back a different buffer.
func SafeLoopNonBlockingSend(ch chan<- []byte, items []string) {
	for _, s := range items {
		buf := bufPool.Get().(*bytes.Buffer)
		if len(s) > 3 {
			select {
			case ch <- buf.Bytes():
				continue
			default:
			}
		}
		bufPool.Put(buf)
	}
}

func SafePutNeverRuns(ch chan<- []byte) {
	buf := bufPool.Get().(*bytes.Buffer)
	ch <- buf.Bytes()
	if false {
		bufPool.Put(buf)
	}
}

// One send gives one finding.
func BadTwoPuts(ch chan<- []byte, first bool) {
	buf := bufPool.Get().(*bytes.Buffer)
	ch <- buf.Bytes()
	if first {
		bufPool.Put(buf) // want "returned to sync.Pool while an asynchronous consumer still holds an alias"
		return
	}
	bufPool.Put(buf)
}
`,
	}, "poolforms")
}

// TestPoolDeferPutGlobalAndNil checks that a deferred closure calling Put on
// a global address or nil (whose Parent is nil) does not panic.
func TestPoolDeferPutGlobalAndNil(t *testing.T) {
	runFiles(t, report.RulePoolUseAfterPut, map[string]string{
		"poolnil/poolnil.go": `package poolnil

import (
	"bytes"
	"sync"
)

var (
	p      = sync.Pool{New: func() any { return new(bytes.Buffer) }}
	global bytes.Buffer
)

func DeferPutGlobal() {
	defer func() { p.Put(&global) }()
}

func DeferPutNil() {
	defer func() { p.Put(nil) }()
}
`,
	}, "poolnil")
}
