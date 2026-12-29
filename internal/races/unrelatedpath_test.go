package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestUnrelatedWaitOnNoRun has programs with a path that has no wait for the goroutine. In the first program of each pair, the conditions of
// the path exclude each other. In the others, a run takes the path.
func TestUnrelatedWaitOnNoRun(t *testing.T) {
	t.Parallel()
	runConfig(t, map[string]string{
		"path/path.go": `package path

import (
	"context"
	"sync"
	"time"
)

type conn struct{ id int }

func (c *conn) start() error   { return context.Cause(context.TODO()) }
func isShort(err error) bool   { return err != nil && err.Error() == "short" }
func search(q string) []string { return []string{q} }

// The loop goes on only after an error, and only the goroutine gives one.
func Retry(quit chan int, parent context.Context, step func()) {
	var c *conn
	for {
		c = &conn{}
		started := make(chan error, 1)
		go func() {
			step()
			err := c.start()
			step()
			started <- err
		}()
		var err error
		select {
		case err = <-started:
		case <-quit:
			return
		case <-parent.Done():
			select {
			case err = <-started:
			case <-time.After(time.Second):
				err = context.Canceled
			}
			if err != nil {
				return
			}
		}
		if err == nil {
			break
		}
		if !isShort(err) {
			return
		}
		step()
	}
	println(c.id)
}

func RetryAfterCancel(quit chan int, parent context.Context, step func()) {
	var c *conn
	for {
		c = &conn{} // want "c is written here and read"
		started := make(chan error, 1)
		go func() {
			step()
			err := c.start()
			step()
			started <- err
		}()
		var err error
		select {
		case err = <-started:
		case <-quit:
			return
		case <-parent.Done():
			err = context.Canceled
		}
		if err == nil {
			break
		}
		if !isShort(err) {
			return
		}
		step()
	}
	println(c.id)
}

// The channel is nil only if the goroutine did not start.
func Optional(on bool, q string, step func()) {
	var done chan struct{}
	var found []string
	if on {
		done = make(chan struct{})
		go func() {
			defer close(done)
			step()
			found = search(q)
			step()
		}()
	}
	step()
	if done != nil {
		<-done
	}
	println(len(found))
}

func OptionalOtherFlag(on, wait bool, q string, step func()) {
	var done chan struct{}
	var found []string
	if on {
		done = make(chan struct{})
		go func() {
			defer close(done)
			step()
			found = search(q)
			step()
		}()
	}
	step()
	if wait {
		<-done
	}
	println(len(found)) // want "found is read here and written"
}

func OptionalForgets(on, forget bool, q string, step func()) {
	var done chan struct{}
	var found []string
	if on {
		done = make(chan struct{})
		go func(d chan struct{}) {
			defer close(d)
			step()
			found = search(q)
			step()
		}(done)
	}
	step()
	if forget {
		done = nil
	}
	if done != nil {
		<-done
	}
	println(len(found)) // want "found is read here and written"
}

// One condition decides about the start and about the wait.
func SameFlag(on bool, q string, step func()) {
	var found []string
	done := make(chan struct{})
	if on {
		go func() {
			defer close(done)
			step()
			found = search(q)
			step()
		}()
	}
	step()
	if on {
		<-done
	}
	println(len(found))
}

func SameFlagOrOther(on, wait bool, q string, step func()) {
	var found []string
	done := make(chan struct{})
	if on || wait {
		go func() {
			defer close(done)
			step()
			found = search(q)
			step()
		}()
	}
	step()
	if on {
		<-done
	}
	println(len(found)) // want "found is read here and written"
}

// The conditions before the goroutine, and the ones after it that need the same values, give too many places for one search.
func Large(a, b, c, d, e, f, g, h, i, j, k, l bool, on, wait bool, q string, step func()) {
	if a {
		step()
	}
	if b {
		step()
	}
	if c {
		step()
	}
	if d {
		step()
	}
	if e {
		step()
	}
	if f {
		step()
	}
	if g {
		step()
	}
	if h {
		step()
	}
	if i {
		step()
	}
	if j {
		step()
	}
	if k {
		step()
	}
	if l {
		step()
	}
	var found []string
	var done chan struct{}
	if on {
		done = make(chan struct{})
		go func() {
			defer close(done)
			step()
			found = search(q)
			step()
		}()
	}
	if a {
		step()
	}
	if b {
		step()
	}
	if c {
		step()
	}
	if d {
		step()
	}
	if e {
		step()
	}
	if f {
		step()
	}
	if g {
		step()
	}
	if h {
		step()
	}
	if i {
		step()
	}
	if j {
		step()
	}
	if k {
		step()
	}
	if l {
		step()
	}
	step()
	if done != nil {
		<-done
	}
	println(len(found))
}

func LargeOtherFlag(a, b, c, d, e, f, g, h, i, j, k, l bool, on, wait bool, q string, step func()) {
	if a {
		step()
	}
	if b {
		step()
	}
	if c {
		step()
	}
	if d {
		step()
	}
	if e {
		step()
	}
	if f {
		step()
	}
	if g {
		step()
	}
	if h {
		step()
	}
	if i {
		step()
	}
	if j {
		step()
	}
	if k {
		step()
	}
	if l {
		step()
	}
	var found []string
	var done chan struct{}
	if on {
		done = make(chan struct{})
		go func() {
			defer close(done)
			step()
			found = search(q)
			step()
		}()
	}
	if a {
		step()
	}
	if b {
		step()
	}
	if c {
		step()
	}
	if d {
		step()
	}
	if e {
		step()
	}
	if f {
		step()
	}
	if g {
		step()
	}
	if h {
		step()
	}
	if i {
		step()
	}
	if j {
		step()
	}
	if k {
		step()
	}
	if l {
		step()
	}
	step()
	if wait {
		<-done
	}
	println(len(found)) // want "found is read here and written"
}

type job struct{ on bool }

func (j *job) Toggle() { j.on = !j.on }

// An other goroutine can change the field between the two conditions.
func (j *job) OptionalField(q string, step func()) {
	done := make(chan struct{})
	var found []string
	if j.on {
		go func() {
			defer close(done)
			step()
			found = search(q)
			step()
		}()
	}
	step()
	if j.on {
		<-done
	}
	println(len(found)) // want "found is read here and written"
}

// The receive at the end is only for the last goroutine.
func ChainWithLimit(q []string, step func()) (total int) {
	var last chan struct{}
	for i, s := range q {
		if last != nil && i < 10 {
			<-last
		}
		step()
		last = make(chan struct{})
		go func(done chan struct{}) {
			step()
			total += len(s)
			close(done)
		}(last)
	}
	if last != nil {
		<-last
	}
	return total // want "total is read here and written"
}

// One batch runs at a time: done is nil only after the receive.
func Batches(in chan int, term chan int, step func()) {
	var done chan struct{}
	var queue []int
	for {
		if done == nil && len(queue) > 0 {
			batch := queue
			queue = nil
			done = make(chan struct{})
			go func() {
				step()
				println(len(batch))
				close(done)
			}()
		}
		select {
		case v := <-in:
			queue = append(queue, v)
		case <-done:
			done = nil
		case <-term:
			return
		}
	}
}

func BatchesForget(in, reset chan int, term chan int, step func()) {
	var done chan struct{}
	var queue []int
	for {
		if done == nil && len(queue) > 0 {
			batch := queue
			queue = nil
			done = make(chan struct{}) // want "done is written here and read"
			go func() {
				step()
				println(len(batch))
				close(done)
			}()
		}
		select {
		case v := <-in:
			queue = append(queue, v)
		case <-done:
			done = nil
		case <-reset:
			done = nil
		case <-term:
			return
		}
	}
}

// An other signal can end the wait.
func SignalBefore(on bool, step func()) (found int) {
	done := make(chan struct{}, 2)
	if on {
		done <- struct{}{}
		go func() { step(); found = 1; done <- struct{}{} }()
	}
	step()
	if on {
		<-done
	}
	return found // want "found is read here and written"
}

func SignalOfStarter(on, stop bool, step func()) (found int) {
	done := make(chan struct{}, 2)
	if on {
		go func() { step(); found = 1; done <- struct{}{} }()
	}
	step()
	if stop {
		done <- struct{}{}
	}
	if on {
		<-done
	}
	return found // want "found is read here and written"
}

func SignalOfOther(on bool, step func()) (found int) {
	done := make(chan struct{}, 2)
	if on {
		go func() { step(); found = 1; done <- struct{}{} }()
		go func() { step(); done <- struct{}{} }()
	}
	step()
	if on {
		<-done
	}
	return found // want "found is read here and written"
}

func SignalOfUnknown(on bool, step func(), share func(chan struct{})) (found int) {
	done := make(chan struct{}, 2)
	share(done)
	if on {
		go func() { step(); found = 1; done <- struct{}{} }()
	}
	step()
	if on {
		<-done
	}
	return found // want "found is read here and written"
}

func SignalOfCaller(on bool, done chan struct{}, step func()) (found int) {
	if on {
		go func() { step(); found = 1; close(done) }()
	}
	step()
	if on {
		<-done
	}
	return found // want "found is read here and written"
}

func SignalOfContext(on bool, parent context.Context, step func()) (found int) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if on {
		go func() { step(); found = 1; cancel() }()
	}
	step()
	if on {
		<-ctx.Done()
	}
	return found // want "found is read here and written"
}

func SignalTooEarly(on bool, step func()) (found int) {
	done := make(chan struct{}, 2)
	if on {
		go func() { done <- struct{}{}; step(); found = 1; done <- struct{}{} }()
	}
	step()
	if on {
		<-done
	}
	return found // want "found is read here and written"
}

func SignalBeforeDeferred(on bool, step func()) (found int) {
	done := make(chan struct{})
	if on {
		go func() {
			defer func() { step(); found = 1; step() }()
			defer close(done)
			step()
		}()
	}
	step()
	if on {
		<-done
	}
	return found // want "found is read here and written"
}

// The variable has a different channel at the wait.
func NewChannel(on bool, step func()) (found int) {
	var done chan struct{}
	if on {
		done = make(chan struct{})
		go func() { defer close(done); step(); found = 1 }()
		done = make(chan struct{}) // want "done is written here and read"
		close(done)
	}
	step()
	if done != nil {
		<-done
	}
	return found // want "found is read here and written"
}

// The wait is for the goroutine of the iteration before.
func WaitsForLast(n int, step func()) {
	var last chan struct{}
	set := func(done chan struct{}) { last = done }
	for range n {
		found := 0
		done := make(chan struct{})
		go func() { step(); found = 1; close(done) }()
		step()
		if last != nil {
			<-last
		}
		println(found) // want "found is read here and written"
		set(done)
	}
}

func LoadedBefore(n int, on bool, step func()) {
	var done chan struct{}
	for range n {
		found := 0
		last := done
		if on {
			done = make(chan struct{}) // want "done is written here and read"
			go func() { step(); found = 1; close(done) }()
		}
		step()
		if on {
			if last != nil {
				<-last
			} else {
				<-done
			}
		}
		println(found) // want "found is read here and written"
	}
}

func StoredAfter(n int, on bool, step func()) {
	var last chan struct{}
	reset := func() { last = nil }
	for range n {
		found := 0
		done := make(chan struct{})
		if on {
			go func(done chan struct{}) { step(); found = 1; close(done) }(done)
		}
		step()
		if on {
			if last != nil {
				<-last
			} else {
				<-done
			}
		}
		println(found) // want "found is read here and written"
		last = done
	}
	reset()
}

// All goroutines use one channel.
func OneChannel(n int, on bool, step func()) {
	done := make(chan struct{}, n)
	for range n {
		found := 0
		if on {
			go func() { step(); found = 1; done <- struct{}{} }()
		}
		step()
		if on {
			select {
			case <-done:
			case <-time.After(time.Second):
				continue
			}
		}
		println(found) // want "found is read here and written"
	}
}

// The first goroutine can still be there after the timeout, and close the channel of the second one.
func OldGoroutine(n int, on bool, step func()) {
	var done chan struct{}
	for range n {
		found := 0
		if on {
			done = make(chan struct{}) // want "done is written here and read"
			go func() { step(); found = 1; close(done) }()
		}
		step()
		if on {
			select {
			case <-done:
			case <-time.After(time.Second):
				continue
			}
		}
		println(found) // want "found is read here and written"
	}
}

// The goroutine of the iteration before can close the new channel before the next goroutine starts.
func NewChannelTooEarly(n int, on bool, step func()) {
	var done chan struct{}
	pending := false
	for range n {
		found := 0
		if on {
			done = make(chan struct{}) // want "done is written here and read"
			if pending {
				<-done
			}
			pending = true
			go func() { step(); found = 1; close(done) }()
		}
		step()
		if on {
			select {
			case <-done:
				pending = false
			case <-time.After(time.Second):
				continue
			}
		}
		println(found) // want "found is read here and written"
	}
}

// The second signal of a goroutine can be for the next one.
func SignalsTwice(n int, on bool, step func()) {
	var done chan struct{}
	for range n {
		found := 0
		if on {
			done = make(chan struct{}, 2) // want "done is written here and read"
			go func() { step(); found = 1; done <- struct{}{}; step(); done <- struct{}{} }()
		}
		step()
		if on {
			<-done
		}
		println(found) // want "found is read here and written"
	}
}

// Two goroutines run one function.
func SignalOfSecondRun(on bool, step func()) (found int) {
	done := make(chan struct{}, 2)
	work := func() { step(); found = 1; done <- struct{}{} }
	if on {
		go work()
		go work()
	}
	step()
	if on {
		<-done
	}
	return found // want "found is read here and written"
}

// The group is empty for a moment before the goroutine writes.
func Groups(on bool, step func()) (found int) {
	var group sync.WaitGroup
	if on {
		group.Add(1)
		go func() { group.Done(); step(); group.Add(1); step(); found = 1; group.Done() }()
	}
	step()
	if on {
		group.Wait()
	}
	return found // want "found is read here and written"
}

// A call can panic before the wait. The deferred calls then run without the wait.
func Panics(on bool, step func()) {
	var done chan struct{}
	found := 0
	defer func() {
		_ = recover()
		println(found) // want "found is read here and written"
	}()
	if on {
		done = make(chan struct{})
		go func() { defer close(done); step(); found = 1 }()
	}
	step()
	if done != nil {
		<-done
	}
}

func PanicsBeforeShow(on bool, step func()) {
	var done chan struct{}
	found := 0
	defer show(&found)
	if on {
		done = make(chan struct{})
		go func() { defer close(done); step(); found = 1 }()
	}
	step()
	if done != nil {
		<-done
	}
}

func show(n *int) {
	_ = recover()
	println(*n) // want "found is read here and written"
}

func PanicsBeforeStart(on bool, step func()) {
	var done chan struct{}
	found := 0
	defer func() {
		_ = recover()
		go func() { println(found) }()
	}()
	if on {
		done = make(chan struct{})
		go func() { defer close(done); step(); found = 1 }() // want "found is written in the goroutine"
	}
	step()
	if done != nil {
		<-done
	}
}

// After recover, the function returns the value that the result has at this time.
func PanicsWithResult(on bool, step func()) (found int) {
	var done chan struct{}
	defer func() { _ = recover() }()
	if on {
		done = make(chan struct{})
		go func() { defer close(done); step(); found = 1 }()
	}
	step()
	if done != nil {
		<-done
	}
	return found // want "found is read here and written"
}

// This program is correct, but the check does not know that no call panics.
func NeverPanics(on bool, step func()) {
	var done chan struct{}
	found := 0
	defer func() { println(found) }() // want "found is read here and written"
	if on {
		done = make(chan struct{})
		go func() { defer close(done); step(); found = 1 }()
	}
	if done != nil {
		<-done
	}
}

// A panic does not run the code after the wait.
func PanicsElsewhere(on bool, step func()) {
	var done chan struct{}
	found := 0
	defer func() { _ = recover() }()
	if on {
		done = make(chan struct{})
		go func() { defer close(done); step(); found = 1 }()
	}
	step()
	if done != nil {
		<-done
	}
	println(found)
}
`,
	}, races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true, report.RuleUnrelatedWait: true}}, "path")
}
