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
		go func(done chan struct{}) {
			defer close(done)
			step()
			found = search(q)
			step()
		}(done)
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
		go func(done chan struct{}) {
			defer close(done)
			step()
			found = search(q)
			step()
		}(done)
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

// The path can also be in the goroutine.
func InGoroutine(on bool, step func()) {
	ready := make(chan struct{})
	n := 0
	go func() {
		waits := on
		if waits {
			<-ready
		}
		step()
		if !waits {
			return
		}
		println(n)
	}()
	n = 1
	step()
	close(ready)
}

func InGoroutineOtherFlag(on, other bool, step func()) {
	ready := make(chan struct{})
	n := 0
	go func() {
		waits := on
		if waits {
			<-ready
		}
		step()
		if !other {
			return
		}
		println(n)
	}()
	n = 1 // want "n is written here and read"
	step()
	close(ready)
}

// Each goroutine starts after the end of the one before it.
func Chain(q []string, step func()) (total int) {
	var last chan struct{}
	for _, s := range q {
		if last != nil {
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
	return total
}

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
			total += len(s) // want "total is written by several goroutines"
			close(done)
		}(last)
	}
	if last != nil {
		<-last
	}
	return total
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
`,
	}, races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true, report.RuleUnrelatedWait: true}}, "path")
}
