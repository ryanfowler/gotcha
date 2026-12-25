package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestUnreleasedSlot(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUnreleasedSlot, `package p

import (
	"context"
	"errors"
	"sync"
)

type loader struct {
	slots chan struct{}
	ready chan struct{}
}

func newLoader(n int) *loader {
	return &loader{slots: make(chan struct{}, n), ready: make(chan struct{})}
}

func load(k string) (string, error) {
	if k == "" {
		return "", errors.New("no key")
	}
	return k, nil
}

func (l *loader) Bad(k string) (string, error) {
	l.slots <- struct{}{} // want "the function returns at p.go:29 without a receive from the channel"
	v, err := load(k)
	if err != nil {
		return "", err
	}
	<-l.slots
	return v, nil
}

func (l *loader) BadSelect(ctx context.Context, k string) (string, error) {
	select { // want "release the slot in a defer statement"
	case l.slots <- struct{}{}:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	v, err := load(k)
	if err != nil {
		return "", err
	}
	<-l.slots
	return v, nil
}

func (l *loader) release() { <-l.slots }

func (l *loader) BadHelper(k string) (string, error) {
	l.slots <- struct{}{} // want "without a receive"
	v, err := load(k)
	if err != nil {
		return "", err
	}
	l.release()
	return v, nil
}

func GoodLocal(keys []string) error {
	limit := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, k := range keys {
		limit <- struct{}{} // no other call uses this semaphore
		if k == "stop" {
			return errors.New("stop")
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-limit }()
			load(k)
		}()
	}
	wg.Wait()
	return nil
}

func BadLiteral(keys []string) {
	limit := make(chan struct{}, 4)
	for _, k := range keys {
		go func() {
			limit <- struct{}{} // want "without a receive"
			if _, err := load(k); err != nil {
				return
			}
			<-limit
		}()
	}
}

func (l *loader) Good(k string) (string, error) {
	l.slots <- struct{}{}
	defer func() { <-l.slots }()
	return load(k)
}

func (l *loader) GoodDefer(k string) (string, error) {
	l.slots <- struct{}{}
	defer l.release()
	return load(k)
}

func (l *loader) GoodBoth(k string) (string, error) {
	l.slots <- struct{}{}
	v, err := load(k)
	<-l.slots
	if err != nil {
		return "", err
	}
	return v, nil
}

func (l *loader) acquire(ctx context.Context) error {
	select {
	case l.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *loader) GoodLock(ctx context.Context) error {
	select {
	case l.slots <- struct{}{}:
		if err := ctx.Err(); err != nil {
			l.release()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *loader) GoodFunc(k string) func() {
	l.slots <- struct{}{}
	return func() { <-l.slots }
}

func (l *loader) GoodSignal(k string) error {
	l.ready <- struct{}{}
	if k == "" {
		return errors.New("no key")
	}
	<-l.ready
	return nil
}

type wallet struct{ comms chan struct{} }

func (w *wallet) GoodOpen(k string) error {
	w.comms = make(chan struct{}, 1)
	w.comms <- struct{}{} // the lock is free
	if k == "" {
		return errors.New("no key")
	}
	<-w.comms
	return nil
}

func (w *wallet) use() {
	<-w.comms
	load("a")
	w.comms <- struct{}{}
}

func GoodWait(keys []string) {
	limit := make(chan struct{}, 4)
	for _, k := range keys {
		limit <- struct{}{}
		go func() {
			defer func() { <-limit }()
			load(k)
		}()
	}
	for range cap(limit) {
		limit <- struct{}{}
	}
}
`)
}
