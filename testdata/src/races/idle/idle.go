// Package idle waits for goroutines that send no signal.
package idle

import (
	"testing"
	"testing/synctest"
)

func wait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		done := false
		go func() { done = true }()
		synctest.Wait()
		t.Log(done)
	})
}

// The second goroutine waits until the first one ends, and passes that on
// to the channel relay. It uses no object of the first goroutine.
func relay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		done := make(chan struct{})
		relay := make(chan struct{})
		n := 0
		go func() {
			n = 1
			close(done)
		}()
		go func() {
			synctest.Wait()
			close(relay)
		}()
		<-relay
		t.Log(n)
		<-done
	})
}

type idleServer struct{ ready chan struct{} }

// The relay signals on a field.
func (s *idleServer) relayToField(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		done := make(chan struct{})
		n := 0
		go func() {
			n = 1
			close(done)
		}()
		go func() {
			synctest.Wait()
			close(s.ready)
		}()
		<-s.ready
		t.Log(n)
		<-done
	})
}
