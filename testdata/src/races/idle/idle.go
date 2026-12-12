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
