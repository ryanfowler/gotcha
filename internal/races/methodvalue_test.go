package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/races"
)

// TestMethodValues examines calls of method values. Such a call has no argument for the receiver, so a check that
// expects one stops with a panic.
func TestMethodValues(t *testing.T) {
	runConfig(t, map[string]string{"p/p.go": `package p

import (
	"sync"
	"time"
)

type cache struct {
	mu    sync.Mutex
	timer *time.Timer
	n     int
}

func (c *cache) clean() { c.n++ } // want "c.n is written in the goroutine"

func (c *cache) Start() {
	c.timer = time.AfterFunc(time.Hour, c.clean)
	stop := c.timer.Stop
	stop()
	lock, unlock := c.mu.Lock, c.mu.Unlock
	lock()
	defer unlock()
	reset := time.AfterFunc(time.Hour, c.clean).Reset
	reset(time.Second)
}
`}, races.Config{}, "p")
}
