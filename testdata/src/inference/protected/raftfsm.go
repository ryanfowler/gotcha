package protected

import (
	"sync"

	"github.com/hashicorp/raft"
)

// FSM takes the mutex for State only. The raft library calls the methods of
// the FSM one at a time.
type FSM struct {
	mu    sync.Mutex
	state *int
}

func (f *FSM) State() *int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state
}

func (f *FSM) Apply(l *raft.Log) any { return *f.state + len(l.Data) }

func (f *FSM) Snapshot() int { return *f.state }

func (f *FSM) Restore(n int) {
	f.mu.Lock()
	f.state = &n
	f.mu.Unlock()
}
