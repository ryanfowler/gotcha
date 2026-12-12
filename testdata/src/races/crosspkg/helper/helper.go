package helper

import "sync"

type Box struct {
	Mu sync.Mutex
	N  int
}

func IncAsync(b *Box) {
	go func() {
		b.N++
	}()
}

func IncLocked(b *Box) {
	b.Mu.Lock()
	b.N++
	b.Mu.Unlock()
}

func WriteAndSignal(p *int, done chan struct{}) {
	go func() {
		*p = 1
		close(done)
	}()
}

func WaitDone(done chan struct{}) {
	<-done
}
