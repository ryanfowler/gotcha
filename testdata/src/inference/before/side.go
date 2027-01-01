package before

import "sync"

// Side uses the field again after the lock. Only a value that is not zero can be the last value.
type Side struct {
	mu    sync.Mutex
	n     int
	ready bool
	name  string
	conn  *int
	err   error
}

func (b *Side) Set(n int, name string, conn *int, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.n, b.name, b.conn, b.err = n, name, conn, err
	b.ready = true
}

func (b *Side) Zero() int {
	b.mu.Lock()
	if b.n == 0 {
		b.mu.Unlock()
		return b.n // want `field Side.n is read after the function released Side.mu`
	}
	b.mu.Unlock()
	return 0
}

func (b *Side) ZeroFirst() string {
	b.mu.Lock()
	if "" == b.name {
		b.mu.Unlock()
		return b.name // want `field Side.name is read after the function released Side.mu`
	}
	b.mu.Unlock()
	return ""
}

func (b *Side) NotReady() bool {
	b.mu.Lock()
	if !b.ready {
		b.mu.Unlock()
		return b.ready // want `field Side.ready is read after the function released Side.mu`
	}
	b.mu.Unlock()
	return true
}

func (b *Side) Else() *int {
	b.mu.Lock()
	if b.conn != nil {
		b.mu.Unlock()
		return nil
	}
	b.mu.Unlock()
	return b.conn // want `field Side.conn is read after the function released Side.mu`
}

// No code removes these values.
func (b *Side) Failed() error {
	b.mu.Lock()
	if b.err != nil {
		b.mu.Unlock()
		return b.err
	}
	b.mu.Unlock()
	return nil
}

func (b *Side) NotZero() int {
	b.mu.Lock()
	if 0 == b.n {
		b.mu.Unlock()
		return 0
	}
	b.mu.Unlock()
	return b.n
}

func (b *Side) More() int {
	b.mu.Lock()
	if 0 < b.n {
		b.mu.Unlock()
		return b.n
	}
	b.mu.Unlock()
	return 0
}

func (b *Side) Ready() bool {
	b.mu.Lock()
	if !b.ready {
		b.mu.Unlock()
		return false
	}
	b.mu.Unlock()
	return b.ready
}
