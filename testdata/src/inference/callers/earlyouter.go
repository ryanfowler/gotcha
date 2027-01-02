package callers

import "sync"

// The callers of fail hold the lock of the object that contains the state. So only one call runs at a time.
type inner struct {
	mu  sync.Mutex
	msg string
}

type holder struct {
	mu sync.Mutex
	s  *inner
}

func newHolder() *holder { return &holder{s: &inner{}} }

func (s *inner) fail(msg string) {
	s.msg = msg
	s.mu.Lock()
	defer s.mu.Unlock()
	println(s.msg)
}

func (o *holder) Fail(msg string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.s.fail(msg)
}

// A read holds only the lock of the state.
type readInner struct {
	mu  sync.Mutex
	msg string
}

type readHolder struct {
	mu sync.Mutex
	s  *readInner
}

func newReadHolder() *readHolder { return &readHolder{s: &readInner{}} }

func (s *readInner) fail(msg string) {
	s.msg = msg // want `callers.readInner.msg is written here, before the function takes callers.readInner.mu`
	s.mu.Lock()
	defer s.mu.Unlock()
	println(s.msg)
}

func (s *readInner) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.msg
}

func (o *readHolder) Fail(msg string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.s.fail(msg)
}

func (o *readHolder) Text() string { return o.s.text() }

// One of the callers does not hold the lock.
type mixedInner struct {
	mu  sync.Mutex
	msg string
}

type mixedHolder struct {
	mu sync.Mutex
	s  *mixedInner
}

func newMixedHolder() *mixedHolder { return &mixedHolder{s: &mixedInner{}} }

func (s *mixedInner) fail(msg string) {
	s.msg = msg // want `callers.mixedInner.msg is written here, before the function takes callers.mixedInner.mu`
	s.mu.Lock()
	defer s.mu.Unlock()
	println(s.msg)
}

func (o *mixedHolder) Fail(msg string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.s.fail(msg)
}

func (o *mixedHolder) Quick(msg string) { o.s.fail(msg) }

// The callers hold only a read lock.
type sharedInner struct {
	mu  sync.Mutex
	msg string
}

type sharedHolder struct {
	mu sync.RWMutex
	s  *sharedInner
}

func newSharedHolder() *sharedHolder { return &sharedHolder{s: &sharedInner{}} }

func (s *sharedInner) fail(msg string) {
	s.msg = msg // want `callers.sharedInner.msg is written here, before the function takes callers.sharedInner.mu`
	s.mu.Lock()
	defer s.mu.Unlock()
	println(s.msg)
}

func (o *sharedHolder) Fail(msg string) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	o.s.fail(msg)
}

// Two holders can have the same state.
type commonInner struct {
	mu  sync.Mutex
	msg string
}

type commonHolder struct {
	mu sync.Mutex
	s  *commonInner
}

func newCommonHolder(s *commonInner) *commonHolder { return &commonHolder{s: s} }

func (s *commonInner) fail(msg string) {
	s.msg = msg // want `callers.commonInner.msg is written here, before the function takes callers.commonInner.mu`
	s.mu.Lock()
	defer s.mu.Unlock()
	println(s.msg)
}

func (o *commonHolder) Fail(msg string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.s.fail(msg)
}

// The callers hold the lock of the package.
var gate sync.Mutex

type gated struct {
	mu  sync.Mutex
	msg string
}

func (s *gated) fail(msg string) {
	s.msg = msg
	s.mu.Lock()
	defer s.mu.Unlock()
	println(s.msg)
}

func (s *gated) Fail(msg string) {
	gate.Lock()
	defer gate.Unlock()
	s.fail(msg)
}

// The write is in a helper of the function.
type stepInner struct {
	mu  sync.Mutex
	msg string
}

type stepHolder struct {
	mu sync.Mutex
	s  stepInner
}

func (s *stepInner) set(msg string) { s.msg = msg }

func (s *stepInner) fail(msg string) {
	s.set(msg)
	s.mu.Lock()
	defer s.mu.Unlock()
	println(s.msg)
}

func (o *stepHolder) Fail(msg string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.s.fail(msg)
}
