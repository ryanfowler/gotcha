package prooftest

import (
	"path"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestLockAtStart checks missing-unlock for functions that possibly start with the lock, because one caller calls them more than once. Each case
// is a package, so that one run of gotcha is sufficient.
func TestLockAtStart(t *testing.T) {
	cases := []struct {
		dir, code string
		keeps     bool // a return keeps the lock by mistake
	}{
		// TryLock can fail because the caller holds the lock.
		{"try", `func f(t *T) error {
	if !t.mu.TryLock() {
		return errX
	}
	if bad() {
		t.mu.Unlock()
		return errX
	}
	t.mu.Unlock()
	return nil
}
func C(t *T) { f(t); t.mu.Lock(); f(t); t.mu.Unlock(); f(t) }`, false},
		{"try2", `func f(t *T) bool {
	if t.mu.TryLock() {
		t.n++
		if bad() {
			t.mu.Unlock()
			return true
		}
		return true
	}
	return false
}
func C(t *T) {
	if f(t) {
		size()
	}
	t.mu.Lock()
	f(t)
	t.mu.Unlock()
}`, false},

		// The function releases the lock of its caller, and takes it again.
		{"helper", `func (t *T) release() { t.mu.Unlock() }
func f(t *T) error {
	t.release()
	size()
	t.mu.Lock()
	if bad() {
		t.mu.Unlock()
		return errX
	}
	return nil
}
func C(t *T) {
	t.mu.Lock()
	if f(t) != nil {
		return
	}
	if f(t) != nil {
		return
	}
	t.mu.Unlock()
}`, false},
		{"deferh", `func (t *T) step() { defer t.mu.Unlock(); size() }
func f(t *T) error {
	t.step()
	t.mu.Lock()
	if bad() {
		t.mu.Unlock()
		return errX
	}
	return nil
}
func C(t *T) {
	t.mu.Lock()
	if f(t) != nil {
		return
	}
	if f(t) != nil {
		return
	}
	t.mu.Unlock()
}`, false},
		{"deferd", `func f(t *T) error {
	func() { defer t.mu.Unlock(); size() }()
	t.mu.Lock()
	if bad() {
		t.mu.Unlock()
		return errX
	}
	return nil
}
func C(t *T) {
	t.mu.Lock()
	if f(t) != nil {
		return
	}
	if f(t) != nil {
		return
	}
	t.mu.Unlock()
}`, false},
		{"fnval", `func f(t *T, free func()) error {
	free()
	t.mu.Lock()
	if bad() {
		t.mu.Unlock()
		return errX
	}
	return nil
}
func C(t *T) {
	t.mu.Lock()
	if f(t, t.mu.Unlock) != nil {
		return
	}
	if f(t, t.mu.Unlock) != nil {
		return
	}
	t.mu.Unlock()
}`, false},
		{"iface", `type freer interface{ free() }

func (t *T) free() { t.mu.Unlock() }
func f(t *T, x freer) error {
	x.free()
	t.mu.Lock()
	if bad() {
		t.mu.Unlock()
		return errX
	}
	return nil
}
func C(t *T) {
	t.mu.Lock()
	if f(t, t) != nil {
		return
	}
	if f(t, t) != nil {
		return
	}
	t.mu.Unlock()
}`, false},

		// The callers use two mutexes.
		{"two", `func f(t *T) bool {
	t.mu.Lock()
	if bad() {
		t.mu.Unlock()
		return false
	}
	return true
}
func C(a, b *T) {
	if !f(a) {
		return
	}
	defer a.mu.Unlock()
	if !f(b) {
		return
	}
	b.mu.Unlock()
}`, false},
		{"two2", `func f(t *T) error {
	t.mu.Lock()
	if bad() {
		t.mu.Unlock()
		return errX
	}
	t.mu.Unlock()
	return nil
}
func C(a, b *T) {
	a.mu.Lock()
	f(b)
	a.mu.Unlock()
	b.mu.Lock()
	f(a)
	b.mu.Unlock()
}`, false},

		// The function, or its caller, has a second read lock.
		{"rtwice", `func f(t *T) error {
	t.mu.RLock()
	if bad() {
		t.mu.RUnlock()
		return errX
	}
	t.mu.RUnlock()
	t.mu.RLock()
	defer t.mu.RUnlock()
	if bad() {
		return errX
	}
	return nil
}
func C(t *T) { t.mu.RLock(); f(t); t.mu.RUnlock(); f(t); f(t) }`, false},
		{"rheld", `func f(t *T) error {
	t.mu.RLock()
	if bad() {
		t.mu.RUnlock()
		return errX
	}
	size()
	t.mu.RUnlock()
	return nil
}
func C(t *T) { t.mu.RLock(); f(t); f(t); t.mu.RUnlock(); f(t) }`, false},
		{"rkee", `func f(t *T) bool {
	t.mu.RLock()
	if bad() {
		t.mu.RUnlock()
		return false
	}
	return true
}
func C(t *T) {
	if f(t) {
		size()
		t.mu.RUnlock()
	}
	if f(t) {
		size()
		t.mu.RUnlock()
	}
}`, false},

		// The function gives the lock to its caller, or to a different function.
		{"keepboth", `func f(t *T) {
	t.mu.Lock()
	if bad() {
		t.mu.Unlock()
		size()
		t.mu.Lock()
	}
}
func C(t *T) { f(t); t.mu.Unlock(); f(t); t.mu.Unlock() }`, false},
		{"keeperr", `func f(t *T) error {
	t.mu.Lock()
	if bad() {
		t.mu.Unlock()
		return errX
	}
	return nil
}
func C(t *T) {
	if f(t) == nil {
		t.mu.Unlock()
	}
	if f(t) == nil {
		t.mu.Unlock()
	}
}`, false},
		{"keepgo", `func f(t *T) error {
	t.mu.Lock()
	if bad() {
		t.mu.Unlock()
		return errX
	}
	go func() { size(); t.mu.Unlock() }()
	return nil
}
func C(t *T) { f(t); f(t) }`, false},
		{"keepcb", `func f(t *T) func() {
	t.mu.Lock()
	if bad() {
		t.mu.Unlock()
		return nil
	}
	return t.mu.Unlock
}
func C(t *T) {
	if u := f(t); u != nil {
		u()
	}
	if u := f(t); u != nil {
		u()
	}
}`, false},
		{"keepdone", `func (t *T) end() { t.mu.Unlock() }
func f(t *T) error {
	t.mu.Lock()
	if bad() {
		t.mu.Unlock()
		return errX
	}
	return nil
}
func C(t *T) {
	for range 3 {
		if f(t) != nil {
			continue
		}
		t.end()
	}
}`, false},

		// The first call keeps the lock, thus the second one possibly starts with it.
		{"rlose", `func f(t *T) error {
	t.mu.RLock()
	if bad() {
		return errX
	}
	t.mu.RUnlock()
	return nil
}
func C(t *T) { f(t); f(t) }`, true},
		{"lose2", `func f(t *T) error {
	t.mu.Lock()
	if bad() {
		return errX
	}
	t.mu.Unlock()
	return nil
}

func C(t *T) { f(t); f(t) }`, true},
	}
	files := make(map[string]string)
	for _, c := range cases {
		files[c.dir+"/a.go"] = "package " + c.dir + `

import (
	"errors"
	"os"
	"sync"
)

type T struct {
	mu sync.RWMutex
	n  int
}

var errX = errors.New("x")

func size() int { b, _ := os.ReadFile("x"); return len(b) }

func bad() bool { return size() > 3 }

` + c.code
	}
	clitest.Module(t, files)
	found := make(map[string]bool)
	for _, f := range clitest.JSONReport(t, "./...").Findings {
		if f.Rule == report.RuleMissingUnlock {
			found[path.Base(path.Dir(f.File))] = true
		}
	}
	for _, c := range cases {
		if found[c.dir] != c.keeps {
			t.Errorf("%s: a finding: %v, want %v", c.dir, found[c.dir], c.keeps)
		}
	}
}
