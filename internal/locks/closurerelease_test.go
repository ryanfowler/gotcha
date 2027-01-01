package locks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestMissingUnlockWithLiteral checks functions that return with a lock and have a function literal. A literal that possibly releases the lock
// stops the finding. Each case has its own package, because one release for a caller changes the result for the complete package.
func TestMissingUnlockWithLiteral(t *testing.T) {
	const head = `

import (
	"errors"
	"ext"
	"runtime/trace"
	"sync"
)

var (
	_ = errors.New
	_ = trace.Stop
	_ = ext.Run
)

type Hook interface{ Run() }

type S struct {
	mu, other sync.Mutex
	Shared    sync.Mutex
	parent    *S
	hook      Hook
	after     []func()
	n         int
	err       error
}

`
	// leak returns a function that returns with the lock if bad is true. The deferred literal runs the code.
	leak := func(code, want string) string {
		return `func (s *S) Write(bad bool) (err error) {
	defer func() {
		if err != nil {
			` + code + `
		}
	}()
	s.mu.Lock()
	if bad {
		return errors.New("bad")` + want + `
	}
	s.n++
	s.mu.Unlock()
	return nil
}
`
	}
	const found = ` // want "S.mu was acquired with Lock at .* but this return leaves it locked"`
	packages := map[string]string{
		// The literal cannot release the lock.
		"stdlib":  leak("trace.Stop()", found),
		"unknown": leak("s.hook.Run()", found),
		"foreign": leak("ext.Run(s)", found),
		"otherfield": leak("s.free()", found) + `func (s *S) free() { s.other.Unlock() }
`,
		// The lock of the local variable has no name, but it is a different field.
		"otherlocal": leak("s.log()", found) + `func (s *S) log() {
	for p := s.parent; p != nil; p = p.parent {
		p.other.Lock()
		defer p.other.Unlock()
	}
}
`,
		"registered": `func (s *S) Make(bad bool) error {
	s.mu.Lock()
	if bad {
		return errors.New("bad") // want "S.mu was acquired with Lock"
	}
	s.after = append(s.after, func() { s.hook.Run() })
	s.mu.Unlock()
	return nil
}
`,
		// The literal releases the lock, or gotcha cannot tell.
		"direct": leak("s.mu.Unlock()", ""),
		"helper": leak("s.free()", "") + `func (s *S) free() { s.mu.Unlock() }
`,
		"locker": leak("var l sync.Locker = &s.mu; l.Unlock()", ""),
		"dynamic": leak("s.hook.Run()", "") + `type unlocker struct{ s *S }

func (u unlocker) Run() { u.s.mu.Unlock() }
`,
		"foreigncall": leak("ext.Run(unlocker{s})", "") + `type unlocker struct{ s *S }

func (u unlocker) Run() { u.s.mu.Unlock() }
`,
		"value": leak("free := s.mu.Unlock; free()", ""),
		"alias": leak("s.freeParent()", "") + `func (s *S) freeParent() {
	for p := s; p != nil; p = p.parent {
		p.mu.Unlock()
	}
}
`,
		"inner":  leak("func() { defer func() { s.mu.Unlock() }() }()", ""),
		"stored": leak("s.after = append(s.after, func() { s.mu.Unlock() })", ""),
		// Code of other packages can release an exported lock.
		"exported": `func (s *S) write(bad bool) {
	defer func() { s.hook.Run() }()
	s.Shared.Lock()
	if bad {
		return
	}
	s.n++
	s.Shared.Unlock()
}

func (s *S) Write() { s.write(s.n > 3) }
`,
	}
	files := map[string]string{"ext/ext.go": "package ext\n\ntype Runner interface{ Run() }\n\nfunc Run(v any) {\n\tif r, ok := v.(Runner); ok {\n\t\tr.Run()\n\t}\n}\n"}
	var names []string
	for name, code := range packages {
		files[name+"/"+name+".go"] = "package " + name + head + code
		names = append(names, name)
	}
	runFiles(t, report.RuleMissingUnlock, files, names...)
}
