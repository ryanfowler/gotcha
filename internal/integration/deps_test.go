package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/cli"
	"github.com/ryanfowler/gotcha/internal/clitest"
)

func TestProvenanceDepGate(t *testing.T) {
	clitest.Module(t, map[string]string{
		"buf/buf.go": `package buf

type Buf []byte

func (b Buf) Zero() { b[0] = 0 }
`,
		"ref/ref.go": `package ref

import "reflect"

type V = reflect.Value

func Get(p *int) V { return reflect.ValueOf(p) }

type W struct{ reflect.Value }

func Wrap(p *int) W { return W{reflect.ValueOf(p)} }
`,
		"aliasdep/aliasdep.go": `package aliasdep

import "example.com/demo/ref"

func Addr(p *int) uintptr { return ref.Get(p).Pointer() }
`,
		"embeddep/embeddep.go": `package embeddep

import "example.com/demo/ref"

func Addr(p *int) uintptr { return ref.Wrap(p).Pointer() }
`,
		"main.go": `package demo

import (
	"unsafe"

	"example.com/demo/aliasdep"
	"example.com/demo/buf"
	"example.com/demo/embeddep"
)

func MutateString(s string) {
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	buf.Buf(b).Zero()
}

func UseAlias(p *int) *int {
	u := aliasdep.Addr(p)
	return (*int)(unsafe.Pointer(u))
}

func UseEmbed(p *int) *int {
	u := embeddep.Addr(p)
	return (*int)(unsafe.Pointer(u))
}
`,
	})

	cacheDir := filepath.Join(t.TempDir(), "prov-gate-cache")
	runs := []struct {
		name string
		args []string
	}{
		{"uncached-unsafe", []string{"--enable=unsafe", "--cache=false", "."}},
		{"cold-cache-unsafe", []string{"--enable=unsafe", "--cache-dir=" + cacheDir, "."}},
		{"warm-cache-unsafe", []string{"--enable=unsafe", "--cache-dir=" + cacheDir, "."}},
		{"uncached-default", []string{"--cache=false", "."}},
	}
	for _, r := range runs {
		t.Run(r.name, func(t *testing.T) {
			status, out, errOut := clitest.Run(t, r.args...)
			if status != cli.ExitFindings {
				t.Fatalf("status=%d out=%q err=%q", status, out, errOut)
			}
			if !strings.Contains(out, "[readonly-mutation]") {
				t.Errorf("missing readonly-mutation for []byte receiver dep:\n%s", out)
			}
			if strings.Count(out, "[uintptr-safepoint]") < 2 {
				t.Errorf("expected at least 2 uintptr-safepoint findings (alias + embedded reflect.Value), got:\n%s", out)
			}
		})
	}
}

func TestCrossPackageLocksetFactsOnly(t *testing.T) {
	// 1. Cross-package mixed-atomic-access where the dependency has only plain
	// accesses to an exported word field (no sync/atomic calls in dep).
	t.Run("plain-dep-atomic-root", func(t *testing.T) {
		clitest.Module(t, map[string]string{
			"dep/dep.go": `package dep

type S struct {
	N int64
}

func (s *S) Inc() {
	s.N++
}
`,
			"root/root.go": `package root

import (
	"example.com/demo/dep"
	"sync/atomic"
)

func Use(s *dep.S) int64 {
	atomic.AddInt64(&s.N, 1)
	return atomic.LoadInt64(&s.N)
}
`,
		})
		status, out, errOut := clitest.Run(t, "--cache=false", "--enable=mixed-atomic-access", "./root")
		if status != cli.ExitFindings || !strings.Contains(out, "mixed-atomic-access") {
			t.Fatalf("expected mixed-atomic-access finding, got status=%d out=%q err=%q", status, out, errOut)
		}
	})

	// 2. Cross-package goroutine-race where the dependency initializes a
	// pointer field inside a private constructor helper.
	t.Run("constructor-helper-goroutine-race", func(t *testing.T) {
		clitest.Module(t, map[string]string{
			"dep/dep.go": `package dep

type Counter struct {
	n int
}

type S struct {
	p *Counter
}

func New() *S {
	s := &S{}
	s.setup()
	return s
}

func (s *S) setup() {
	s.p = &Counter{}
}

func (s *S) Bump() {
	s.p.n++
}
`,
			"root/root.go": `package root

import "example.com/demo/dep"

func Race() {
	s := dep.New()
	go s.Bump()
	s.Bump()
}
`,
		})
		status, out, errOut := clitest.Run(t, "--cache=false", "--enable=goroutine-race", "./root")
		if status != cli.ExitFindings || !strings.Contains(out, "goroutine-race") {
			t.Fatalf("expected goroutine-race finding, got status=%d out=%q err=%q", status, out, errOut)
		}
	})

	// 3. Dependency type error must still be reported when DepAnalyzers is
	// empty (e.g. --enable=unsafe-align) and disk cache is off.
	t.Run("dep-type-error-no-dep-analyzers", func(t *testing.T) {
		clitest.Module(t, map[string]string{
			"dep/dep.go": `package dep

func F() int {
	var x int = "not-an-int"
	return x
}
`,
			"root/root.go": `package root

import "example.com/demo/dep"

func Use() int { return dep.F() }
`,
		})
		status, _, errOut := clitest.Run(t, "--cache=false", "--enable=unsafe-align", "./root")
		if status != cli.ExitError {
			t.Fatalf("expected cli.ExitError for dep type error, got status=%d err=%q", status, errOut)
		}
	})

	// 4. Generic struct with type-parameter callback field exported across
	// packages must still produce goroutine-race findings.
	t.Run("generic-callback-field-goroutine-race", func(t *testing.T) {
		clitest.Module(t, map[string]string{
			"lib/lib.go": `package lib

type S[T ~func()] struct {
	F T
}

func Start[T ~func()](s *S[T]) {
	go func() { s.F() }()
}
`,
			"root/root.go": `package root

import "example.com/demo/lib"

func Race() int {
	x := 0
	s := &lib.S[func()]{F: func() { x = 1 }}
	lib.Start(s)
	return x
}
`,
		})
		status, out, errOut := clitest.Run(t, "--cache=false", "--enable=goroutine-race", "./root")
		if status != cli.ExitFindings || !strings.Contains(out, "goroutine-race") {
			t.Fatalf("expected goroutine-race finding, got status=%d out=%q err=%q", status, out, errOut)
		}
	})

	// 5. Leaf function converting []byte to string must still export its slice
	// read access (must not be treated as a pure leaf).
	t.Run("slice-to-string-convert-goroutine-race", func(t *testing.T) {
		clitest.Module(t, map[string]string{
			"lib/lib.go": `package lib

func ToString(b []byte) string {
	return string(b)
}
`,
			"root/root.go": `package root

import "example.com/demo/lib"

func Race() string {
	b := []byte("hello")
	go func() { b[0] = 'H' }()
	return lib.ToString(b)
}
`,
		})
		status, out, errOut := clitest.Run(t, "--cache=false", "--enable=goroutine-race", "./root")
		if status != cli.ExitFindings || !strings.Contains(out, "goroutine-race") {
			t.Fatalf("expected goroutine-race finding, got status=%d out=%q err=%q", status, out, errOut)
		}
	})

	// 6. Field access through a pointer type parameter must not panic in lockset.
	t.Run("generic-pointer-type-param-field", func(t *testing.T) {
		clitest.Module(t, map[string]string{
			"p.go": `package p

type T struct{ x int }

func F[P *T](p P) int {
	(*p).x = 1
	return (*p).x
}
`,
		})
		status, out, errOut := clitest.Run(t, "--cache=false", ".")
		if status != cli.ExitClean {
			t.Fatalf("expected cli.ExitClean, got status=%d out=%q err=%q", status, out, errOut)
		}
	})

	// 7. Defined local type over a foreign struct must still export atomic
	// field facts across packages in FactsOnly mode.
	t.Run("defined-foreign-struct-mixed-atomic", func(t *testing.T) {
		clitest.Module(t, map[string]string{
			"base/base.go": `package base

type Stats struct{ N int64 }
`,
			"lib/lib.go": `package lib

import (
	"sync/atomic"

	"example.com/demo/base"
)

type Counters base.Stats

func (c *Counters) Inc() { atomic.AddInt64(&c.N, 1) }
`,
			"use/use.go": `package use

import "example.com/demo/lib"

func Read(c *lib.Counters) int64 { return c.N }
`,
		})
		status, out, errOut := clitest.Run(t, "--cache=false", "--enable=races,mixed-atomic-access", "./use")
		if status != cli.ExitFindings || !strings.Contains(out, "mixed-atomic-access") {
			t.Fatalf("expected mixed-atomic-access finding, got status=%d out=%q err=%q", status, out, errOut)
		}
	})
}

// The CLI releases type information before analyzing dependencies for facts.
// A private launcher's single caller must still decide the exported access.
func TestLaunchGuardDependency(t *testing.T) {
	clitest.Module(t, map[string]string{
		"dep/dep.go": `package dep
func Start(n *int) { start(n, true) }
func start(n *int, enabled bool) {
	go func() { if enabled { *n = 1 } }()
}
func Skip(n *int) { skip(n, false) }
func skip(n *int, enabled bool) {
	go func() { if enabled { *n = 1 } }()
}
`,
		"root/root.go": `package root
import "example.com/demo/dep"
func Race() int { var n int; dep.Start(&n); return n }
func Safe() int { var n int; dep.Skip(&n); return n }
`,
	})
	for _, pattern := range []string{"./root", "./..."} {
		status, out, errOut := clitest.Run(t, "--cache=false", "--enable=goroutine-race", pattern)
		if status != cli.ExitFindings || !strings.Contains(out, "root.go:3:") || strings.Contains(out, "root.go:4:") {
			t.Fatalf("%s: status=%d out=%q err=%q", pattern, status, out, errOut)
		}
	}
}

func TestAppendDependency(t *testing.T) {
	clitest.Module(t, map[string]string{
		"dep/dep.go": `package dep
func Add(s []int) []int { return append(s, 1, 2) }
func At(s []int) { _ = append(s[1:2], 9) }
func Array(p *[4]int) { _ = append(p[:2], 3) }
func New() *[4]int {
 p:=new([4]int)
 go Array(p)
 return p
}
`,
		"root/root.go": `package root
import "example.com/demo/dep"
func Race() int {
 s:=make([]int, 4)
 go dep.Add(s[:1])
 return s[2]
}
func Safe() int {
 s:=make([]int, 4)
 go dep.Add(s[:1:2])
 return s[2]
}
func Reslice() int {
 s:=make([]int,4)
 go dep.At(s)
 return s[2]
}
func Array() int {
 p:=new([4]int)
 go dep.Array(p)
 return p[2]
}
func Returned() int {
 p:=dep.New()
 return p[2]
}
`,
	})
	cache := t.TempDir()
	for _, pattern := range []string{"./root", "./...", "./root"} {
		status, out, errOut := clitest.Run(t, "--enable=goroutine-race", "--cache-dir="+cache, pattern)
		if status != cli.ExitFindings || strings.Contains(out, "root.go:11:") {
			t.Fatalf("%s: status=%d out=%q err=%q", pattern, status, out, errOut)
		}
		for _, line := range []string{"6", "16", "21", "25"} {
			if !strings.Contains(out, "root.go:"+line+":") {
				t.Errorf("%s: missing race on line %s in %q", pattern, line, out)
			}
		}
	}
}

func TestPoolPutDependency(t *testing.T) {
	clitest.Module(t, map[string]string{
		"dep/dep.go": `package dep

import (
	"bytes"
	"sync"
)

var (
	bufPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}
	msgPool = sync.Pool{New: func() any { return new(Msg) }}
)

type Msg struct{ ID int }

func GetBuf() *bytes.Buffer { return bufPool.Get().(*bytes.Buffer) }
func PutBuf(b *bytes.Buffer) {
	if b == nil {
		return
	}
	b.Reset()
	bufPool.Put(b)
}
func GetMsg() *Msg { return msgPool.Get().(*Msg) }
func (m *Msg) Release() {
	if m == nil {
		return
	}
	msgPool.Put(m)
}
`,
		"root/root.go": `package root

import "example.com/demo/dep"

func UseAfterRelease() int {
	m := dep.GetMsg()
	m.Release()
	return m.ID
}

func DeferReturnBuf() []byte {
	b := dep.GetBuf()
	defer dep.PutBuf(b)
	b.WriteString("ok")
	return b.Bytes()
}

func SafeCopyBuf() []byte {
	b := dep.GetBuf()
	defer dep.PutBuf(b)
	b.WriteString("ok")
	return append([]byte(nil), b.Bytes()...)
}
`,
	})
	cache := t.TempDir()
	for _, pattern := range []string{"./root", "./...", "./root"} {
		status, out, errOut := clitest.Run(t, "--enable=pool-use-after-put", "--cache-dir="+cache, pattern)
		if status != cli.ExitFindings || strings.Contains(out, "root.go:22:") {
			t.Fatalf("%s: status=%d out=%q err=%q", pattern, status, out, errOut)
		}
		for _, line := range []string{"8", "15"} {
			if !strings.Contains(out, "root.go:"+line+":") {
				t.Errorf("%s: missing pool-use-after-put on line %s in %q", pattern, line, out)
			}
		}
	}
}

func TestGenericStructTypeParamNoPanic(t *testing.T) {
	t.Parallel()
	t.Run("locks-all", func(t *testing.T) {
		t.Parallel()
		dir := clitest.WriteModule(t, map[string]string{
			"demo.go": `package demo

import (
	"net/http"
	"unsafe"
)

type box struct {
	x int
	y int
}

func makeGeneric[T ~struct {
	x int
	y int
}](m map[T]bool, a, b int) bool {
	v := T{x: a, y: b}
	_ = unsafe.Pointer(&v)
	return m[v]
}

func Serve(w http.ResponseWriter, r *http.Request) {
	m := map[box]bool{}
	if makeGeneric(m, 1, 2) {
		w.WriteHeader(http.StatusOK)
	}
}
`,
		})
		status, _, errOut := clitest.RunIn(t, dir, "--enable=all", "--format=json", ".")
		if status == cli.ExitError {
			t.Fatalf("gotcha errored on generic struct constraint: %s", errOut)
		}
	})
	t.Run("reach-guard", func(t *testing.T) {
		t.Parallel()
		dir := clitest.WriteModule(t, map[string]string{
			"demo.go": `package demo

import "net/http"

var ready bool

type box struct{ x int }

func Make[T ~struct{ x int }](p *T) {
	if !ready {
		*p = T{x: 1}
		ready = true
	}
}

var g box

func Serve(w http.ResponseWriter, r *http.Request) { Make(&g) }
`,
		})
		for _, args := range [][]string{{"--format=json", "."}, {"--enable=all", "--format=json", "."}} {
			status, _, errOut := clitest.RunIn(t, dir, args...)
			if status == cli.ExitError {
				t.Fatalf("gotcha %v errored on generic struct constraint: %s", args, errOut)
			}
		}
	})
}
