package inspect

import (
	"strings"
	"testing"
)

// TestAnalyzeLeak examines what a function does with a file.
func TestAnalyzeLeak(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, `
import ("errors"; "io/fs"; "log"; "os")

func use(*os.File)
func ready() bool

func leaks(name string) error {
	f, err := os.Open(name)
	if err != nil { return err }
	if !ready() { return errors.New("not ready") }
	return f.Close()
}

func closes(name string) error {
	f, err := os.Open(name)
	if err != nil { return err }
	defer f.Close()
	return nil
}

func gives(name string) (*os.File, error) {
	f, err := os.Open(name)
	if err != nil { return nil, err }
	return f, nil
}

func ends(name string) {
	f, err := os.Open(name)
	if err != nil { return }
	if !ready() { log.Fatal("not ready") }
	f.Close()
}

func missing(name string) error {
	f, err := os.Open(name)
	if errors.Is(err, fs.ErrNotExist) { return nil }
	if err != nil { return err }
	return f.Close()
}

func joined(name string) {
	f, err := os.Open(name)
	if err == nil { ready() }
	if err == nil { f.Close() }
}

func branches(name string, fast bool) {
	f, err := os.Open(name)
	if err != nil { return }
	if fast { ready() } else { f.Close() }
	if !fast { return }
	f.Close()
}
`)
	for name, leaks := range map[string]bool{
		"leaks": true, "closes": false, "gives": false, "ends": false, "missing": false, "joined": false, "branches": false,
	} {
		fn := c.function(t, name)
		call := callOf(t, fn, "Open")
		r := c.ResourceFrom(&call.Call)
		if r == nil {
			t.Fatalf("%s: os.Open gives no resource", name)
		}
		a := Acquired(call)
		if a.Value == nil || a.Err == nil {
			t.Fatalf("%s: Acquired = %v", name, a)
		}
		c.InspectResource(fn, &a, r)
		out := a.AnalyzeLeak(fn)
		if got := out.Witness != nil; got != leaks {
			t.Errorf("%s: leaks = %t (%s), want %t", name, got, out.Suppress, leaks)
		}
		if !leaks && !strings.HasPrefix(out.Suppress, "disproven") {
			t.Errorf("%s: the reason is %q, want a proof", name, out.Suppress)
		}
	}
}

// TestNilEdges shows how the functions that look for nil checks differ.
func TestNilEdges(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, `
import ("errors"; "io"; "os")

func plain() { _, err := os.Open("a"); if err != nil { println() } }
func is() { _, err := os.Open("a"); if errors.Is(err, io.EOF) { println() } }
func as() { _, err := os.Open("a"); var target *os.PathError; if errors.As(err, &target) { println() } }
func isNil() { _, err := os.Open("a"); if errors.Is(err, nil) { println() } }
func none() { _, err := os.Open("a"); println(err) }
`)
	for name, want := range map[string]struct{ checked, failed, ifNil int }{
		"plain": {1, 1, 1},
		"is":    {0, 1, 0},
		"as":    {0, 1, 0},
		"isNil": {0, 0, 0},
		"none":  {0, 0, 0},
	} {
		fn := c.function(t, name)
		err := Acquired(callOf(t, fn, "Open")).Err
		if got := len(NilCheckEdges(err, false)); got != want.checked {
			t.Errorf("%s: NilCheckEdges gives %d edges, want %d", name, got, want.checked)
		}
		if got := len(FailedEdges(err)); got != want.failed {
			t.Errorf("%s: FailedEdges gives %d edges, want %d", name, got, want.failed)
		}
		if got := len(EdgesIfNil(fn, err)); got != want.ifNil {
			t.Errorf("%s: EdgesIfNil gives %d edges, want %d", name, got, want.ifNil)
		}
	}
}
