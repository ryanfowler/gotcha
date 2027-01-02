package reach

import (
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

// TestPrepare checks that the tables that Prepare builds at the same time are equal to those of the first use.
func TestPrepare(t *testing.T) {
	s := &Summary{
		Package: "p",
		Command: true,
		Entries: []entry{{Func: "p.handle", In: "p.main"}},
		Ifaces:  map[string][]string{"p.I": {"M"}},
		Boxed:   map[string]map[string]method{"*p.T": {"M": {Func: "(*p.T).M"}}},
		Refs:    map[string][]string{"p.main": {"p.handle", "p.f0"}, outside + "p.Handle": {"p.handle"}},
	}
	for i := range 3000 {
		fn := fmt.Sprintf("p.f%d", i)
		s.Calls = append(s.Calls, call{Caller: fn, Callee: fn + "x"}, call{Caller: fn, Iface: "p.I", Method: "M"})
		s.Refs[fn] = []string{fn + "x"}
	}
	join := func() *Program {
		p := Join([]*Summary{s})
		p.Unread = &Unread{Root: t.TempDir(), Read: map[string]string{}}
		return p
	}
	prepared, lazy := join(), join()
	prepared.Prepare()
	if prepared.schedule == nil {
		t.Fatal("Prepare does nothing for this program, thus the test checks nothing")
	}
	lazy.runners()
	lazy.callsOf("p.f0")
	lazy.callers = lazy.findCallers()
	lazy.executes("p.none")
	lazy.public = lazy.findPublic()
	for name, tables := range map[string][2]any{
		"schedule":     {prepared.schedule, lazy.schedule},
		"calledBy":     {prepared.privacy.calledBy, lazy.privacy.calledBy},
		"hidden":       {prepared.privacy.hidden, lazy.privacy.hidden},
		"callers":      {len(prepared.callers), len(lazy.callers)}, // the calls of one function have no fixed order
		"running":      {prepared.running, lazy.running},
		"public":       {prepared.public, lazy.public},
		"calledUnread": {prepared.calledUnread, lazy.calledUnread},
	} {
		if !reflect.DeepEqual(tables[0], tables[1]) {
			t.Errorf("the table %s is different", name)
		}
	}
}

// TestTogetherPanic checks that the caller can recover a panic of one function, and that the other functions complete.
func TestTogetherPanic(t *testing.T) {
	var done atomic.Int32
	defer func() {
		text, _ := recover().(string)
		if !strings.HasPrefix(text, "defect\n") || !strings.Contains(text, "TestTogetherPanic") {
			t.Errorf("the panic is %q, want the value and the stack of the function", text)
		}
		if done.Load() != 2 {
			t.Errorf("%d functions completed, want 2", done.Load())
		}
	}()
	together(func() { done.Add(1) }, func() { panic("defect") }, func() { done.Add(1) })
}
