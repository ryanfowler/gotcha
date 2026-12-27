package integration

import (
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestElementRuns tells when two runs that get an object from a map support a finding about the object.
func TestElementRuns(t *testing.T) {
	t.Parallel()
	const program = `package list

import (
	"net"
	"sync"
)

type node struct {
	inc, state int
	next       *node
}

type List struct {
	mu    sync.Mutex
	nodes map[string]*node
	old   map[string]*node
	l     net.Listener
}

func Create(l net.Listener) *List {
	m := &List{nodes: map[string]*node{}, l: l}
	go m.listen()
	return m
}

func (m *List) listen() {
	for {
		c, err := m.l.Accept()
		if err != nil {
			return
		}
		m.dead(c.RemoteAddr().String())
	}
}

func (m *List) dead(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[name]
	if !ok {
		return
	}
	n.inc = 3
	n.state = 2
}

func (m *List) Leave(name string) int {
	m.mu.Lock()
	n, ok := m.nodes[name]
	m.mu.Unlock()
	if !ok {
		return 0
	}
	return n.inc
}
`
	const client = "A client calls (*list.List).Leave while the goroutine that list.Create started still runs."
	const element = "The two runs use the same element of a map or a slice."
	for _, tc := range []struct {
		name     string
		old, new string // a change of the program
		want     []string
	}{
		{"an element of one map", "", "", []string{client, element}},
		{"an element of a slice", "\tn, ok := m.nodes[name]\n\tm.mu.Unlock()\n\tif !ok {", "\tn := m.all[0]\n\tm.mu.Unlock()\n\tif n == nil {", nil},
		{"elements of two maps", "\tn, ok := m.nodes[name]\n\tm.mu.Unlock()", "\tn, ok := m.old[name]\n\tm.mu.Unlock()", nil},
		{"an object behind the element", "return n.inc", "return n.next.inc", nil},
		{"a goroutine that ended", "go m.listen()", "defer m.wg.Wait()\n\tgo m.listen()", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code := strings.Replace(program, "\tl     net.Listener\n", "\tl     net.Listener\n\tall   []*node\n\twg    sync.WaitGroup\n", 1)
			if tc.old != "" {
				changed := strings.Replace(code, tc.old, tc.new, 1)
				if changed == code {
					t.Fatal("the change has no effect")
				}
				code = changed
			}
			dir := clitest.WriteModule(t, map[string]string{"list/list.go": code})
			var got []string
			for _, f := range clitest.JSONReportIn(t, dir, "./...").Findings {
				if f.Rule == report.RuleProtectedData {
					if f.Confidence != report.ConfidenceLikely {
						t.Errorf("confidence %s", f.Confidence)
					}
					got = f.Assumptions
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("assumptions %q, want %q", got, tc.want)
			}
		})
	}
}
