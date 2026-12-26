package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/cli"
	"github.com/ryanfowler/gotcha/internal/clitest"
)

func TestExplainRace(t *testing.T) {
	clitest.Module(t, map[string]string{"demo.go": `package demo
func Read() int {
 var n int
 go func(){ n++ }()
 return n
}
func Joined() int {
 var n int
 done := make(chan struct{})
 go func(){ n++; close(done) }()
 <-done
 return n
}
`})
	for _, tc := range []struct{ at, want string }{
		{"demo.go:4", "potential race"},
		{"demo.go:5", "other access at"},
		{"demo.go:10", "analysis assumes an order"},
		{"demo.go:1", "no goroutine race decision recorded"},
	} {
		status, out, errOut := clitest.Run(t, "--format=json", "--explain-race", tc.at, ".")
		if status != cli.ExitFindings || !json.Valid([]byte(out)) || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: status %d, stderr %q", tc.at, status, errOut)
		}
	}
	if status, _, _ := clitest.Run(t, "--explain-race", "demo.go:0"); status != cli.ExitError {
		t.Errorf("invalid line: status %d", status)
	}
}

func TestExplainRacePaths(t *testing.T) {
	const src = "package demo\nfunc Read() int {var n int;go func(){n++}();return n}\n"
	for _, kind := range []string{"directory", "file", "cgo"} {
		t.Run(kind, func(t *testing.T) {
			dir := clitest.Module(t, map[string]string{"demo.go": src})
			at := "demo.go:2"
			switch kind {
			case "directory":
				link := filepath.Join(t.TempDir(), "link")
				if err := os.Symlink(dir, link); err != nil {
					t.Skip(err)
				}
				t.Chdir(link)
			case "file":
				if err := os.Rename("demo.go", "source"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("source", "demo.go"); err != nil {
					t.Skip(err)
				}
			case "cgo":
				if out, err := exec.Command("go", "env", "CGO_ENABLED").Output(); err != nil || strings.TrimSpace(string(out)) != "1" {
					t.Skip("needs cgo")
				}
				clitest.Write(t, "demo.go", strings.Replace(src, "package demo", "package demo\nimport \"C\"", 1))
				at = "demo.go:3"
			}
			status, _, trace := clitest.Run(t, "--explain-race", at, ".")
			if status != cli.ExitFindings || !strings.Contains(trace, "potential race") {
				t.Fatalf("%d %s", status, trace)
			}
		})
	}
}

func TestExplainTimerStore(t *testing.T) {
	clitest.Module(t, map[string]string{"demo.go": `package demo
import "time"
type S struct { timer *time.Timer }
func (s *S) Start() {
 s.timer = time.AfterFunc(time.Millisecond, func(){ s.timer.Stop() })
}
`})
	status, _, msg := clitest.Run(t, "--explain-race=demo.go:5", ".")
	if status != cli.ExitFindings || !strings.Contains(msg, "goroutine-race candidate") {
		t.Fatalf("%d %s", status, msg)
	}
}

func TestTruncatedFactExplain(t *testing.T) {
	var fields strings.Builder
	var writes strings.Builder
	for i := range 50 {
		fmt.Fprintf(&fields, "\tF%d int\n", i)
		fmt.Fprintf(&writes, "\tb.F%d = %d\n", i, i)
	}
	clitest.Module(t, map[string]string{
		"dep/dep.go": fmt.Sprintf("package dep\ntype Big struct {\n%s}\nfunc Touch(b *Big) {\n%s}\n", fields.String(), writes.String()),
		"root/root.go": `package root

import "example.com/demo/dep"

func Run() int {
	var b dep.Big
	go dep.Touch(&b)
	return b.F49
}
`,
	})
	status, _, errOut := clitest.Run(t, "--enable=goroutine-race", "--explain-race=root/root.go:7", "./root")
	if status != cli.ExitClean {
		t.Fatalf("status=%d, want %d; err=%q", status, cli.ExitClean, errOut)
	}
	if !strings.Contains(errOut, "imported package fact was truncated") {
		t.Errorf("expected truncated fact explanation on stderr, got %q", errOut)
	}
}

func TestExplainRaceExtendedChecks(t *testing.T) {
	clitest.Module(t, map[string]string{
		"demo.go": `package demo

import (
	"sync"
	"sync/atomic"
)

var (
	flag int64
	done = make(chan struct{})
)

func AtomicWriter() {
	atomic.StoreInt64(&flag, 1)
	close(done)
}

func PlainReadAfterSignal() int64 {
	<-done
	return flag
}

func PlainReadRacy() int64 {
	return flag
}

var slicePool = sync.Pool{New: func() any { b := make([]byte, 8); return &b }}

func PoolDetached() []byte {
	bp := slicePool.Get().(*[]byte)
	b := *bp
	*bp = nil
	defer slicePool.Put(bp)
	return b
}

func PoolRacy() []byte {
	bp := slicePool.Get().(*[]byte)
	b := *bp
	defer slicePool.Put(bp)
	return b
}

type item struct{ v int }
type store struct {
	mu    sync.Mutex
	items map[string]*item
}

func (s *store) Set(k string, v int) {
	s.mu.Lock()
	s.items[k].v = v
	s.mu.Unlock()
}

func (s *store) Take(k string) int {
	s.mu.Lock()
	it := s.items[k]
	delete(s.items, k)
	s.mu.Unlock()
	return it.v
}
`,
	})
	cases := []struct {
		name      string
		flags     []string
		at        string
		want      string
		forbid    string
		wantFound bool
	}{
		{"atomic-signal", []string{"--enable=all"}, "demo.go:20", "mixed-atomic-access: flag silent (preceding signal)", "reported", false},
		{"atomic-report", []string{"--enable=all"}, "demo.go:24", "mixed-atomic-access: flag reported", "silent", true},
		{"pool-detached", []string{"--enable=all"}, "demo.go:34", "pool-use-after-put: silent (detached or caller-owned slice)", "reported", false},
		{"pool-report", []string{"--enable=all"}, "demo.go:41", "pool-use-after-put: pooled object reported", "silent", true},
		{"protected-take", []string{"--enable=all"}, "demo.go:61", "protected-data: demo.item.v silent (reference removed from container)", "reported", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append(append([]string{}, tc.flags...), "--format=json", "--explain-race="+tc.at, ".")
			status, _, errOut := clitest.Run(t, args...)
			if !strings.Contains(errOut, tc.want) {
				t.Errorf("stderr = %q, want substring %q", errOut, tc.want)
			}
			if tc.forbid != "" && strings.Contains(errOut, tc.forbid) {
				t.Errorf("stderr = %q, must not contain %q", errOut, tc.forbid)
			}
			if tc.wantFound && status == cli.ExitClean {
				t.Errorf("expected finding for %s, got clean exit", tc.name)
			}
		})
	}
}

func TestExplainRaceRefinedTruncation(t *testing.T) {
	makeSrc := func(n int) string {
		var fields, writes strings.Builder
		for i := range n {
			fmt.Fprintf(&fields, "\tF%d int\n", i)
			fmt.Fprintf(&writes, "\tb.F%d = %d\n", i, i)
		}
		return fmt.Sprintf("package demo\ntype Big struct {\n%s}\nfunc touch(b *Big) {\n%s}\nfunc Start(b *Big) int {\n\tgo touch(b)\n\treturn b.F%d\n}\n",
			fields.String(), writes.String(), n-1)
	}
	for _, tc := range []struct {
		name   string
		fields int
		want   string
	}{
		{"recovered", 250, "summary refined after access limit reached"},
		{"still-truncated", 900, "summary truncated: access limit reached"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := makeSrc(tc.fields)
			clitest.Module(t, map[string]string{"demo.go": src})
			before, _, _ := strings.Cut(src, "go touch(b)")
			line := strings.Count(before, "\n") + 1
			_, _, errOut := clitest.Run(t, "--enable=goroutine-race", fmt.Sprintf("--explain-race=demo.go:%d", line), ".")
			if !strings.Contains(errOut, tc.want) {
				t.Errorf("expected %q, got %q", tc.want, errOut)
			}
		})
	}
}
