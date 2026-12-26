package main

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ryanfowler/gotcha/internal/report"
)

// pathCase is a function whose defect does not need two runs of the program. The function is demo, with the imports of
// pathImports. The test runs it.
type pathCase struct {
	name string
	code string
	// shows is what occurs: "file" (a file stays open), "goroutine" (a goroutine never ends), "race", "deadlock", "panic",
	// or "".
	shows string
	// rule has a proven finding, or a finding with an assumption if nothing occurs. It is "" if there is no finding.
	rule string
}

var pathCases = []pathCase{
	// The read of a folder fails.
	{name: "failedread", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if _, err := io.ReadAll(f); err != nil {
		return err
	}
	return f.Close()
}
`},
	{name: "failedhelper", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".") }

func size(f *os.File) (int, error) {
	data, err := io.ReadAll(f)
	if err != nil {
		return 0, fmt.Errorf("read: %w", err)
	}
	return len(data), nil
}

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if _, err := size(f); err != nil {
		return err
	}
	return f.Close()
}
`},
	// Each side of the condition has the defect.
	{name: "eachside", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".", false) }

func read(name string, verbose bool) string {
	f, err := os.Open(name)
	if err != nil {
		return ""
	}
	if verbose {
		fmt.Println("open")
	}
	return f.Name()
}
`},
	// An iteration fails, or the loop ends.
	{name: "loop", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(".", []int{1}) }

func read(name string, sizes []int) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	for _, size := range sizes {
		if _, err := f.Read(make([]byte, size)); err != nil {
			return err
		}
	}
	return f.Close()
}
`},
	{name: "checkedmode", code: `
func demo() { read(".", "all"); read(".", "none") }

func valid(mode string) bool { return mode == "all" || mode == "some" }

func read(name, mode string) error {
	if !valid(mode) {
		return errors.New("mode")
	}
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	switch mode {
	case "all", "some":
		return f.Close()
	}
	return errors.New("mode")
}
`},
	{name: "checkedmodeerror", code: `
func demo() { read(".", "all"); read(".", "none") }

func check(mode string) error {
	switch mode {
	case "all", "some":
		return nil
	}
	return errors.New("mode")
}

func read(name, mode string) error {
	if err := check(mode); err != nil {
		return err
	}
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	if mode == "all" {
		return f.Close()
	}
	if mode == "some" {
		return f.Close()
	}
	return errors.New("mode")
}
`},
	// Only the constructor knows that the mode is correct.
	{name: "checkedfield", rule: report.RuleResourceLeak, code: `
type reader struct{ mode string }

func newReader(mode string) (*reader, error) {
	if mode != "all" && mode != "some" {
		return nil, errors.New("mode")
	}
	return &reader{mode}, nil
}

func demo() {
	if r, err := newReader("some"); err == nil {
		r.read(".")
	}
}

func (r *reader) read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	switch r.mode {
	case "all", "some":
		return f.Close()
	default:
		return errors.New("mode")
	}
}
`},
	// The list is never empty.
	{name: "emptylist", rule: report.RuleResourceLeak, code: `
func demo() { read(".", []string{"a"}) }

func read(name string, users []string) {
	f, err := os.Open(name)
	if err != nil {
		return
	}
	for i := range users {
		if i == 0 {
			f.Close()
		}
	}
}
`},
	// The loop always ends before the return.
	{name: "shortloop", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	for i := 0; i < 3; i++ {
		if i == 5 {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "shortrange", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	for i := range 3 {
		if i == 5 {
			return nil
		}
	}
	return f.Close()
}
`},
	// A write to a buffer does not fail.
	{name: "buffer", rule: report.RuleResourceLeak, code: `
func demo() { read(".") }

func read(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if _, err := io.Copy(&b, strings.NewReader(name)); err != nil {
		return err
	}
	return f.Close()
}
`},

	{name: "timeout", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { wait(func() int { time.Sleep(50 * time.Millisecond); return 1 }) }

func wait(work func() int) int {
	ch := make(chan int)
	go func() { ch <- work() }()
	select {
	case v := <-ch:
		return v
	case <-time.After(time.Millisecond):
		return 0
	}
}
`},
	{name: "nevertimeout", code: `
func demo() { wait(func() int { return 1 }) }

func wait(work func() int) int {
	ch := make(chan int)
	go func() { ch <- work() }()
	var timeout <-chan time.Time
	select {
	case v := <-ch:
		return v
	case <-timeout:
		return 0
	}
}
`},
	{name: "failedload", rule: report.RuleGoroutineLeak, shows: "goroutine", code: `
func demo() { load("missing") }

func load(name string) error {
	jobs := make(chan string)
	go func() {
		for job := range jobs {
			fmt.Println(job)
		}
	}()
	data, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	jobs <- string(data)
	close(jobs)
	return nil
}
`},
	{name: "checkedwait", rule: report.RuleGoroutineLeak, code: `
type waiter struct{ mode string }

func demo() { (&waiter{"all"}).wait() }

func (w *waiter) wait() int {
	ch := make(chan int)
	go func() { ch <- 1 }()
	if w.mode == "all" {
		return <-ch
	}
	return 0
}
`},

	{name: "twostarts", rule: report.RuleGoroutineRace, code: `
func demo() { start(true, false); start(false, true) }

func start(first, second bool) {
	n := 0
	if first {
		go func() { n++ }()
	}
	if second {
		go func() { fmt.Println(n) }()
	}
}
`},
	{name: "onestartoftwo", rule: report.RuleGoroutineRace, code: `
func demo() { start("a"); start("b") }

func start(mode string) {
	n := 0
	if mode == "a" || mode == "both" {
		go func() { n++ }()
	}
	if mode == "b" || mode == "both" {
		go func() { fmt.Println(n) }()
	}
}
`},
	{name: "exclusivestarts", code: `
func demo() { start("a"); start("b") }

func start(mode string) {
	n := 0
	if mode == "a" {
		go func() { n++ }()
	}
	if mode == "b" {
		go func() { fmt.Println(n) }()
	}
}
`},
	// Two calls can share the number.
	{name: "exclusiveshared", rule: report.RuleGoroutineRace, code: `
type box struct{ n *int }

func demo() { n := 0; start("a", &n); start("c", &n) }

func start(mode string, n *int) {
	b := box{n}
	if mode == "a" {
		go func() { *b.n++ }()
	}
	if mode == "b" {
		go func() { fmt.Println(*b.n) }()
	}
}
`},
	{name: "deferredread", rule: report.RuleGoroutineRace, code: `
func demo() { start(true, false); start(false, true) }

func start(show, count bool) {
	n := 0
	if show {
		defer func() { fmt.Println(n) }()
	}
	if count {
		go func() { n++ }()
	}
}
`},
	{name: "write", rule: report.RuleGoroutineRace, shows: "race", code: `
func demo() { count() }

func count() int {
	n := 0
	go func() { n++ }()
	n++
	time.Sleep(10 * time.Millisecond)
	return n
}
`},
	{name: "othermode", rule: report.RuleGoroutineRace, code: `
type options struct{ async bool }

func demo() { count(&options{true}); count(&options{false}) }

func (o *options) inBackground() bool { return o.async }

func count(o *options) int {
	n := 0
	if o.inBackground() {
		go func() { fmt.Println(n) }()
	}
	if !o.inBackground() {
		n = 2
		return n
	}
	return 0
}
`},
}

// pathFile is the file of a case.
const pathFile = `package demo_%[1]s

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	_ bytes.Buffer
	_ = errors.New
	_ = fmt.Sprint
	_ io.Reader
	_ = os.Open
	_ strings.Builder
	_ sync.Mutex
	_ time.Time
)

func Demo() { demo() }
%[2]s`

// pathMain runs the case that its argument names, and prints what occurs.
const pathMain = `package main

import (
	"fmt"
	"os"
	"runtime"
	"time"
%s)

var cases = map[string]func(){
%s}

func files() int {
	list, _ := os.ReadDir("/proc/self/fd")
	return len(list)
}

func main() {
	// The network poller of the runtime keeps files. Open them before the first count.
	r, w, _ := os.Pipe()
	r.Close()
	w.Close()
	openFiles, goroutines := files(), runtime.NumGoroutine()
	done := make(chan any, 1)
	go func() {
		defer func() { done <- recover() }()
		cases[os.Args[1]]()
	}()
	select {
	case p := <-done:
		if p != nil {
			fmt.Println("SHOWS panic")
			return
		}
	case <-time.After(2 * time.Second):
		fmt.Println("SHOWS deadlock")
		return
	}
	time.Sleep(200 * time.Millisecond)
	if files() > openFiles {
		fmt.Println("SHOWS file")
	}
	if runtime.NumGoroutine() > goroutines {
		fmt.Println("SHOWS goroutine")
	}
}
`

// TestPathsOccur compares the proofs about one run with real runs, as TestProofsOccur does for two runs. Each proven finding
// must be a defect that occurs. A case without a defect must have no proof.
func TestPathsOccur(t *testing.T) {
	if testing.Short() {
		t.Skip("the test builds the standard library with the race detector")
	}
	if runtime.GOOS != "linux" {
		t.Skip("the test counts the open files with /proc")
	}
	files := map[string]string{"go.mod": "module example.com/demo\n\ngo 1.25\n"}
	var imports, table strings.Builder
	for _, tc := range pathCases {
		files[tc.name+"/case.go"] = fmt.Sprintf(pathFile, tc.name, tc.code)
		fmt.Fprintf(&imports, "\t%s %q\n", "demo_"+tc.name, "example.com/demo/"+tc.name)
		fmt.Fprintf(&table, "\t%q: demo_%s.Demo,\n", tc.name, tc.name)
	}
	files["run/main.go"] = fmt.Sprintf(pathMain, imports.String(), table.String())
	dir := module(t, files)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel) // the parallel subtests run after this function
	binary := filepath.Join(dir, "cases")
	if out, err := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-race", "-o", binary, "./run").CombinedOutput(); err != nil {
		if strings.Contains(string(out), "-race ") {
			t.Skipf("the race detector does not run here: %s", out)
		}
		t.Fatalf("the cases do not build: %v\n%s", err, out)
	}
	findings := make(map[string][]report.Finding) // by the directory
	for _, f := range jsonReport(t, "--enable=locks,races,leaks", "./...").Findings {
		name := filepath.Base(filepath.Dir(f.File))
		findings[name] = append(findings[name], f)
	}
	for _, tc := range pathCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, _ := exec.CommandContext(ctx, binary, tc.name).CombinedOutput()
			shows := ""
			switch {
			case strings.Contains(string(out), "DATA RACE"):
				shows = "race"
			case strings.Contains(string(out), "fatal error: "):
				shows = "panic"
			default:
				if _, after, ok := strings.Cut(string(out), "SHOWS "); ok {
					shows, _, _ = strings.Cut(after, "\n")
				}
			}
			if shows != tc.shows {
				t.Fatalf("the case shows %q, want %q:\n%s", shows, tc.shows, out)
			}
			found := false
			for _, f := range findings[tc.name] {
				proven := f.Confidence == report.ConfidenceProven
				found = found || f.Rule == tc.rule && proven == (shows != "")
				if proven && shows == "" {
					t.Errorf("a false proof: %s:%d: %s", filepath.Base(f.File), f.Line, f.Message)
				}
				if tc.rule == "" {
					t.Errorf("a finding in correct code: %s:%d: %s [%s]", filepath.Base(f.File), f.Line, f.Message, f.Rule)
				}
			}
			if !found && tc.rule != "" {
				t.Errorf("no finding of %s with the right confidence: %+v", tc.rule, findings[tc.name])
			}
		})
	}
}
